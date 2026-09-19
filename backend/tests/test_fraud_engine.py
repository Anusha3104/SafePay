"""
test_fraud_engine.py — unit tests for fraud/fraud_engine.py
=============================================================
These tests exercise score_transaction() directly against a real (but
temp/isolated) SQLite connection, bypassing Flask entirely — the engine's
public contract is (payload, username, db) -> FraudResult, so that's all
these tests need.

Covers: clean transaction baseline, new-device flag, first-time-recipient
flag, round-amount structuring, large-amount tiers, velocity/rapid-fire,
late-night, dormant-account, and location-anomaly detection, plus the
score -> risk_level -> should_block/require_otp mapping itself.
"""

import datetime
import sqlite3

import pytest

from models.database import init_db, _resolve_db_path
from fraud.fraud_engine import (
    score_transaction, BLOCK_THRESHOLD, HIGH_THRESHOLD, MEDIUM_THRESHOLD,
)


@pytest.fixture()
def fraud_db(tmp_path, monkeypatch):
    """A bare initialised SQLite DB (schema only, no Flask app) with one user."""
    db_path = tmp_path / "fraud_test.db"
    monkeypatch.setenv("SAFEPAY_DB_PATH", str(db_path))
    init_db()

    conn = sqlite3.connect(_resolve_db_path())
    conn.row_factory = sqlite3.Row
    conn.execute(
        "INSERT INTO users (username, email, password, balance) VALUES (?, ?, ?, ?)",
        ("alice", "alice@example.com", "hash$dummy", 100_000.0)
    )
    conn.commit()
    yield conn
    conn.close()


def base_payload(**overrides):
    payload = {
        "amount": 500.0,
        "recipient": "bob",
        "DeviceInfo": "Chrome/Windows",
        "id_33": "1920x1080",
        "timezone": "Asia/Kolkata",
    }
    payload.update(overrides)
    return payload


# ── Score tier mapping ────────────────────────────────────────────────────────

def test_clean_first_transaction_is_low_risk(fraud_db):
    """A brand-new device + brand-new recipient still stays under MEDIUM if amount is small and non-round."""
    result = score_transaction(base_payload(amount=437.0), "alice", fraud_db)
    # New device (15) + first-time recipient (14) = 29, below MEDIUM_THRESHOLD (30)
    assert result.risk_level == "LOW"
    assert result.should_block is False
    assert result.require_otp is False
    assert result.ml_score == 0.0  # ML is intentionally disabled — see module docstring


def test_score_never_exceeds_100(fraud_db):
    """Combined score is capped at 100 even when many rules fire simultaneously."""
    # Fire as many rules as plausible in one shot: new device, new recipient,
    # round amount, very large amount, late night is uncontrollable but that's fine.
    result = score_transaction(base_payload(amount=95_000.0), "alice", fraud_db)
    assert result.risk_score <= 100.0


def test_should_block_and_require_otp_are_mutually_exclusive(fraud_db):
    """should_block and require_otp should never both be true for the same result."""
    for amount in [100, 5000, 60000, 90000]:
        result = score_transaction(base_payload(amount=float(amount)), "alice", fraud_db)
        assert not (result.should_block and result.require_otp)


def test_high_score_triggers_block(fraud_db):
    """Score >= BLOCK_THRESHOLD (75) must set should_block=True."""
    # Very large amount (80k+ => +22) + new device (+15) + new recipient (+14)
    # + round amount (+10, 80000 % 1000 == 0) = 61 -> not quite enough alone,
    # so also simulate rapid-fire history to push it over threshold.
    now = datetime.datetime.utcnow()
    for i in range(3):
        ts = (now - datetime.timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S")
        fraud_db.execute(
            """INSERT INTO transactions (transaction_id, username, recipient, amount, status, created_at)
               VALUES (?, 'alice', 'carol', 50, 'success', ?)""",
            (f"txn-{i}", ts)
        )
    fraud_db.commit()

    result = score_transaction(base_payload(amount=90_000.0), "alice", fraud_db)
    assert result.risk_score >= BLOCK_THRESHOLD
    assert result.should_block is True
    assert result.require_otp is False
    assert result.risk_level == "HIGH"


def test_medium_score_allows_with_warning(fraud_db):
    result = score_transaction(base_payload(amount=5000.0), "alice", fraud_db)
    # new device (15) + new recipient (14) + round amount 5000 (10) = 39 -> MEDIUM
    assert MEDIUM_THRESHOLD <= result.risk_score < HIGH_THRESHOLD
    assert result.risk_level == "MEDIUM"
    assert result.should_block is False
    assert result.require_otp is False


# ── Individual rule triggers ──────────────────────────────────────────────────

def test_known_device_does_not_get_flagged_twice(fraud_db):
    """Once a device_hash is registered in known_devices, the 'new device' flag should not fire."""
    from utils.security import make_device_hash
    payload = base_payload()
    device_hash = make_device_hash(payload)
    fraud_db.execute(
        "INSERT INTO known_devices (username, device_hash) VALUES (?, ?)",
        ("alice", device_hash)
    )
    fraud_db.commit()

    result = score_transaction(payload, "alice", fraud_db)
    assert not any("device" in f.lower() for f in result.risk_flags)


def test_repeat_recipient_does_not_get_flagged(fraud_db):
    """A recipient the user has *successfully* paid before should not trigger 'first-time recipient'."""
    fraud_db.execute(
        """INSERT INTO transactions (transaction_id, username, recipient, amount, status)
           VALUES ('t1', 'alice', 'bob', 100, 'success')"""
    )
    fraud_db.commit()

    result = score_transaction(base_payload(recipient="bob"), "alice", fraud_db)
    assert not any("first-ever" in f.lower() for f in result.risk_flags)


def test_round_amount_structuring_flag(fraud_db):
    result = score_transaction(base_payload(amount=10_000.0), "alice", fraud_db)
    assert any("round amount" in f.lower() for f in result.risk_flags)


def test_non_round_amount_does_not_trigger_structuring_flag(fraud_db):
    result = score_transaction(base_payload(amount=10_437.0), "alice", fraud_db)
    assert not any("round amount" in f.lower() for f in result.risk_flags)


def test_large_amount_tiers(fraud_db):
    low  = score_transaction(base_payload(amount=1000.0), "alice", fraud_db)
    mid  = score_transaction(base_payload(amount=60_000.0), "alice", fraud_db)
    high = score_transaction(base_payload(amount=85_000.0), "alice", fraud_db)
    assert mid.risk_score > low.risk_score
    assert high.risk_score > mid.risk_score


def test_high_velocity_flag(fraud_db):
    """4+ transactions in the last hour should trigger the velocity flag."""
    now = datetime.datetime.utcnow()
    for i in range(4):
        ts = (now - datetime.timedelta(minutes=10 * i)).strftime("%Y-%m-%d %H:%M:%S")
        fraud_db.execute(
            """INSERT INTO transactions (transaction_id, username, recipient, amount, status, created_at)
               VALUES (?, 'alice', 'dave', 200, 'success', ?)""",
            (f"vel-{i}", ts)
        )
    fraud_db.commit()

    result = score_transaction(base_payload(amount=200.0), "alice", fraud_db)
    assert any("velocity" in f.lower() for f in result.risk_flags)


def test_rapid_fire_flag(fraud_db):
    """2+ transactions in the last 5 minutes should trigger the rapid-fire flag."""
    now = datetime.datetime.utcnow()
    for i in range(2):
        ts = (now - datetime.timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S")
        fraud_db.execute(
            """INSERT INTO transactions (transaction_id, username, recipient, amount, status, created_at)
               VALUES (?, 'alice', 'erin', 200, 'success', ?)""",
            (f"rf-{i}", ts)
        )
    fraud_db.commit()

    result = score_transaction(base_payload(amount=200.0), "alice", fraud_db)
    assert any("rapid-fire" in f.lower() for f in result.risk_flags)


def test_dormant_account_reactivation_flag(fraud_db):
    old_ts = (datetime.datetime.utcnow() - datetime.timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    fraud_db.execute(
        """INSERT INTO transactions (transaction_id, username, recipient, amount, status, created_at)
           VALUES ('old1', 'alice', 'frank', 300, 'success', ?)""",
        (old_ts,)
    )
    fraud_db.commit()

    result = score_transaction(base_payload(amount=300.0), "alice", fraud_db)
    assert any("inactive" in f.lower() for f in result.risk_flags)


# ── Location anomaly detection ────────────────────────────────────────────────

def test_first_location_is_trusted_not_flagged(fraud_db):
    """The very first location seen for a user becomes their baseline — not flagged."""
    result = score_transaction(base_payload(lat=28.6139, lon=77.2090), "alice", fraud_db)
    assert result.unusual_location is False


def test_far_away_location_is_flagged(fraud_db):
    """A transaction from >50km away from every known location should be flagged."""
    fraud_db.execute(
        "INSERT INTO known_locations (username, lat, lon, visit_count) VALUES ('alice', 28.6139, 77.2090, 3)"
    )
    fraud_db.commit()

    # Mumbai is ~1150km from Delhi — well past the 50km trust radius
    result = score_transaction(base_payload(lat=19.0760, lon=72.8777), "alice", fraud_db)
    assert result.unusual_location is True
    assert any("unusual location" in f.lower() for f in result.risk_flags)


def test_nearby_location_is_not_flagged(fraud_db):
    """A transaction within the 50km trust radius of a known location should NOT be flagged."""
    fraud_db.execute(
        "INSERT INTO known_locations (username, lat, lon, visit_count) VALUES ('alice', 28.6139, 77.2090, 3)"
    )
    fraud_db.commit()

    # Gurgaon is ~30km from Delhi — inside the trust radius
    result = score_transaction(base_payload(lat=28.4595, lon=77.0266), "alice", fraud_db)
    assert result.unusual_location is False

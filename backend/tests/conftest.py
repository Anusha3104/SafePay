"""
conftest.py — shared pytest fixtures for the SafePay test suite
=================================================================
Every test gets its OWN throwaway SQLite database file (via the
SAFEPAY_DB_PATH env var supported by models/database.py) so tests never
touch the real safepay.db and can't interfere with each other.
"""

import os
import sys
import uuid

import pytest

# Make "backend/" importable as the project root (routes.*, models.*, fraud.*)
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)


@pytest.fixture()
def app(tmp_path, monkeypatch):
    """
    A fresh Flask app wired to a fresh, isolated SQLite database.

    Required env vars are set BEFORE importing app.py's create_app(), since
    create_app() reads JWT_SECRET_KEY / CORS_ORIGINS / FLASK_DEBUG at call
    time (not import time), which is exactly what makes this fixture work
    without any module reloading.
    """
    db_path = tmp_path / f"safepay_test_{uuid.uuid4().hex}.db"
    monkeypatch.setenv("SAFEPAY_DB_PATH", str(db_path))
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-not-for-production-use-only")
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:8080")
    monkeypatch.setenv("FLASK_DEBUG", "false")

    # Import here (not at module scope) so the env vars above are guaranteed
    # to be in place the first time create_app() runs its config logic.
    from app import create_app

    flask_app = create_app()
    flask_app.config.update(TESTING=True)
    yield flask_app


@pytest.fixture()
def client(app):
    """Flask test client bound to the isolated test app/DB."""
    return app.test_client()


@pytest.fixture()
def db_conn(app):
    """
    Direct sqlite3 connection to the same test database, for tests that need
    to seed data (e.g. planting old transactions) that the API doesn't expose.
    """
    from models.database import _resolve_db_path
    import sqlite3

    conn = sqlite3.connect(_resolve_db_path())
    conn.row_factory = sqlite3.Row
    yield conn
    conn.close()


@pytest.fixture(autouse=True)
def _reset_in_memory_stores():
    """
    Clear the process-wide rate-limit / OTP dicts before each test.

    utils.security._rate_store and routes.auth._otp_store are module-level
    in-memory dicts (the same limitation the codebase itself flags as
    "replace with Redis in production" — see security.py). Because they are
    NOT reset when a new Flask app/test-DB fixture is created, a rate limit
    tripped in one test (e.g. 5 registrations/hour per IP) would otherwise
    silently carry over and fail unrelated later tests using the same
    client IP (127.0.0.1 in Flask's test client).
    """
    from utils.security import _rate_store
    _rate_store.clear()
    try:
        from routes.auth import _otp_store
        _otp_store.clear()
    except ImportError:
        pass
    yield


def register_and_login(client, username, password="TestPass123", email=None):
    """Helper: register a user and return their JWT access token."""
    email = email or f"{username}@example.com"
    resp = client.post("/register", json={
        "username": username, "email": email, "password": password
    })
    assert resp.status_code == 201, resp.get_json()

    resp = client.post("/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.get_json()
    return resp.get_json()["access_token"]


def credit_wallet(client, token, username, amount):
    """
    Helper: give a user a wallet balance using the demo Razorpay flow
    (no real Razorpay keys are configured in tests, so /create-order
    automatically falls back to a demo order which /verify-payment accepts
    without signature verification).
    """
    headers = {"Authorization": f"Bearer {token}"}
    resp = client.post("/create-order", json={"amount": amount}, headers=headers)
    assert resp.status_code == 200, resp.get_json()
    order_id = resp.get_json()["order_id"]
    assert order_id.startswith("order_DEMO_")

    resp = client.post("/verify-payment", json={
        "razorpay_order_id": order_id,
        "razorpay_payment_id": f"pay_DEMO_{uuid.uuid4().hex[:10]}",
        "razorpay_signature": "unused-in-demo-mode",
    }, headers=headers)
    assert resp.status_code == 200, resp.get_json()
    return resp.get_json()["new_balance"]

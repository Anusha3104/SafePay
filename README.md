# SafePay — Rule-Based Fraud Detection Payment System

A fintech demo application with a **rule-based fraud detection engine**,
JWT authentication, OTP step-up verification, Razorpay integration, and a
full single-page frontend.

> **Note on the fraud engine**: this project does *not* currently run an ML
> model in production. `fraud/fraud_engine.py` scores every transaction with
> a hand-tuned, additive rule engine — no ML inference happens at request
> time. See [Fraud Detection — How It Works](#fraud-detection--how-it-works)
> below for why, and [Future: ML Integration](#future-ml-integration) for
> what a real hybrid model would need.

---

## Architecture

```
safepay/
├── backend/
│   ├── app.py                ← Flask application factory
│   ├── requirements.txt
│   ├── requirements-dev.txt  ← pytest, for running the test suite
│   ├── fraud/
│   │   └── fraud_engine.py   ← Rule-based scoring engine (additive weighted rules)
│   ├── models/
│   │   └── database.py       ← Schema, init_db(), get_db()
│   ├── routes/
│   │   ├── auth.py           ← /register /login /me /balance /send-otp /verify-otp
│   │   ├── payments.py       ← /create-order /verify-payment /transfer /fraud-check /transactions
│   │   └── stats.py          ← /stats /fraud-stats /health
│   ├── utils/
│   │   └── security.py       ← PBKDF2 hashing, rate limiter, device fingerprint, validators
│   └── tests/                ← pytest suite (fraud engine + transfer, incl. concurrency)
└── frontend/
    └── index.html            ← Complete SPA (no build step required)
```

---

## Quick Start

### Prerequisites
- Python 3.10+
- pip

### 1. Backend

```bash
cd safepay/backend

# Create virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Required: JWT secret (the app refuses to start without this unless FLASK_DEBUG=true)
export JWT_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

# Required outside of local debug mode: comma-separated allow-list of frontend origins
export CORS_ORIGINS="http://localhost:8080"

# Optional: enable Flask debug mode + auto-generated JWT secret + permissive local CORS
# (defaults to OFF — never set this in production, it enables the Werkzeug debugger)
export FLASK_DEBUG=true

# Optional: Razorpay test keys (get from dashboard.razorpay.com)
export RAZORPAY_KEY_ID="rzp_test_your_key_here"
export RAZORPAY_KEY_SECRET="your_secret_here"

# Run
python app.py
# Server starts at http://127.0.0.1:5000
```

### 2. Frontend

```bash
cd safepay/frontend
python3 -m http.server 8080
# Open http://localhost:8080
```

Or just open `frontend/index.html` directly in your browser.

### 3. Running the tests

```bash
cd safepay/backend
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

Each test spins up its own throwaway SQLite database (via a `SAFEPAY_DB_PATH`
override in `tests/conftest.py`), so the suite never touches your real
`safepay.db` and tests can run in any order without interfering with each
other. Coverage includes:

- **`tests/test_fraud_engine.py`** — scoring-tier mapping (LOW/MEDIUM/HIGH/BLOCK),
  each individual rule trigger (new device, first-time recipient, round-amount
  structuring, large-amount tiers, velocity, rapid-fire, dormant account),
  and location-anomaly detection.
- **`tests/test_transfer.py`** — invalid recipient handling, self-transfer
  rejection, insufficient balance, a full happy-path transfer, OTP step-up
  and hard-block paths, and — importantly — a concurrency test that fires
  two simultaneous transfers against the same balance to confirm the
  double-spend fix actually holds under a race.

---

## API Reference

| Method | Endpoint         | Auth | Description                        |
|--------|-----------------|------|------------------------------------|
| GET    | `/health`        | —    | Health check + ML status           |
| POST   | `/register`      | —    | Create account                     |
| POST   | `/login`         | —    | Get JWT token                      |
| GET    | `/me`            | JWT  | Current user profile               |
| GET    | `/balance`       | JWT  | Current wallet balance             |
| POST   | `/create-order`  | JWT  | Create Razorpay order              |
| POST   | `/verify-payment`| JWT  | Verify signature + credit wallet   |
| POST   | `/transfer`      | JWT  | P2P wallet transfer (fraud-checked)|
| POST   | `/fraud-check`   | JWT  | Dry-run fraud score (no commit)    |
| GET    | `/transactions`  | JWT  | Transaction history                |
| GET    | `/stats`         | JWT  | Personal account statistics        |
| GET    | `/fraud-stats`   | JWT  | System-wide fraud analytics        |

### Example: Transfer

```bash
curl -X POST http://localhost:5000/transfer \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "amount": 1500,
    "recipient": "alice",
    "TransactionDT": 86400,
    "timezone": "Asia/Kolkata",
    "DeviceInfo": "Chrome 121",
    "id_33": "1920x1080",
    "lat": 26.9124,
    "lon": 75.7873
  }'
```

---

## Fraud Detection — How It Works

Every transfer is scored by `fraud/fraud_engine.py`, an **additive weighted
rule engine** — deterministic, auditable, and tunable without retraining
anything. There is no ML inference in this request path today.

### Rules and weights (from `fraud_engine.py`)

| Rule | Score Boost | Trigger Condition |
|------|:-----------:|-------------------|
| New device | **+15** | Device fingerprint never seen before for this user |
| First-time recipient | **+14** | User has no prior *successful* transfer to this recipient |
| Round-amount structuring | **+10** | Amount ≥ ₹5,000 and a round multiple of ₹1,000 |
| Unusual amount | **+20** | > 4× the user's 30-day average transaction amount |
| Large amount (₹50k–₹79,999) | **+14** | Absolute amount in this band |
| Large amount (₹80,000+) | **+22** | Absolute amount in this band |
| High velocity | **+24** | ≥ 4 transactions in the last 60 minutes |
| Rapid fire | **+22** | ≥ 2 transactions in the last 5 minutes |
| Recent failures | **+16** | ≥ 2 blocked/failed transactions in the last 24 hours |
| Late night | **+14** | Initiated between 23:00–04:59 UTC |
| Unusual location | **+32** | > 50 km from every location previously seen for this user |
| Dormant reactivation | **+18** | No successful transaction in ≥ 21 days |
| Multi-recipient fan-out | **+12** | ≥ 3 distinct recipients paid today |
| Escalating amounts | **+16** | Last 3 successful transfers strictly increasing, largest > 3× smallest |

Scores are additive and capped at 100 (with a floor of 5, so even a
completely clean transaction shows a small non-zero score).

### Scoring tiers & action

| Score | Level | Action |
|-------|-------|--------|
| 0–29 | 🟢 LOW | ✅ Approve normally |
| 30–54 | 🟡 MEDIUM | ⚠️ Approve, log as `suspicious`, shown as a warning |
| 55–74 | 🟠 HIGH | 🔐 Require email OTP verification before completing the transfer |
| ≥ 75 | 🔴 BLOCK | 🚫 Hard reject — no bypass, no money moves |

**Why rules instead of ML for v1?** Interpretability and auditability matter
a lot in fintech — every block/OTP decision here can be explained to a user
or a compliance reviewer as "rule X fired because Y", with no black box.
It's also immune to the ML cold-start problem: a fresh deployment has zero
historical fraud labels to train on, but rules work from day one.

### Future: ML integration

No training script or model artifact currently ships with this repo — the
`ml_score` field returned by the API is always `0.0`, kept only for
schema/API compatibility with a future hybrid design. (Earlier drafts of
this README described a `retrain_model.py` script and `fraud_model.pkl` /
`feature_schema.pkl` artifacts; those were aspirational and never actually
existed in this codebase, which is why that claim has been removed rather
than left as a stale promise.)

A real integration would need to:
1. Build a small training script that engineers lightweight, web-available
   features from `transactions` history (amount z-score vs. the user's
   30-day average, velocity counts, device-change flag — the same signals
   the rule engine already computes) rather than the full 432-feature
   IEEE-CIS/Vesta feature set, which needs card-network data this app
   doesn't have access to.
2. Train and serialize a model artifact, and actually load + call it from
   `fraud_engine.py` at request time.
3. Blend `rule_score` and `ml_score` (e.g. a weighted average) instead of
   using the rule score alone.
4. Log real outcomes (was a flagged transaction actually disputed or
   reversed?) to close the feedback loop and periodically recalibrate.

---

## Security

| Feature | Implementation |
|---------|----------------|
| Password storage | PBKDF2-SHA256, 310,000 iterations, 32-byte random salt |
| JWT sessions | HS256, 4-hour expiry. `JWT_SECRET_KEY` is **required** — the app refuses to start without it outside `FLASK_DEBUG=true` (no insecure hardcoded fallback) |
| CORS | Explicit `CORS_ORIGINS` allow-list (comma-separated). No wildcard `*` outside local `FLASK_DEBUG=true` |
| Debug mode | Off by default; opt in per-run with `FLASK_DEBUG=true` (never enable in production — it turns on the Werkzeug debugger) |
| Rate limiting | Login: 10/15min per IP; Register: 5/hr per IP; Transfer: 15/hr per user *(in-memory — see [Known Limitations](#known-limitations--production-todo))* |
| SQL injection | Parameterised queries throughout — no string interpolation |
| Transfer atomicity | Recipient existence is checked **before** any balance mutation; the whole transfer runs inside one `BEGIN IMMEDIATE` transaction; the balance debit is a single conditional `UPDATE ... WHERE balance >= ?` (not a Python read-then-write), so concurrent transfers can't double-spend — see `tests/test_transfer.py::test_concurrent_transfers_cannot_double_spend` |
| Device tracking | SHA-256 fingerprint (device+screen+timezone+UA) |
| Audit logging | Every login attempt recorded in `login_attempts`; every transfer attempt (including blocked ones) recorded in `transactions` |
| Security headers | X-Content-Type-Options, X-Frame-Options, Referrer-Policy |

---

## Razorpay Integration

```
User → /create-order {amount}
     ← {order_id, key_id, amount, currency}

User opens Razorpay modal with order_id
User pays → Razorpay success handler fires

User → /verify-payment {razorpay_order_id, razorpay_payment_id, razorpay_signature}
     ← {status: "success", new_balance}
```

HMAC-SHA256 signature verification:
```python
expected = hmac.new(
    RAZORPAY_KEY_SECRET.encode(),
    f"{order_id}|{payment_id}".encode(),
    hashlib.sha256
).hexdigest()
assert hmac.compare_digest(expected, received_signature)
```

**Test card**: 4111 1111 1111 1111, CVV: 123, any future expiry.

---

## Database Schema

```sql
users          (id, username, email, password, balance, created_at, last_login)
transactions   (id, transaction_id, username, recipient, amount, status,
                payment_method, risk_score, risk_level, risk_flags,
                ml_score, rule_score, device_hash, device_info,
                location_lat, location_lon, ip_address,
                razorpay_order_id, razorpay_payment_id, created_at)
known_devices  (id, username, device_hash, first_seen, last_seen)
login_attempts (id, username, ip_address, success, created_at)
razorpay_orders(id, order_id, username, amount, amount_paise,
                status, payment_id, created_at)
known_locations(id, username, lat, lon, label, visit_count,
                first_seen, last_seen)
```

---

## Known Limitations / Production TODO

Already addressed in this codebase (kept here so it's clear what's *done*,
not just what's outstanding):
- ✅ Required `JWT_SECRET_KEY`, no insecure hardcoded fallback
- ✅ `CORS_ORIGINS` explicit allow-list, no `*` wildcard outside debug mode
- ✅ `FLASK_DEBUG` off by default (Werkzeug debugger not exposed accidentally)
- ✅ Transfer recipient validated before any balance mutation
- ✅ Transfer is atomic (`BEGIN IMMEDIATE` + conditional `UPDATE`) — no double-spend under concurrency
- ✅ Email OTP step-up verification for HIGH-risk transactions

Still outstanding before this would be a real production deployment:

1. **PostgreSQL migration** — SQLite's `BEGIN IMMEDIATE` takes a *whole-database*
   write lock (no row-level locking), so transfers are safe but fully
   serialized. PostgreSQL + `SELECT ... FOR UPDATE` on just the two affected
   user rows would give the same safety with real concurrency. Needs
   `psycopg2` + connection pooling.
2. **Redis for rate limiting & OTP storage** — `_rate_store` and `_otp_store`
   in `utils/security.py` / `routes/auth.py` are plain in-process dicts. Fine
   for a single dev process; breaks across multiple gunicorn workers or a
   process restart. Move both to Redis with TTL keys.
3. **HTTPS** — required for the browser geolocation API in real deployments;
   terminate TLS with nginx/Caddy in front of the Flask app.
4. **Real Razorpay keys** — from [dashboard.razorpay.com](https://dashboard.razorpay.com); currently falls back to a demo order flow if Razorpay isn't reachable.
5. **Idempotency keys on `/transfer`** — a client-side double-click or retry
   can currently fire two separate transfer requests; a client-supplied
   idempotency key stored per-transaction would make retries safe.
6. **Add an actual ML scoring path** — see
   [Future: ML Integration](#future-ml-integration) above; nothing in this
   repo currently trains or loads a model.
7. **Stronger password hashing algorithm** — PBKDF2-SHA256 at 310k iterations
   meets the current OWASP minimum, but Argon2id is the modern preferred
   default if you're starting fresh.

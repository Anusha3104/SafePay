import os
import sys
import logging
import datetime

from flask import Flask, jsonify
from flask_jwt_extended import JWTManager
from flask_cors import CORS


# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-8s] %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("safepay.log", encoding="utf-8"),
    ],
)
log = logging.getLogger("safepay")


def create_app() -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)

    # Health check for deployment
    @app.get("/health")
    def health():
        return jsonify({"status": "ok"}), 200

    # Environment / runtime mode
    DEBUG = os.environ.get("FLASK_DEBUG", "false").strip().lower() in (
        "1", "true", "yes", "on"
    )

    # JWT configuration
    jwt_secret = os.environ.get("JWT_SECRET_KEY", "").strip()

    if not jwt_secret:
        if DEBUG:
            import secrets as _secrets

            jwt_secret = _secrets.token_hex(32)
            log.warning(
                "JWT_SECRET_KEY not set — generated a random secret for this "
                "DEBUG run only (tokens will be invalid after restart). "
                "Set JWT_SECRET_KEY before deploying."
            )
        else:
            raise RuntimeError(
                "JWT_SECRET_KEY environment variable is required. "
                "Generate one with: python3 -c "
                "\"import secrets; print(secrets.token_hex(32))\""
            )

    app.config["JWT_SECRET_KEY"] = jwt_secret
    app.config["JWT_ACCESS_TOKEN_EXPIRES"] = datetime.timedelta(hours=4)

    jwt = JWTManager(app)

    # JWT error handlers
    @jwt.unauthorized_loader
    def missing_token_cb(err):
        return jsonify({
            "msg": "Missing or invalid Authorization header"
        }), 401

    @jwt.invalid_token_loader
    def invalid_token_cb(err):
        return jsonify({"msg": "Invalid token"}), 401

    @jwt.expired_token_loader
    def expired_token_cb(jwt_header, jwt_payload):
        return jsonify({
            "msg": "Token has expired — please log in again"
        }), 401

    # Allowed frontend origins
    cors_origins_env = os.environ.get("CORS_ORIGINS", "").strip()

    if cors_origins_env:
        cors_origins = [
            origin.strip()
            for origin in cors_origins_env.split(",")
            if origin.strip()
        ]
    elif DEBUG:
        cors_origins = [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
        ]
        log.warning(
            "CORS_ORIGINS not set — defaulting to local dev origins "
            "(DEBUG mode only)."
        )
    else:
        cors_origins = []
        log.warning(
            "CORS_ORIGINS not set — no cross-origin requests will be "
            "allowed until it is configured."
        )

    CORS(
        app,
        resources={r"/*": {"origins": cors_origins}},
        supports_credentials=True,
    )

    # Security headers
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    # Database
    from models.database import init_db, close_db

    init_db()
    app.teardown_appcontext(close_db)

    # Register routes
    from routes.auth import auth_bp
    from routes.payments import payments_bp
    from routes.stats import stats_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(payments_bp)
    app.register_blueprint(stats_bp)

    log.info(
        "SafePay app created — routes registered "
        "(including health check and OTP email verification)"
    )

    return app


# Local development entry point
if __name__ == "__main__":
    app = create_app()

    debug = os.environ.get("FLASK_DEBUG", "false").strip().lower() in (
        "1", "true", "yes", "on"
    )
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))

    log.info(
        "SafePay backend starting on http://%s:%s (debug=%s)",
        host,
        port,
        debug,
    )

    app.run(host=host, port=port, debug=debug)
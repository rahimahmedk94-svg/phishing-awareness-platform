"""Phishing Awareness Training Platform - Flask application factory.

The factory wires together configuration, the database, the security layer
(CSRF + security headers) and the routes. Keeping this in one place makes it
easy to create isolated app instances for the automated tests.
"""
import logging
import os
import secrets
from datetime import timedelta

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from . import db, security


def _load_config(app: Flask, overrides: dict | None) -> None:
    env = os.environ.get("APP_ENV", "development").lower()
    is_production = env == "production"

    secret_key = os.environ.get("SECRET_KEY") or (overrides or {}).get("SECRET_KEY")
    if not secret_key:
        if is_production:
            raise RuntimeError("SECRET_KEY must be set when APP_ENV=production")
        # Development fallback: random per process, so sessions reset on restart.
        secret_key = secrets.token_hex(32)
        app.logger.warning("SECRET_KEY not set - using a random development key.")

    app.config.update(
        APP_ENV=env,
        SECRET_KEY=secret_key,
        DATABASE=os.environ.get(
            "DATABASE_PATH", os.path.join(app.instance_path, "phishing_awareness.db")
        ),
        # Reject request bodies larger than 32 KB (headers analyzer needs the most).
        MAX_CONTENT_LENGTH=32 * 1024,
        # Session cookie hardening.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=is_production,
        SESSION_COOKIE_NAME="pat_session",
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        # Send HSTS only when the site is served over HTTPS in production.
        ENABLE_HSTS=is_production,
        # Simple per-client rate limit for analyzer/quiz APIs.
        RATE_LIMIT_PER_MINUTE=int(os.environ.get("RATE_LIMIT_PER_MINUTE", "60")),
        # Static assets (CSS/JS/icons) may be cached by browsers for 1 hour.
        SEND_FILE_MAX_AGE_DEFAULT=3600,
    )
    if overrides:
        app.config.update(overrides)


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)
    _load_config(app, overrides)

    logging.basicConfig(level=logging.INFO)

    # Trust one reverse proxy (Render/Railway/etc.) for scheme + client IP, so
    # request.is_secure is correct behind the platform's TLS terminator.
    if app.config["APP_ENV"] == "production":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    security.init_app(app)

    from .routes import bp

    app.register_blueprint(bp)
    _register_error_handlers(app)
    return app


def _register_error_handlers(app: Flask) -> None:
    """Return generic messages only - never stack traces or internal details."""

    def _wants_json() -> bool:
        return request.path.startswith("/api/")

    @app.errorhandler(HTTPException)
    def handle_http_error(err: HTTPException):
        message = {
            400: "The request was invalid.",
            403: "The request was rejected.",
            404: "The requested resource was not found.",
            405: "This HTTP method is not allowed for this resource.",
            409: "This action conflicts with the current state.",
            413: "The submitted data is too large.",
            415: "Unsupported content type. Send JSON.",
            429: "Too many requests. Please slow down.",
        }.get(err.code or 500, "The request could not be completed.")
        # Our own aborts may carry a safe, user-facing description.
        if getattr(err, "safe_message", None):
            message = err.safe_message
        if _wants_json():
            return jsonify(error=message), err.code
        return render_template("error.html", code=err.code, message=message), err.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(err: Exception):
        app.logger.exception("Unhandled error")  # full detail goes to server logs only
        if _wants_json():
            return jsonify(error="An internal error occurred."), 500
        return render_template(
            "error.html", code=500, message="An internal error occurred."
        ), 500

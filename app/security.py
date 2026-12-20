"""Security layer: CSRF protection, security headers, rate limiting, validation.

Everything here is real enforcement code that runs on every request:

* CSRF   - synchronizer token stored in the signed session, required in the
           X-CSRF-Token header for every state-changing method; plus an
           Origin check when the browser sends one.
* Headers- strict Content-Security-Policy and the other OWASP-recommended
           response headers, added in an after_request hook.
* Input  - helpers that enforce type, length and character rules and raise a
           400 with a safe message when input is rejected.
"""
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from flask import Flask, abort, current_app, request, session
from werkzeug.exceptions import BadRequest, Forbidden, TooManyRequests

CSRF_SESSION_KEY = "_csrf_token"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Strict CSP: only our own scripts/styles, no inline code, no eval, no
# plugins, no framing, no external connections.
CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "manifest-src 'self'",
        "object-src 'none'",
        "frame-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
    ]
)

PERMISSIONS_POLICY = (
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
    "interest-cohort=()"
)


# --------------------------------------------------------------------------
# Safe error helper
# --------------------------------------------------------------------------
def reject(code: int, message: str):
    """Abort with an HTTP error whose message is safe to show to users."""
    exc_cls = {400: BadRequest, 403: Forbidden, 429: TooManyRequests}.get(code)
    if exc_cls is None:
        abort(code)
    exc = exc_cls()
    exc.safe_message = message
    raise exc


# --------------------------------------------------------------------------
# CSRF
# --------------------------------------------------------------------------
def get_csrf_token() -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
        session.permanent = True
    return token


def _origin_allowed() -> bool:
    """If the browser sent Origin (or Referer), it must match our own host."""
    source = request.headers.get("Origin") or request.headers.get("Referer")
    if not source:
        return True  # token check below still applies
    if source == "null":
        return False
    parts = urlsplit(source)
    return parts.netloc == request.host


def _csrf_protect() -> None:
    if request.method in SAFE_METHODS:
        return
    if current_app.config.get("CSRF_DISABLED"):
        return
    if not _origin_allowed():
        reject(403, "Cross-origin request blocked.")
    expected = session.get(CSRF_SESSION_KEY)
    supplied = request.headers.get(CSRF_HEADER, "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        reject(403, "Missing or invalid CSRF token. Reload the page and try again.")


# --------------------------------------------------------------------------
# Rate limiting (in-memory sliding window; per client IP)
# --------------------------------------------------------------------------
_rate_lock = threading.Lock()
_rate_hits: dict[str, deque] = defaultdict(deque)


def _rate_limit() -> None:
    if not request.path.startswith("/api/") or request.method in SAFE_METHODS:
        return
    limit = current_app.config.get("RATE_LIMIT_PER_MINUTE", 60)
    if limit <= 0:
        return
    key = request.remote_addr or "unknown"
    now = time.monotonic()
    with _rate_lock:
        hits = _rate_hits[key]
        while hits and now - hits[0] > 60:
            hits.popleft()
        if len(hits) >= limit:
            reject(429, "Too many requests. Please wait a minute and try again.")
        hits.append(now)


def reset_rate_limits() -> None:
    with _rate_lock:
        _rate_hits.clear()


# --------------------------------------------------------------------------
# Security headers
# --------------------------------------------------------------------------
def _set_security_headers(response):
    h = response.headers
    h["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = PERMISSIONS_POLICY
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    if current_app.config.get("ENABLE_HSTS") and request.is_secure:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/static/"):
        h["Cache-Control"] = "public, max-age=3600"
    else:
        # Pages and API responses contain per-session data: never cache them.
        h["Cache-Control"] = "no-store"
        h["Pragma"] = "no-cache"
    # Do not advertise server software/version.
    h.pop("Server", None)
    return response


def init_app(app: Flask) -> None:
    app.before_request(_rate_limit)
    app.before_request(_csrf_protect)
    app.after_request(_set_security_headers)
    app.jinja_env.globals["csrf_token"] = get_csrf_token


# --------------------------------------------------------------------------
# Input validation helpers
# --------------------------------------------------------------------------
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
DISPLAY_NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{1,30}$")
SCENARIO_ID_RE = re.compile(r"^[a-z0-9\-]{1,40}$")


def json_body() -> dict:
    """Return the JSON object body or reject the request."""
    if not request.is_json:
        abort(415)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        reject(400, "Request body must be a JSON object.")
    return data


def require_string(data: dict, field: str, *, max_len: int, min_len: int = 1,
                   allow_newlines: bool = False, required: bool = True) -> str | None:
    value = data.get(field)
    if value is None:
        if required:
            reject(400, f"'{field}' is required.")
        return None
    if not isinstance(value, str):
        reject(400, f"'{field}' must be text.")
    if not allow_newlines and ("\n" in value or "\r" in value):
        reject(400, f"'{field}' must be a single line.")
    if _CONTROL_CHARS.search(value):
        reject(400, f"'{field}' contains control characters that are not allowed.")
    value = value.strip()
    if len(value) < min_len:
        reject(400, f"'{field}' cannot be empty.")
    if len(value) > max_len:
        reject(400, f"'{field}' must be at most {max_len} characters.")
    return value


def require_choice(data: dict, field: str, choices: set[str]) -> str:
    value = data.get(field)
    if not isinstance(value, str) or value not in choices:
        reject(400, f"'{field}' must be one of: {', '.join(sorted(choices))}.")
    return value

"""Security test suite. Each test maps to an item in the vulnerability checklist
(docs/SECURITY.md and docs/Vulnerability_Checklist.pdf)."""
import json
import pathlib
import random
import re
import string

import pytest

from app import create_app, db
from app.scenarios import SCENARIOS
from tests.conftest import ApiClient, get_csrf

ROOT = pathlib.Path(__file__).resolve().parents[1]
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "javascript:alert(document.cookie)",
    "<svg/onload=alert(1)>",
    "'-alert(1)-'",
]
SQLI_PAYLOADS = [
    "' OR '1'='1", "1; DROP TABLE attempts;--", "\" OR \"\"=\"", "admin'--",
    "1' UNION SELECT sql FROM sqlite_master--",
]


# =========================================================== 1. XSS
@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_xss_display_name_rejected(api, payload):
    r = api.post("/api/quiz/start", {"display_name": payload})
    assert r.status_code == 400
    assert payload not in r.get_data(as_text=True) or r.is_json


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_xss_in_url_analyzer_is_returned_as_json_data_only(api, payload):
    r = api.post("/api/analyze/url", {"url": "https://example.com/" + payload.replace(" ", "")})
    assert r.content_type.startswith("application/json")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    if r.status_code == 200:
        # Text is data inside JSON, never HTML; the browser renders it with textContent.
        assert r.get_json()["submitted_url"].endswith(payload.replace(" ", ""))


def test_xss_in_header_analyzer_returned_as_json(api):
    raw = 'From: "<script>alert(1)</script>" <a@evil.example>\nSubject: <img src=x onerror=alert(1)>'
    r = api.post("/api/analyze/headers", {"headers": raw})
    assert r.status_code == 200 and r.content_type.startswith("application/json")
    assert r.get_json()["fields"]["subject"] == "<img src=x onerror=alert(1)>"


def test_xss_reflected_in_error_pages_is_escaped(client):
    r = client.get("/<script>alert(1)</script>")
    assert r.status_code == 404
    assert b"<script>alert(1)</script>" not in r.data


def test_xss_frontend_never_uses_dangerous_sinks():
    """Static check: no innerHTML/outerHTML/insertAdjacentHTML/document.write/eval in our JS."""
    pattern = re.compile(r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new Function)\b")
    for js in (ROOT / "app/static/js").glob("*.js"):
        code = "\n".join(l for l in js.read_text().splitlines() if not l.strip().startswith(("*", "/*", "//")))
        assert not pattern.search(code), f"dangerous sink in {js.name}"


def test_xss_templates_have_no_inline_scripts_or_handlers():
    for tpl in (ROOT / "app/templates").glob("*.html"):
        html = tpl.read_text()
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), tpl.name
        assert not re.search(r"\son[a-z]+\s*=", html), tpl.name
        assert "|safe" not in html, tpl.name
        assert not re.search(r"\sstyle\s*=", html), tpl.name


# ===================================================== 2. SQL injection
@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_sqli_scenario_id_rejected(api, payload):
    api.post("/api/quiz/start", {})
    r = api.post("/api/quiz/answer", {"scenario_id": payload, "choice": "phishing"})
    assert r.status_code == 400


@pytest.mark.parametrize("payload", SQLI_PAYLOADS)
def test_sqli_display_name_rejected(api, payload):
    assert api.post("/api/quiz/start", {"display_name": payload}).status_code == 400


def test_sqli_parameterized_queries_store_payload_literally(app):
    """Even if validation were bypassed, the DB layer treats input as data."""
    payload = "Robert'); DROP TABLE attempts;--"
    with app.app_context():
        attempt_id = db.create_attempt("learner-x", payload)
        row = db.get_attempt(attempt_id, "learner-x")
        assert row["display_name"] == payload
        assert db.get_attempt(attempt_id, "' OR '1'='1") is None
        tables = {r[0] for r in db.get_db().execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"attempts", "answers"} <= tables


def test_sqli_no_string_formatted_sql_in_code():
    src = (ROOT / "app/db.py").read_text()
    assert not re.search(r"execute\(\s*f[\"']", src)
    assert ".format(" not in src and "% (" not in src


# ============================================================ 3. CSRF
def test_csrf_missing_token_blocked(client):
    client.get("/")
    r = client.post("/api/quiz/start", json={})
    assert r.status_code == 403 and "CSRF" in r.get_json()["error"]


def test_csrf_wrong_token_blocked(client):
    client.get("/")
    r = client.post("/api/quiz/start", json={}, headers={"X-CSRF-Token": "forged-token"})
    assert r.status_code == 403


def test_csrf_token_from_other_session_blocked(app):
    attacker = app.test_client()
    victim = app.test_client()
    attacker_token = get_csrf(attacker)
    get_csrf(victim)
    r = victim.post("/api/quiz/start", json={}, headers={"X-CSRF-Token": attacker_token})
    assert r.status_code == 403


def test_csrf_cross_origin_blocked_even_with_token(client):
    token = get_csrf(client)
    r = client.post("/api/quiz/start", json={},
                    headers={"X-CSRF-Token": token, "Origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/api/quiz/start", json={}, headers={"X-CSRF-Token": token, "Origin": "null"})
    assert r.status_code == 403


def test_csrf_valid_token_and_same_origin_allowed(client):
    token = get_csrf(client)
    r = client.post("/api/quiz/start", json={},
                    headers={"X-CSRF-Token": token, "Origin": "http://localhost"})
    assert r.status_code == 201


@pytest.mark.parametrize("path", ["/api/quiz/start", "/api/quiz/answer", "/api/quiz/finish",
                                  "/api/analyze/url", "/api/analyze/headers"])
def test_csrf_enforced_on_every_post_endpoint(client, path):
    client.get("/")
    assert client.post(path, json={}).status_code == 403


def test_csrf_form_post_from_other_site_blocked(client):
    """Simulates a classic <form> CSRF attack (form-encoded, no custom header)."""
    client.get("/")
    r = client.post("/api/quiz/start", data={"display_name": "x"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


# ============================================ 4. Input validation bypass
def test_validation_rejects_non_json(api):
    r = api.client.post("/api/analyze/url", data="url=http://x.com",
                        headers={"X-CSRF-Token": api.token, "Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415


@pytest.mark.parametrize("body", [[], "string", 123, None])
def test_validation_rejects_non_object_json(api, body):
    r = api.client.post("/api/analyze/url", data=json.dumps(body),
                        headers={"X-CSRF-Token": api.token, "Content-Type": "application/json"})
    assert r.status_code == 400


def test_validation_rejects_invalid_json(api):
    r = api.client.post("/api/analyze/url", data="{bad json",
                        headers={"X-CSRF-Token": api.token, "Content-Type": "application/json"})
    assert r.status_code == 400


@pytest.mark.parametrize("body", [{"url": 123}, {"url": ["x"]}, {"url": {"a": 1}}, {}, {"url": ""},
                                  {"url": "a" * 2049}, {"url": "http://a.com/\x00"}])
def test_validation_url_field(api, body):
    assert api.post("/api/analyze/url", body).status_code == 400


@pytest.mark.parametrize("body", [{"scenario_id": "fake-login-alert", "choice": "maybe"},
                                  {"scenario_id": "fake-login-alert", "choice": True},
                                  {"scenario_id": "does-not-exist", "choice": "phishing"},
                                  {"scenario_id": 5, "choice": "phishing"},
                                  {"choice": "phishing"}])
def test_validation_answer_fields(api, body):
    api.post("/api/quiz/start", {})
    assert api.post("/api/quiz/answer", body).status_code == 400


def test_validation_display_name_rules(api):
    assert api.post("/api/quiz/start", {"display_name": "A" * 31}).status_code == 400
    assert api.post("/api/quiz/start", {"display_name": "line\nbreak"}).status_code == 400
    assert api.post("/api/quiz/start", {"display_name": "Valid Name_1.0"}).status_code == 201


def test_validation_oversized_body_rejected(api):
    r = api.post("/api/analyze/headers", {"headers": "X-A: " + "a" * 40000})
    assert r.status_code == 413


def test_score_cannot_be_tampered_with(api):
    """Extra client-supplied fields like 'correct' or 'points' are ignored."""
    api.post("/api/quiz/start", {})
    r = api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "legitimate",
                                      "correct": True, "points": 1000}).get_json()
    assert r["correct"] is False and r["summary"]["points"] == 0


# ============================================= 5. Malformed URL handling
@pytest.mark.parametrize("url", ["http://[::1", "http://:80", "http://host:99999/", "http:///path",
                                 "https://exa mple.com", "ht!tp://x", "//", "http://-/", "%%%%",
                                 "http://" + "a." * 200 + "com"])
def test_malformed_urls_return_4xx_or_analysis_never_500(api, url):
    r = api.post("/api/analyze/url", {"url": url})
    assert r.status_code in (200, 400)
    assert "error" in r.get_json() or "risk_level" in r.get_json()


def test_url_fuzz_never_500(api):
    rng = random.Random(1337)
    alphabet = string.printable.replace("\n", "").replace("\r", "") + "äöü€🙂"
    for _ in range(300):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 120)))
        r = api.post("/api/analyze/url", {"url": s})
        assert r.status_code in (200, 400), s


# ======================================== 6. Malformed header handling
def test_header_fuzz_never_500(api):
    rng = random.Random(42)
    alphabet = string.ascii_letters + string.digits + ":;<>@\"'()[]=. \t\n-_/\\"
    for _ in range(300):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 600)))
        r = api.post("/api/analyze/headers", {"headers": s})
        assert r.status_code in (200, 400), s


def test_header_with_control_chars_rejected(api):
    assert api.post("/api/analyze/headers", {"headers": "From: a@b.c\x00\x07"}).status_code == 400


# ======================== 7. Access control / session isolation
def test_sessions_cannot_see_each_others_attempts(app):
    alice = ApiClient(app.test_client())
    bob = ApiClient(app.test_client())
    alice.post("/api/quiz/start", {"display_name": "Alice"})
    for s in SCENARIOS:
        alice.post("/api/quiz/answer", {"scenario_id": s["id"], "choice": "phishing"})
    alice.post("/api/quiz/finish")
    assert bob.get("/api/history").get_json()["history"] == []
    assert bob.get("/api/results/latest").get_json()["available"] is False
    assert bob.get("/api/quiz/state").get_json()["active"] is False


def test_tampered_session_cookie_is_rejected(app):
    c = app.test_client()
    api = ApiClient(c)
    api.post("/api/quiz/start", {"display_name": "Alice"})
    cookie = c.get_cookie("pat_session")
    c.set_cookie("pat_session", cookie.value[:-4] + "AAAA")
    # The forged cookie fails signature verification -> treated as a new empty session.
    assert c.get("/api/quiz/state").get_json()["active"] is False
    assert c.post("/api/quiz/finish", json={}, headers={"X-CSRF-Token": api.token}).status_code == 403


def test_attempt_id_from_other_learner_not_accessible(app):
    with app.app_context():
        other = db.create_attempt("someone-else", None)
        assert db.get_attempt(other, "attacker") is None


# ============================================ 8. Security headers / CSP
EXPECTED_CSP_DIRECTIVES = {
    "default-src": "'none'", "script-src": "'self'", "style-src": "'self'",
    "img-src": "'self' data:", "object-src": "'none'", "frame-src": "'none'",
    "frame-ancestors": "'none'", "base-uri": "'none'", "form-action": "'self'",
    "connect-src": "'self'",
}


@pytest.mark.parametrize("path", ["/", "/simulator", "/api/scenarios", "/static/css/style.css", "/nope"])
def test_security_headers_present_everywhere(client, path):
    r = client.get(path)
    csp = r.headers["Content-Security-Policy"]
    directives = dict(d.strip().split(" ", 1) for d in csp.split(";"))
    for name, value in EXPECTED_CSP_DIRECTIVES.items():
        assert directives[name] == value, name
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "no-referrer"
    assert "camera=()" in r.headers["Permissions-Policy"]
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "Strict-Transport-Security" not in r.headers  # dev over HTTP


def test_sensitive_responses_not_cached(client):
    assert client.get("/api/quiz/state").headers["Cache-Control"] == "no-store"
    assert client.get("/dashboard").headers["Cache-Control"] == "no-store"
    assert "max-age" in client.get("/static/css/style.css").headers["Cache-Control"]


def test_hsts_sent_in_production_over_https(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "prod-test-key")
    prod = create_app({"DATABASE": str(tmp_path / "p.db")})
    c = prod.test_client()
    r = c.get("/", base_url="https://phishguard.example", headers={"X-Forwarded-Proto": "https"})
    assert r.headers["Strict-Transport-Security"].startswith("max-age=31536000")
    cookie = r.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_production_requires_secret_key(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        create_app({"DATABASE": str(tmp_path / "p.db")})


def test_session_cookie_flags_dev(client):
    cookie = client.get("/").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


# ======================================= Additional protections
@pytest.mark.parametrize("method,path", [("get", "/api/quiz/start"), ("get", "/api/analyze/url"),
                                         ("put", "/api/quiz/answer"), ("delete", "/api/history"),
                                         ("post", "/api/scenarios"), ("patch", "/")])
def test_only_allowed_http_methods(api, method, path):
    fn = getattr(api.client, method)
    r = fn(path, headers={"X-CSRF-Token": api.token}, json={})
    assert r.status_code == 405


def test_errors_do_not_leak_internals(app):
    @app.get("/api/boom")
    def boom():
        raise ValueError("secret internal detail /etc/passwd")

    r = app.test_client().get("/api/boom")
    assert r.status_code == 500
    body = r.get_data(as_text=True)
    assert "secret internal detail" not in body and "Traceback" not in body
    assert r.get_json() == {"error": "An internal error occurred."}


def test_rate_limiting(tmp_path):
    limited = create_app({"SECRET_KEY": "k", "DATABASE": str(tmp_path / "r.db"), "RATE_LIMIT_PER_MINUTE": 5})
    api = ApiClient(limited.test_client())
    codes = [api.post("/api/analyze/url", {"url": "https://example.com"}).status_code for _ in range(7)]
    assert codes[:5] == [200] * 5 and codes[5:] == [429, 429]


def test_analyzer_never_makes_network_calls(api, monkeypatch):
    import socket

    def no_network(*a, **k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    assert api.post("/api/analyze/url", {"url": "https://bit.ly/abc"}).status_code == 200


def test_debug_mode_off_by_default(app):
    assert app.debug is False

# Security Documentation — PhishGuard Academy

Phishing Awareness Training Platform · Internlytic Technologies · Cyber Security & Secure Coding · Track #05

This document describes the application's architecture, the security controls that are **actually implemented in code**, how they were tested, the results, and the remaining limitations. Every result below comes from tests that were run (see `docs/test_results.txt` and `docs/browser_check_results.json`).

---

## 1. Architecture

```
Browser (HTML/CSS/vanilla JS, rendered with textContent only)
   │  HTTPS · JSON · X-CSRF-Token header · signed session cookie
   ▼
Flask app (gunicorn)
   ├─ before_request: rate limit → CSRF + Origin check
   ├─ routes.py: 8 pages (GET only) + JSON API (validated input)
   │     ├─ scenarios.py   (answer key never sent before answering)
   │     ├─ scoring.py     (server-side scoring)
   │     ├─ url_analyzer.py    (offline – no network access)
   │     └─ header_analyzer.py (tolerant parser – never crashes)
   ├─ db.py: SQLite, parameterized queries only
   ├─ after_request: CSP + security headers + cache policy
   └─ error handlers: generic messages, no stack traces
```

**Data stored:** an anonymous random learner ID (in the signed cookie), optional display name, quiz answers and timestamps. No passwords, emails or personal data are collected, so there is no authentication system to attack. That is a deliberate data-minimisation choice.

**Trust boundaries:** all request data (JSON bodies, headers, cookies, URL paths) is treated as untrusted. The analyzers treat submitted URLs and headers purely as text.

---

## 2. Implemented security controls

### 2.1 Input validation and sanitization (`app/security.py`, `routes.py`, analyzers)

| Input | Rules enforced on the server |
|---|---|
| Any POST body | Must be `application/json` (else **415**); must parse as a JSON **object** (else **400**); max request size **32 KB** (`MAX_CONTENT_LENGTH`, else **413**). |
| `display_name` | Optional string, ≤ 30 chars, allow-list regex `^[A-Za-z0-9 _.\-]{1,30}$`, single line. |
| `scenario_id` | String, regex `^[a-z0-9\-]{1,40}$` **and** must exist in the scenario set. |
| `choice` | Must be exactly `phishing` or `legitimate`. |
| `url` | String, 1–2048 chars, no whitespace/control characters; only `http`/`https` analysed (dangerous `javascript:`/`data:`/`file:`/`vbscript:` reported as High risk without parsing); host characters and length validated; invalid ports rejected. |
| `headers` | String, 1–20,000 chars, ≤ 400 lines, no control characters except tab/newline. |

Unknown extra fields (for example `"correct": true` or `"points": 1000`) are ignored. Validation errors return a safe, generic JSON message and HTTP 4xx.

**Sanitization approach:** input is **validated and rejected** rather than silently modified. Output is **encoded for its context**: Jinja2 auto-escaping on the server, and in the browser all dynamic values are inserted with `textContent` or `createTextNode`. There is no use of `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function` (enforced by an automated test).

### 2.2 XSS prevention (defence in depth)

1. Allow-list validation for stored values (display name).
2. Context-aware output encoding (Jinja auto-escape and `textContent`).
3. API responses are `application/json` with `X-Content-Type-Options: nosniff`, so they cannot be sniffed as HTML.
4. Templates contain no inline `<script>`, no `on*=` handlers, no `style=` attributes and no `|safe` filters (automated test).
5. Strict CSP blocks inline and injected scripts even if a bug slipped through. This was verified in a real browser: an injected `<script>` did not run and Chrome logged a CSP violation.
6. Scenario links are rendered as **inert text** (no `<a>` elements), so users can't click through to anything.

### 2.3 CSRF protection (`app/security.py`)

- **Synchronizer token:** a 256-bit random token (`secrets.token_urlsafe(32)`) is stored in the signed session and rendered into `<meta name="csrf-token">`.
- Every non-safe method (POST/PUT/PATCH/DELETE) must send it in the **`X-CSRF-Token`** header. It is compared with `hmac.compare_digest` (constant time).
- **Origin/Referer check:** if the browser sends `Origin` (or `Referer`), it must match the app's host; `Origin: null` is rejected.
- **Cookies:** `SameSite=Strict`, `HttpOnly`, `Secure` in production.
- Because requests must be JSON with a custom header, a classic cross-site HTML `<form>` cannot produce a valid request.

### 2.4 Content Security Policy

Sent as an HTTP response header on **every** response (pages, API, static files, errors):

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
font-src 'self'; connect-src 'self'; manifest-src 'self'; object-src 'none';
frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
```

- No `unsafe-inline` and no `unsafe-eval`. All JS and CSS are external files served from the same origin.
- `default-src 'none'` means everything not explicitly allowed is blocked.
- `frame-ancestors 'none'` blocks click-jacking; `base-uri 'none'` blocks `<base>` injection; `object-src 'none'` blocks plugins.
- Dynamic widths (progress bar, score ring) use the CSSOM (`element.style`), which CSP permits, rather than inline `style` attributes.
- The policy is strict in practice: Playwright's own `eval`-based `wait_for_function` helper was **blocked** by it during testing.

### 2.5 Additional security headers

| Header | Value | Purpose |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Stop MIME sniffing |
| `X-Frame-Options` | `DENY` | Legacy click-jacking protection (with CSP `frame-ancestors`) |
| `Referrer-Policy` | `no-referrer` | Don't leak URLs to other sites |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()` | Disable powerful browser features |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolate the browsing context |
| `Cross-Origin-Resource-Policy` | `same-origin` | Prevent cross-origin embedding of responses |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Sent only in production **over HTTPS** |
| `Cache-Control` | `no-store` (pages + API) / `public, max-age=3600` (static) | Per-session data is never cached |

### 2.6 Other protections

- **SQL injection:** every query in `db.py` uses `?` placeholders. A test confirms no f-strings, `.format()` or `%` formatting in SQL.
- **Session management:** Flask signed cookies (HMAC with `SECRET_KEY`), `HttpOnly`, `SameSite=Strict`, 7-day lifetime, `Secure` in production. Tampered cookies fail verification and are treated as a new empty session.
- **Secrets & configuration:** `SECRET_KEY` comes from the environment. In production the app **refuses to start** without it. `.env` is git-ignored and debug mode is off by default.
- **Error handling:** custom handlers return generic messages. Stack traces go only to server logs.
- **HTTP methods:** each route accepts only the methods it needs. Anything else returns **405**.
- **Rate limiting:** in-memory sliding window, default 60 POST API requests per minute per client IP (**429** when exceeded).
- **Business-logic integrity:** the answer key is never sent before answering; scoring is computed on the server from stored answers; each scenario can be answered once per attempt (DB primary key, **409** on repeat); finished attempts cannot be modified.
- **Safe analysis:** the URL analyzer performs no DNS lookups or HTTP requests (verified by a test that makes network calls raise). The header parser is fuzz-tested.
- **Passwords:** the app has no login, so no passwords are stored. If accounts were added, passwords should be hashed with `werkzeug.security.generate_password_hash` (scrypt/pbkdf2).

---

## 3. Testing methodology

| Method | Tool | Scope |
|---|---|---|
| Automated functional tests | pytest + Flask test client | All features, scoring maths, category boundaries, analyzers |
| Automated security tests | pytest | XSS, SQLi, CSRF, validation, malformed input, fuzzing (600 random inputs), access control, headers, methods, error leakage, rate limiting |
| Static checks | pytest (regex over source) | No dangerous DOM sinks, no inline scripts/handlers/styles, no string-built SQL |
| End-to-end browser tests | Playwright + headless Google Chrome against gunicorn | Real user flows, XSS execution checks (dialog listener), CSP enforcement, console errors, mobile layout |
| Manual header inspection | `curl -I` | Confirmed header values on the running server |

**Result: 164/164 pytest tests passed (71 functional, 93 security) and 20/20 browser checks passed.**

> **OWASP ZAP:** not run in this build environment (no ZAP installation or outbound network). To run a baseline scan against your deployed URL:
> `docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://<your-app-url>`
> Record any alerts and their handling in this section before you submit.

---

## 4. Test results

| # | Vulnerability / control | Procedure | Expected | Actual | Status |
|---|---|---|---|---|---|
| 1 | Stored/reflected XSS – display name | POST 5 payloads (`<script>`, `<img onerror>`, `javascript:`, `<svg onload>`, quote-break) | 400, not stored | 400 for all | Pass |
| 2 | XSS – URL analyzer output | Submit URLs containing script payloads; render in Chrome | JSON data only; rendered as text; no script runs | `application/json` + nosniff; displayed as text; no dialog fired | Pass |
| 3 | XSS – header analyzer output | Headers with `<script>`/`<img onerror>` in From/Subject; render in Chrome | Text only, no execution | No `<img>`/`<script>` nodes created; no dialog | Pass |
| 4 | XSS – error page reflection | GET `/<script>alert(1)</script>` | Payload not reflected | 404 page without payload | Pass |
| 5 | XSS – dangerous sinks / inline code | Static scan of JS and templates | None present | None found | Pass |
| 6 | CSP enforcement | Inject inline `<script>` in a live page | Blocked + violation logged | Did not execute; violation logged | Pass |
| 7 | SQL injection – API fields | SQLi payloads in `scenario_id` and `display_name` | 400 | 400 for all | Pass |
| 8 | SQL injection – DB layer | Store `Robert'); DROP TABLE attempts;--` directly; query with `' OR '1'='1` | Stored literally; no extra rows; tables intact | As expected | Pass |
| 9 | CSRF – missing token | POST without `X-CSRF-Token` to all 5 POST endpoints | 403 | 403 | Pass |
| 10 | CSRF – forged / cross-session token | Wrong token; another session's token | 403 | 403 | Pass |
| 11 | CSRF – cross-origin | Valid token + `Origin: https://evil.example` / `null`; form-encoded POST | 403 | 403 | Pass |
| 12 | Input validation bypass | Non-JSON (415), arrays/strings/null (400), invalid JSON, wrong types, empty, > 2048 chars, NUL bytes, > 32 KB body (413), invalid choice/scenario | Rejected with safe message | All rejected as expected | Pass |
| 13 | Score tampering | Send `correct:true, points:1000` with wrong answer; re-answer a scenario | Ignored; 409 on repeat | Score 0; 409 | Pass |
| 14 | Malformed URL handling | 10 malformed URLs + 300 random fuzz strings | 200 or 400, never 500 | No 500s | Pass |
| 15 | Malformed header handling | Malformed samples + 300 random fuzz inputs + control chars | 200/400, never crash | No 500s; control chars → 400 | Pass |
| 16 | Unauthorized access / session isolation | Second browser session queries history/results/state; tampered cookie; cross-learner attempt lookup | No access to other data | Empty results; tampered cookie rejected | Pass |
| 17 | Security headers | Check CSP directives and all headers on pages, API, static, 404 | Present and correct | Present and correct | Pass |
| 18 | HSTS + Secure cookies | Production config over HTTPS | HSTS sent; `Secure; HttpOnly; SameSite=Strict` | As expected | Pass |
| 19 | Cache control | API/pages vs static | `no-store` / `max-age` | As expected (after fix F-1) | Pass |
| 20 | HTTP method restriction | GET on POST APIs, PUT/DELETE/PATCH | 405 | 405 | Pass |
| 21 | Error information leakage | Force an internal exception | Generic 500, no trace | `{"error":"An internal error occurred."}` | Pass |
| 22 | Rate limiting | 7 requests with limit 5/min | 5×200 then 429 | As expected | Pass |
| 23 | Safe URL analysis (no SSRF) | Block sockets, analyse a shortener URL | No network activity | No network call attempted | Pass |
| 24 | Production secret enforcement | Start with `APP_ENV=production`, no `SECRET_KEY` | Refuses to start | `RuntimeError` | Pass |

### Issues found during development and remediated

| ID | Finding | Remediation | Verified by |
|---|---|---|---|
| F-1 | Static files were served with `Cache-Control: no-cache` instead of the intended policy because Flask's default overrode it. | Set `SEND_FILE_MAX_AGE_DEFAULT=3600`; headers hook sets the static policy explicitly. | `test_sensitive_responses_not_cached` |
| F-2 | URL/header analyzer missed look-alikes with extra words (`paypa1-secure.com`). | Each hyphen-separated part of the domain is now checked for homoglyph/typo matches. | `test_header_phishing_sample` |
| F-3 | False positive: the real Microsoft domain `login.microsoftonline.com` was flagged. | Added official domain lists for major brands. | `test_url_legitimate_low` |
| F-4 | False positive: `support-team` matched the brand "steam". | Fuzzy matching now only applies to domain parts of 5+ characters. | Manual + unit checks |

---

## 5. Security limitations

- **Heuristics are not guarantees.** The URL and header analyzers can miss new techniques (false negatives) and flag unusual legitimate links (false positives). They use a small offline brand list and a subset of the Public Suffix List, and they do not check reputation or blocklist services.
- **Header analysis trusts the pasted text.** Anyone can forge headers, including `Authentication-Results`. SPF/DKIM/DMARC passing does not prove a sender is trustworthy.
- **Rate limiting is in-memory and per process.** With several gunicorn workers each one counts separately, and counts reset on restart. A production system should use a shared store (for example Redis) or the hosting platform's limits.
- **Anonymous sessions:** progress is tied to a browser cookie. Clearing cookies starts a new learner, and there is no cross-device history.
- **SQLite on free hosting** may be wiped on restart and is not designed for high write concurrency.
- **OWASP ZAP** was not run in this build environment (see §3). A baseline scan against the deployed site is recommended before submission.
- `X-Frame-Options` is legacy and is kept for older browsers; CSP `frame-ancestors` is the modern control.

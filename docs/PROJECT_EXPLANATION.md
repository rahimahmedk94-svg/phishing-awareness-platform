# Project Explanation Guide

The internship rules allow AI tools for guidance but require that you **understand and can explain the whole project**. This guide covers each major component: what it does, how it works, why it is needed, why it matters for security, and how it was tested. Read it together with the code, and practise explaining each part in your own words.

---

## 1. Application factory — `app/__init__.py`
- **What:** builds the Flask app: configuration, database, security layer, routes and error handlers.
- **How:** `create_app()` reads environment variables (`APP_ENV`, `SECRET_KEY`, `DATABASE_PATH`), sets cookie flags and the 32 KB request size limit, and registers everything else. In production it wraps the app in `ProxyFix` so `request.is_secure` is correct behind the hosting platform's HTTPS proxy.
- **Why:** one place to configure the app, and tests can build isolated copies with a temporary database.
- **Security:** refuses to start in production without a `SECRET_KEY`; error handlers return generic messages so stack traces never reach users (OWASP A05 Security Misconfiguration).
- **Tested by:** `test_production_requires_secret_key`, `test_errors_do_not_leak_internals`, `test_debug_mode_off_by_default`.

## 2. Security layer — `app/security.py`
- **What:** CSRF protection, security headers/CSP, rate limiting and input-validation helpers.
- **How:**
  - `before_request` hooks run on every request. `_rate_limit` counts POSTs per IP in a 60-second window. `_csrf_protect` checks the Origin and compares the `X-CSRF-Token` header with the token in the session using `hmac.compare_digest` (constant time, so timing reveals nothing).
  - The `after_request` hook `_set_security_headers` adds the CSP and the other headers to every response.
  - `require_string` / `require_choice` / `json_body` enforce type, length and allowed values, and raise a 400 with a safe message otherwise.
- **Why:** browsers send cookies automatically, so without CSRF tokens another website could make a logged-in browser submit requests. The CSP is a second line of defence against XSS.
- **Security:** OWASP A01 (CSRF), A03 (Injection/XSS), A05 (headers).
- **Tested by:** the CSRF, header and validation sections of `tests/test_security.py`.

## 3. Database — `app/db.py`
- **What:** two tables, `attempts` and `answers`, in SQLite.
- **How:** every query uses `?` placeholders, so the database driver passes values separately from the SQL text. The `answers` primary key `(attempt_id, scenario_id)` stops the same scenario being answered twice. Every lookup includes the learner ID, so one browser can't read another's attempt.
- **Why:** persistent progress, history and results.
- **Security:** parameterized queries prevent SQL injection (OWASP A03); the learner-ID filter prevents IDOR (insecure direct object reference).
- **Tested by:** `test_sqli_*`, `test_attempt_id_from_other_learner_not_accessible`, `test_cannot_answer_same_scenario_twice`.

## 4. Scenarios — `app/scenarios.py`
- **What:** 10 fictional messages (6 phishing, 4 legitimate) with red flags, "good signs", explanations and which parts of the message to highlight.
- **How:** `public_view()` sends only what the learner should see; `feedback_view()` adds the answer key only after they answer.
- **Why:** realistic practice across the required themes (login alert, attachment, verification, urgent payment, delivery, password reset, impersonation).
- **Security:** keeping the answer key on the server prevents cheating by reading the page source; fictional brands avoid impersonating real organisations.
- **Tested by:** `test_scenario_set_meets_brief`, `test_public_scenarios_hide_answer_key`.

## 5. Scoring — `app/scoring.py`
- **What:** points (10 per correct answer), correct/incorrect counts, percentage, progress, rating and personalised recommendations.
- **How:** `summarize()` calculates everything from the answers stored in the database. The percentage is `correct ÷ 10 × 100`. Ratings use the thresholds 90/75/50. Recommendations come from the category of each missed scenario, plus advice on missed phishing versus false alarms.
- **Why:** the brief requires instant feedback, totals, accuracy and a final summary.
- **Security:** scores are never accepted from the browser, so they can't be tampered with.
- **Tested by:** `test_performance_categories` (boundary values), `test_summary_math_partial`, `test_score_cannot_be_tampered_with`.

## 6. URL analyzer — `app/url_analyzer.py`
- **What:** explains the red flags in a URL without visiting it.
- **How:** validates the text, then parses it with `urllib.parse.urlsplit`. It splits the host into subdomain, label and suffix, then runs about 15 checks: HTTPS, the `@` trick, IP and obfuscated IP hosts, punycode/non-ASCII, shorteners, look-alike brands (homoglyph replacement such as 0→o and rn→m, plus Levenshtein distance), brand-in-subdomain and brand-in-domain, suspicious TLDs, subdomain depth, hyphens, ports, sensitive keywords, redirect parameters, risky file extensions, encoding and length. Each indicator has points (high 35, medium 15, low 5). The level is High if the score is 50 or more or any "critical" indicator is present, Medium if 15 or more, otherwise Low.
- **Why:** teaches people to read links the way attackers build them.
- **Security:** it makes no network requests, so it can't be used for SSRF and doesn't expose users to malicious sites. Malformed input raises a controlled validation error, never a 500.
- **Tested by:** 14 red-flag cases, 7 legitimate cases, 9 malformed cases, 300 fuzz inputs, and `test_analyzer_never_makes_network_calls`.

## 7. Header analyzer — `app/header_analyzer.py`
- **What:** parses pasted headers and explains From, Reply-To, Return-Path, Received, SPF, DKIM and DMARC.
- **How:** a tolerant custom parser unfolds continuation lines and skips lines that aren't headers, counting them instead of failing. Addresses are parsed with `email.utils.getaddresses`. Authentication results come from `Authentication-Results`, falling back to `Received-SPF`. Received hops are parsed for from/by/IP/time, and timestamps are checked for order. Findings cover display-name spoofing, brand mismatches, look-alike domains, Reply-To and Return-Path mismatches, authentication failures, routing anomalies and missing fields.
- **Why:** headers show where an email really came from.
- **Security:** defensive parsing means malformed input can't crash the server; the disclaimer avoids false assurance.
- **Tested by:** the sample tests, 5 malformed cases, 4 invalid cases, 300 fuzz inputs and the control-character test.

## 8. Routes / API — `app/routes.py`
- **What:** 8 GET pages and a JSON API.
- **How:** each endpoint validates its input first, then calls the logic modules. Each route declares only its allowed methods.
- **Security:** least functionality (405 for other methods); anonymous learner ID in the signed cookie.
- **Tested by:** `test_all_pages_render`, quiz-flow tests, `test_only_allowed_http_methods`.

## 9. Frontend — `app/templates`, `app/static`
- **What:** a responsive dashboard UI (CSS grid, mobile navigation, accessible focus styles, `aria-live` feedback, skip link).
- **How:** `common.js` provides `api()` (adds the CSRF header and handles errors) and `el()` (builds elements with `textContent`). Each page has its own script file. Links in scenarios are rendered as text.
- **Security:** no inline scripts or styles, so the strict CSP works; `textContent` makes XSS through rendering impossible.
- **Tested by:** static checks plus 20 Playwright browser checks (including XSS execution and mobile overflow).

---

## Likely viva questions (practise answering)
1. *Why not use `innerHTML`?* It parses strings as HTML, so attacker text could become script. `textContent` always inserts plain text.
2. *What does `SameSite=Strict` add if you already have CSRF tokens?* Defence in depth: the browser won't send the cookie on cross-site requests at all.
3. *Why doesn't HTTPS mean a site is safe?* HTTPS only encrypts the connection. Attackers get certificates for their own domains easily.
4. *Why can SPF/DKIM/DMARC all pass on a phishing email?* The attacker controls the look-alike domain and authenticates it correctly.
5. *What is a parameterized query?* The SQL and the values are sent separately, so values are never interpreted as SQL.
6. *Why is `unsafe-inline` dangerous in a CSP?* It allows injected inline scripts to run, which defeats the purpose of the CSP for XSS.
7. *What would you improve next?* A shared rate-limit store, user accounts with hashed passwords, a public-suffix library, ZAP in CI, and more scenarios (QR-code and voice phishing).

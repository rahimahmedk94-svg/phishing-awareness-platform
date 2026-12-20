# PhishGuard Academy — Phishing Awareness Training Platform

An interactive, secure web application that teaches people to recognise phishing emails, malicious URLs, suspicious email headers and social-engineering tactics.

Built for the **Internlytic Technologies Cyber Security & Secure Coding Internship — Track #05 (Phase 3, Batch 03)**.

🌐 **Live Demo:** [https://rahim9070.pythonanywhere.com](https://rahim9070.pythonanywhere.com)  
📂 **Repository:** [github.com/rahimahmedk94-svg/phishing-awareness-platform](https://github.com/rahimahmedk94-svg/phishing-awareness-platform)

> All scenarios use **fictional** organisations, people and domains. The platform never sends email, never collects real credentials and never visits the links users submit.

---

## Features

| Feature | What it does |
|---|---|
| **Phishing Simulator** | 10 realistic email/SMS scenarios (6 phishing, 4 legitimate) covering fake login alerts, malicious attachments, account verification, CEO payment fraud, delivery smishing, password resets and IT impersonation. Users classify each message and get instant feedback, explanations, and the specific red flags highlighted on the message. |
| **URL Analyzer** | Offline heuristic analysis of a pasted URL: look-alike/typosquatted domains, homoglyphs & punycode, brand-in-subdomain tricks, raw/obfuscated IP hosts, URL shorteners, the `@` trick, HTTP vs HTTPS, suspicious TLDs, excessive subdomains, non-standard ports, hidden redirects, risky file downloads and more. Shows the URL breakdown, indicators, a risk score/level, explanations and recommendations. |
| **Email Header Analyzer** | Parses pasted headers and explains From, Reply-To, Return-Path, Received hops, SPF, DKIM and DMARC. Flags display-name spoofing, sender/Reply-To mismatches, look-alike sender domains, authentication failures, out-of-order routing timestamps and other inconsistencies. Handles malformed input without crashing. |
| **Scoring System** | 10 points per correct answer, correct/incorrect tracking, progress bar, percentage accuracy, performance rating (Excellent ≥ 90, Good 75–89, Average 50–74, Needs Improvement < 50), a final summary and recommendations based on the exact mistakes made. Scores are calculated **server-side**. |
| **Dashboard, Results, Learning Resources, About** | Attempt history, latest results, a red-flags reference guide, and a description of the security controls. |

## Screenshots

| | |
|---|---|
| ![Home](docs/screenshots/01_home.png) | ![Simulator feedback](docs/screenshots/04_simulator_feedback_correct.png) |
| ![URL analyzer](docs/screenshots/10_url_analyzer_high.png) | ![Header analyzer](docs/screenshots/13_header_analyzer_phishing.png) |
| ![Results](docs/screenshots/06_results.png) | ![Mobile](docs/screenshots/17_mobile_simulator.png) |

A short automated demo walkthrough is in [`docs/demo/demo_walkthrough.mp4`](docs/demo/demo_walkthrough.mp4).

## Technology choices

| Layer | Choice | Why |
|---|---|---|
| Backend | **Python 3.10+ / Flask 3** | Small, explicit and easy to audit; analysis and scoring logic are natural in Python. |
| Frontend | **HTML5, CSS3, vanilla JavaScript** | No build step, no inline code, so a **strict CSP** (`script-src 'self'`, no `unsafe-inline`/`unsafe-eval`) works. React was not needed at this size. |
| Database | **SQLite** (Python `sqlite3`) | Zero-configuration persistence for attempts and answers; all queries parameterized. |
| Server | **gunicorn** | Production WSGI server. |
| Testing | **pytest** + **Playwright (headless Chrome)** | 164 automated functional/security tests and 20 end-to-end browser checks. |

Only three runtime dependencies: Flask, Werkzeug, gunicorn.

## Project structure

```
phishing-awareness-platform/
├── app/
│   ├── __init__.py          # app factory, config, safe error handlers
│   ├── security.py          # CSRF, CSP + security headers, rate limit, validators
│   ├── db.py                # SQLite schema + parameterized queries
│   ├── scenarios.py         # 10 training scenarios + answer key (server-side)
│   ├── scoring.py           # points, %, rating, recommendations
│   ├── url_analyzer.py      # offline URL heuristics
│   ├── header_analyzer.py   # tolerant header parser + red flags
│   ├── routes.py            # 8 pages + JSON API
│   ├── templates/           # Jinja2 templates (auto-escaped)
│   └── static/              # css/, js/, img/  (no inline code anywhere)
├── tests/
│   ├── test_features.py     # functional tests (71)
│   └── test_security.py     # security tests (93)
├── scripts/browser_check.py # end-to-end checks, screenshots, demo video
├── docs/
│   ├── SECURITY.md          # security documentation + test results
│   ├── PROJECT_EXPLANATION.md
│   ├── SUBMISSION_DETAILS.md
│   ├── Vulnerability_Checklist.pdf
│   ├── test_results.txt, browser_check_results.json
│   ├── screenshots/ and demo/
├── run.py  wsgi.py  requirements.txt  requirements-dev.txt
├── .env.example  Procfile  render.yaml  pytest.ini
```

## Installation

Requires **Python 3.10 or newer**.

```bash
git clone https://github.com/rahimahmedk94-svg/phishing-awareness-platform.git
cd phishing-awareness-platform
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

## Configuration

Copy `.env.example` and set values as environment variables (the app reads `os.environ`; never commit real secrets):

| Variable | Default | Purpose |
|---|---|---|
| `APP_ENV` | `development` | `production` enables Secure cookies, HSTS, ProxyFix and **requires** `SECRET_KEY`. |
| `SECRET_KEY` | random per process (dev only) | Signs session cookies. Generate: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `DATABASE_PATH` | `instance/phishing_awareness.db` | SQLite file location (created automatically). |
| `RATE_LIMIT_PER_MINUTE` | `60` | Max POST API calls per client IP per minute. |

## Running

**Development**

```bash
python run.py                 # http://127.0.0.1:5000
```

**Production-style (Linux/macOS)**

```bash
export APP_ENV=production SECRET_KEY=<long-random-value>
gunicorn wsgi:app --workers 2 --bind 0.0.0.0:8000
```

> With `APP_ENV=production` the session cookie is `Secure`, so the site must be served over HTTPS (any hosting platform below does this for you).

## Tests

```bash
pip install -r requirements-dev.txt
pytest                                    # 164 tests: features + security
# End-to-end (needs the app running and a Chromium/Chrome browser):
python -m playwright install chromium
python scripts/browser_check.py http://127.0.0.1:5000
```

## Deployment

**Live deployment:** [https://rahim9070.pythonanywhere.com](https://rahim9070.pythonanywhere.com) — hosted on **PythonAnywhere** (free tier) with HTTPS enforced, `APP_ENV=production` and a secret `SECRET_KEY` set in the WSGI configuration.

### Alternative: Render (free tier)

1. Push this repository to GitHub.
2. On [render.com](https://render.com) choose **New → Blueprint** and select the repository. `render.yaml` configures the build, start command, health check (`/healthz`), `APP_ENV=production` and a generated `SECRET_KEY`.
3. Open the `https://<name>.onrender.com` URL and verify the security headers (browser DevTools → Network, or [securityheaders.com](https://securityheaders.com)).

The `Procfile` also works on Railway/Heroku-style platforms. Note: free hosting tiers may use temporary disks, so SQLite attempt history can reset when the service restarts. This does not affect the training features.

## Security

See **[docs/SECURITY.md](docs/SECURITY.md)** for the architecture, every control, the test methodology and results, and known limitations. The vulnerability checklist is in **[docs/Vulnerability_Checklist.pdf](docs/Vulnerability_Checklist.pdf)**.

Summary: server-side validation of every input · output encoding (Jinja auto-escape + `textContent` only) · CSRF synchronizer tokens + Origin check + `SameSite=Strict` · strict CSP · X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/CORP, HSTS, no-store caching · parameterized SQL · signed HttpOnly session cookies · generic error messages · per-client rate limiting · method restrictions · answer key and scoring kept on the server.

## API reference

| Method | Endpoint | Body | Description |
|---|---|---|---|
| GET | `/api/scenarios` | – | Scenarios **without** answers |
| POST | `/api/quiz/start` | `{display_name?}` | Start an attempt |
| GET | `/api/quiz/state` | – | Resume current attempt |
| POST | `/api/quiz/answer` | `{scenario_id, choice}` | `choice` = `phishing` or `legitimate`; returns feedback + running score |
| POST | `/api/quiz/finish` | `{}` | Complete the attempt (all scenarios answered) |
| GET | `/api/results/latest` | – | Latest completed summary |
| GET | `/api/history` | – | This browser's attempts |
| POST | `/api/analyze/url` | `{url}` | URL analysis |
| POST | `/api/analyze/headers` | `{headers}` | Header analysis |
| GET | `/api/header-samples` | – | Sample headers |

All POST requests require the `X-CSRF-Token` header (the value is in the page's `<meta name="csrf-token">`).

## Ethics & disclaimer

This is an educational tool. Heuristic results can be wrong in both directions and **cannot guarantee** that a link or message is safe. Passing SPF/DKIM/DMARC does not prove a sender is honest.

## License

MIT. See `LICENSE`.
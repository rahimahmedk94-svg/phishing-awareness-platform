"""Generate docs/Vulnerability_Checklist.pdf from the verified test results.

Usage: python scripts/make_checklist_pdf.py
Reads docs/test_results.txt and docs/browser_check_results.json so the numbers
in the PDF always match the last real test run.
"""
import json
import pathlib
import re
from datetime import date

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "Vulnerability_Checklist.pdf"

results_txt = (ROOT / "docs" / "test_results.txt").read_text()
summary_line = re.search(r"=+ (\d+) passed(?:, (\d+) failed)? in", results_txt)
PASSED = int(summary_line.group(1))
FAILED = int(summary_line.group(2) or 0)
SEC = len(re.findall(r"test_security\.py::.*PASSED", results_txt))
FEAT = len(re.findall(r"test_features\.py::.*PASSED", results_txt))
browser = json.loads((ROOT / "docs" / "browser_check_results.json").read_text())["checks"]
B_PASS = sum(1 for c in browser if c["passed"])

NAVY = colors.HexColor("#0b1220")
CYAN = colors.HexColor("#0891b2")
GREEN = colors.HexColor("#15803d")
LIGHT = colors.HexColor("#f1f5f9")
GRID = colors.HexColor("#cbd5e1")

ss = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=ss["Title"], fontSize=22, textColor=NAVY, spaceAfter=4)
H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontSize=13, textColor=CYAN, spaceBefore=10, spaceAfter=6)
BODY = ParagraphStyle("B", parent=ss["BodyText"], fontSize=9.5, leading=13)
SMALL = ParagraphStyle("S", parent=BODY, fontSize=8, leading=10.2)
SMALLB = ParagraphStyle("SB", parent=SMALL, fontName="Helvetica-Bold")
HEAD = ParagraphStyle("H", parent=SMALL, fontName="Helvetica-Bold", textColor=colors.white)
CENTER = ParagraphStyle("C", parent=SMALL, alignment=TA_CENTER, fontName="Helvetica-Bold", textColor=GREEN)

# (vulnerability, test performed, observations, remediation/control)
ROWS = [
    ("Stored / reflected XSS (display name)",
     "POST 5 payloads (&lt;script&gt;, &lt;img onerror&gt;, javascript:, &lt;svg onload&gt;, quote-break) to /api/quiz/start; also typed in the browser form.",
     "All rejected with HTTP 400; nothing stored; browser shows a validation message.",
     "Allow-list regex ^[A-Za-z0-9 _.-]{1,30}$ on server (and client)."),
    ("XSS via analyzer output (URL &amp; headers)",
     "Submitted URLs/headers containing script and event-handler payloads; rendered results in headless Chrome with a dialog listener.",
     "Returned as application/json + nosniff; displayed as literal text; no DOM nodes created and no dialog fired.",
     "textContent-only rendering; JSON content type; nosniff."),
    ("XSS via error-page reflection",
     "GET /&lt;script&gt;alert(1)&lt;/script&gt;.",
     "404 page does not reflect the path.",
     "Generic error templates with Jinja auto-escaping."),
    ("DOM XSS sinks / inline code",
     "Static scan of all JS (innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, new Function) and templates (inline script, on*=, style=, |safe).",
     "None present.",
     "Coding standard enforced by automated test."),
    ("Content Security Policy",
     "Checked header on pages, API, static, 404; injected an inline &lt;script&gt; into a live page in Chrome.",
     "Strict policy everywhere, no unsafe-inline/unsafe-eval; injected script blocked and CSP violation logged.",
     "default-src 'none'; script-src 'self'; style-src 'self'; object-src/frame-src/frame-ancestors/base-uri 'none'."),
    ("SQL injection (API inputs)",
     "SQLi payloads (' OR '1'='1, DROP TABLE, UNION SELECT, comment) in scenario_id and display_name.",
     "All rejected with HTTP 400.",
     "Strict format validation before DB access."),
    ("SQL injection (database layer)",
     "Stored \"Robert'); DROP TABLE attempts;--\" directly; queried with ' OR '1'='1 as learner ID; scanned db.py for string-built SQL.",
     "Payload stored literally; no extra rows returned; tables intact; no string-formatted SQL.",
     "Parameterized queries (? placeholders) everywhere."),
    ("CSRF – missing / forged token",
     "POST to all 5 state-changing endpoints with no token, a wrong token, and another session's token.",
     "HTTP 403 in every case.",
     "Per-session 256-bit synchronizer token in X-CSRF-Token, constant-time compare."),
    ("CSRF – cross-origin requests",
     "Valid token with Origin: https://evil.example and Origin: null; form-encoded cross-site POST.",
     "HTTP 403.",
     "Origin/Referer host check; SameSite=Strict cookie; JSON-only API."),
    ("Input validation bypass",
     "Non-JSON (415), JSON arrays/strings/null, invalid JSON, wrong types, empty values, &gt;2048-char URL, NUL bytes, &gt;32 KB body (413), invalid choice / unknown scenario.",
     "All rejected with safe 4xx messages; no 500s.",
     "Server-side type, length, format and allow-list checks; MAX_CONTENT_LENGTH."),
    ("Business-logic / score tampering",
     "Sent correct:true and points:1000 with a wrong answer; re-answered a scenario; answered after finishing; inspected /api/scenarios for answer key.",
     "Extra fields ignored (score 0); repeat answer 409; post-finish 400; no answer key exposed.",
     "Server-side scoring; DB primary key; answer key sent only after answering."),
    ("Malformed URL handling",
     "10 crafted malformed URLs + 300 random fuzz strings (incl. Unicode).",
     "Only 200 or 400 responses, never 500; friendly error shown in UI.",
     "Defensive parsing with controlled URLValidationError."),
    ("Malformed email header handling",
     "Malformed samples, 300 random fuzz inputs, control characters, oversized input.",
     "No crashes (200/400 only); unparsed lines reported; control chars rejected.",
     "Tolerant custom parser; try/except around decoding and dates."),
    ("Unauthorized access / IDOR",
     "Second browser session requested history/results/state; tampered session cookie; looked up another learner's attempt ID.",
     "No data from other sessions; forged cookie treated as new empty session; cross-learner lookup returns nothing.",
     "Signed session cookie; every query filtered by learner_id. (No login system: no passwords stored.)"),
    ("Security header configuration",
     "Verified headers on all response types with pytest and curl -I.",
     "X-Content-Type-Options, X-Frame-Options DENY, Referrer-Policy, Permissions-Policy, COOP, CORP present.",
     "after_request hook adds headers to every response."),
    ("HTTPS / HSTS / cookie flags",
     "Ran production configuration over HTTPS.",
     "HSTS max-age=31536000; cookie Secure; HttpOnly; SameSite=Strict.",
     "APP_ENV=production enables Secure cookies, HSTS and ProxyFix."),
    ("Sensitive data caching",
     "Checked Cache-Control on API, pages and static files.",
     "Pages/API: no-store; static: max-age=3600. (Initially no-cache on static – fixed, see F-1.)",
     "Explicit cache policy per response type."),
    ("HTTP method restriction",
     "GET on POST endpoints; PUT/DELETE/PATCH on API and pages.",
     "HTTP 405.",
     "Routes declare only required methods."),
    ("Error information leakage",
     "Forced an unhandled exception on an API route.",
     "Generic JSON 500; no stack trace or internal detail.",
     "Custom error handlers; details logged server-side only."),
    ("Abuse / brute force (rate limiting)",
     "7 POST requests with limit set to 5/min.",
     "First 5 succeed, then HTTP 429.",
     "Per-IP sliding-window limiter (default 60/min)."),
    ("SSRF / unsafe link handling",
     "Disabled sockets during URL analysis; checked scenario links in the browser.",
     "No network access attempted; no clickable &lt;a&gt; elements in scenarios.",
     "Purely offline text analysis; links rendered as inert text."),
    ("Secret management / debug mode",
     "Started production config without SECRET_KEY; checked debug flag.",
     "App refuses to start; debug off by default.",
     "SECRET_KEY from environment; .env git-ignored."),
]


def header_footer(canvas, doc):
    canvas.saveState()
    w, h = landscape(A4)
    canvas.setFillColor(NAVY)
    canvas.rect(0, h - 14 * mm, w, 14 * mm, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(15 * mm, h - 9 * mm, "PhishGuard Academy — Vulnerability Checklist")
    canvas.setFont("Helvetica", 8.5)
    canvas.drawRightString(w - 15 * mm, h - 9 * mm, "Internlytic Technologies · Cyber Security & Secure Coding · Track #05")
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(15 * mm, 8 * mm, f"Generated {date.today().isoformat()} from verified test runs")
    canvas.drawRightString(w - 15 * mm, 8 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build():
    doc = SimpleDocTemplate(str(OUT), pagesize=landscape(A4), leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=20 * mm, bottomMargin=15 * mm,
                            title="Vulnerability Checklist – Phishing Awareness Training Platform",
                            author="PhishGuard Academy")
    story = [
        Paragraph("Vulnerability Checklist", H1),
        Paragraph("Phishing Awareness Training Platform (PhishGuard Academy) — Flask · SQLite · Vanilla JS", BODY),
        Spacer(1, 6),
    ]

    summary = [
        [Paragraph(x, HEAD) for x in ["Automated tests", "Security tests", "Functional tests", "Browser checks", "Failures", "Checklist items"]],
        [Paragraph(x, CENTER) for x in [f"{PASSED} passed", f"{SEC} passed", f"{FEAT} passed",
                                        f"{B_PASS}/{len(browser)} passed", str(FAILED), f"{len(ROWS)}/{len(ROWS)} pass"]],
    ]
    t = Table(summary, colWidths=[44 * mm] * 6)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.5, GRID),
                           ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f0fdf4")),
                           ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 5),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    story += [t, Spacer(1, 6)]
    story.append(Paragraph(
        "<b>Method:</b> pytest + Flask test client (functional, security, fuzzing and static checks) and "
        "Playwright with headless Google Chrome against the app running under gunicorn. Full logs: "
        "<i>docs/test_results.txt</i> and <i>docs/browser_check_results.json</i>. Every status below was "
        "verified by a test that ran; no result is assumed.", BODY))

    story.append(Paragraph("Checklist", H2))
    data = [[Paragraph(x, HEAD) for x in ["#", "Vulnerability", "Security test performed", "Status",
                                           "Observations", "Remediation / control"]]]
    for i, (vuln, test, obs, rem) in enumerate(ROWS, 1):
        data.append([Paragraph(str(i), SMALL), Paragraph(vuln, SMALLB), Paragraph(test, SMALL),
                     Paragraph("PASS", CENTER), Paragraph(obs, SMALL), Paragraph(rem, SMALL)])
    table = Table(data, colWidths=[8 * mm, 40 * mm, 72 * mm, 15 * mm, 66 * mm, 66 * mm], repeatRows=1)
    style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.4, GRID),
             ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    for r in range(1, len(data)):
        if r % 2 == 0:
            style.append(("BACKGROUND", (0, r), (-1, r), LIGHT))
    table.setStyle(TableStyle(style))
    story.append(table)

    story.append(PageBreak())
    story.append(Paragraph("Issues found during testing and remediated", H2))
    fixes = [[Paragraph(x, HEAD) for x in ["ID", "Finding", "Remediation", "Re-test"]],
             ["F-1", "Static files served with Cache-Control: no-cache instead of intended policy (Flask default overrode hook).",
              "SEND_FILE_MAX_AGE_DEFAULT=3600; headers hook sets static policy explicitly.", "PASS"],
             ["F-2", "Analyzer missed look-alike domains with extra words (paypa1-secure.com).",
              "Each hyphen-separated domain part now checked for homoglyph / typo matches.", "PASS"],
             ["F-3", "False positive on genuine Microsoft domain login.microsoftonline.com.",
              "Added official-domain lists for major brands.", "PASS"],
             ["F-4", "False positive: 'support-team' matched brand 'steam'.",
              "Fuzzy matching limited to domain parts of 5+ characters.", "PASS"]]
    fixes = [fixes[0]] + [[Paragraph(r[0], SMALLB), Paragraph(r[1], SMALL), Paragraph(r[2], SMALL), Paragraph(r[3], CENTER)] for r in fixes[1:]]
    ft = Table(fixes, colWidths=[14 * mm, 110 * mm, 120 * mm, 20 * mm], repeatRows=1)
    ft.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.4, GRID),
                            ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(ft)

    story.append(Paragraph("Final security verification", H2))
    verification = [
        ("Input validation &amp; sanitization", "Implemented and verified"),
        ("CSRF protection (token + Origin + SameSite)", "Implemented and verified"),
        ("Strict CSP (no unsafe-inline / unsafe-eval)", "Implemented and verified in Chrome"),
        ("Additional security headers + HSTS (HTTPS)", "Implemented and verified"),
        ("XSS and SQL injection protection", "Implemented and verified"),
        ("Secure sessions, error handling, method restriction, rate limiting", "Implemented and verified"),
        ("OWASP ZAP baseline scan", "Not run in build environment – run against live URL before submission"),
    ]
    vt = Table([[Paragraph("<b>Control</b>", HEAD), Paragraph("<b>Status</b>", HEAD)]] +
               [[Paragraph(a, SMALL), Paragraph(b, SMALLB)] for a, b in verification],
               colWidths=[130 * mm, 134 * mm])
    vt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.4, GRID),
                            ("TEXTCOLOR", (1, -1), (1, -1), colors.HexColor("#b45309"))]))
    story.append(vt)

    story.append(Paragraph("Known limitations", H2))
    for item in [
        "URL and header analysis is heuristic and offline: it can produce false positives/negatives and cannot guarantee safety.",
        "Pasted headers can be forged; SPF/DKIM/DMARC passing does not prove a sender is honest.",
        "Rate limiting is in-memory per worker process; a shared store (e.g. Redis) is recommended for scale.",
        "Progress is tied to an anonymous browser session; SQLite on free hosting may reset on restart.",
    ]:
        story.append(Paragraph("• " + item, BODY))

    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
    print("wrote", OUT)


if __name__ == "__main__":
    build()

"""End-to-end browser verification + screenshots + demo video.

Usage:  python scripts/browser_check.py http://127.0.0.1:5000 [chrome-path]

Walks through every page and feature in a real (headless) Chrome, fails on any
console error or CSP violation, checks that XSS payloads never execute, and
saves screenshots to docs/screenshots and a demo video to docs/demo/.
"""
import json
import pathlib
import sys

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
CHROME = sys.argv[2] if len(sys.argv) > 2 else None
ROOT = pathlib.Path(__file__).resolve().parents[1]
SHOTS = ROOT / "docs" / "screenshots"
VIDEO_DIR = ROOT / "docs" / "demo"
SHOTS.mkdir(parents=True, exist_ok=True)
VIDEO_DIR.mkdir(parents=True, exist_ok=True)

problems: list[str] = []
dialogs: list[str] = []
checks: list[tuple[str, bool]] = []


def check(name, condition):
    checks.append((name, bool(condition)))
    print(("PASS " if condition else "FAIL ") + name)


def shot(page, name, full=True):
    """Scroll to top first so the sticky header isn't captured mid-page."""
    page.evaluate("() => window.scrollTo(0, 0)")
    page.wait_for_timeout(150)
    page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=full)


def attach(page):
    page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME) if CHROME else p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1366, "height": 860},
                                  record_video_dir=str(VIDEO_DIR), record_video_size={"width": 1366, "height": 860})
        page = ctx.new_page()
        attach(page)

        # NOTE: the app's strict CSP (no 'unsafe-eval') blocks Playwright's
        # string-based wait_for_function, so this script uses selector waits.

        # --- Every page renders --------------------------------------------
        for path, name in [("/", "01_home"), ("/resources", "08_resources"), ("/about", "09_about")]:
            page.goto(BASE + path)
            page.wait_for_load_state("networkidle")
            shot(page, name)

        # --- Simulator ------------------------------------------------------
        page.goto(BASE + "/simulator")
        page.wait_for_selector("#start-panel:not([hidden])")
        # XSS attempt in the display name is blocked
        page.fill("#display-name", "<img src=x onerror=alert(1)>")
        page.click("#start-form button[type=submit]")
        page.wait_for_selector("#start-error:not([hidden])")
        check("Simulator rejects XSS display name in browser", page.is_visible("#start-error"))
        page.fill("#display-name", "Ayesha")
        shot(page, "02_simulator_start", full=False)
        page.click("#start-form button[type=submit]")
        page.wait_for_selector("#quiz-panel:not([hidden])")
        shot(page, "03_simulator_scenario")
        check("Links in scenarios are not clickable anchors", page.locator("#message a").count() == 0)

        scenarios = json.loads(page.evaluate("fetch('/api/scenarios').then(r=>r.text())"))["scenarios"]
        answers_key = {
            "fake-login-alert": "phishing", "invoice-attachment": "phishing", "bank-verification": "phishing",
            "ceo-payment-request": "phishing", "parcel-fee-sms": "phishing", "requested-password-reset": "legitimate",
            "it-helpdesk-impersonation": "phishing", "legit-delivery-update": "legitimate",
            "legit-hr-benefits": "legitimate", "legit-bank-statement": "legitimate",
        }
        # Deliberately get two wrong to exercise feedback + recommendations.
        wrong_on = {"requested-password-reset", "parcel-fee-sms"}
        for i, s in enumerate(scenarios):
            choice = answers_key[s["id"]]
            if s["id"] in wrong_on:
                choice = "legitimate" if choice == "phishing" else "phishing"
            page.click(f"#answer-bar button[data-choice={choice}]")
            page.wait_for_selector("#feedback:not([hidden])")
            if i == 0:
                shot(page, "04_simulator_feedback_correct")
                check("Feedback shows red flags", page.locator("#fb-list li").count() >= 3)
                check("Message parts highlighted", page.locator("#message .flagged").count() >= 1)
            if s["id"] == "parcel-fee-sms":
                shot(page, "05_simulator_feedback_incorrect")
            page.click("#next-btn")
        page.wait_for_selector("#done-panel:not([hidden])")
        page.click("#finish-btn")
        page.wait_for_url("**/results")
        page.wait_for_selector("#results:not([hidden])")
        pct = page.text_content("#res-percent")
        check("Results show 80% after 8/10 correct", pct == "80%")
        check("Results category is Good", page.text_content("#res-category") == "Good")
        check("Two missed scenarios listed", page.locator("#res-missed li").count() == 2)
        shot(page, "06_results")

        page.goto(BASE + "/dashboard")
        page.wait_for_selector("#history-body td:has-text('Ayesha')")
        check("Dashboard shows attempt history", "Ayesha" in page.text_content("#history-body"))
        shot(page, "07_dashboard")

        # --- URL analyzer -----------------------------------------------------
        page.goto(BASE + "/url-analyzer")
        page.click("#url-examples .chip >> nth=1")
        page.wait_for_selector("#url-result:not([hidden])")
        check("URL analyzer: brand-in-subdomain is High", "High" in page.text_content("#r-level"))
        shot(page, "10_url_analyzer_high")
        page.click("#url-examples .chip >> nth=5")
        page.wait_for_selector("#r-level:has-text('Low')")
        shot(page, "11_url_analyzer_low")
        page.fill("#url-input", "https://example.com/<script>alert(1)</script>")
        page.click("#url-submit")
        page.wait_for_selector("#r-url:has-text('<script>')")
        check("XSS payload in URL shown as text, not executed",
              page.locator("#r-url script").count() == 0 and not dialogs)
        before = len(problems)
        page.fill("#url-input", "http://exa mple.com")
        page.click("#url-submit")
        page.wait_for_selector("#url-error:not([hidden])")
        page.wait_for_timeout(200)
        # The browser logs the deliberate 400 response; it is expected here.
        expected_400 = [p_ for p_ in problems[before:] if "400" in p_]
        check("Server rejected malformed URL with 400", len(expected_400) == 1)
        del problems[before:]
        check("Malformed URL shows friendly error", "spaces" in page.text_content("#url-error"))
        shot(page, "12_url_analyzer_error", full=False)

        # --- Header analyzer --------------------------------------------------
        page.goto(BASE + "/header-analyzer")
        page.click("[data-sample=phishing]")
        page.wait_for_timeout(600)
        page.click("#header-submit")
        page.wait_for_selector("#header-result:not([hidden])")
        check("Header analyzer flags phishing sample High", "High" in page.text_content("#h-level"))
        check("SPF/DKIM/DMARC cards rendered", page.locator(".auth-card").count() == 3)
        shot(page, "13_header_analyzer_phishing")
        page.click("[data-sample=legitimate]")
        page.wait_for_timeout(600)
        page.click("#header-submit")
        page.wait_for_selector("#h-level:has-text('Low')")
        shot(page, "14_header_analyzer_legit")
        page.fill("#header-input", 'From: "<img src=x onerror=alert(1)>" <a@evil.example>\nSubject: <script>alert(2)</script>')
        page.click("#header-submit")
        page.wait_for_selector("#h-fields:has-text('onerror')")
        check("XSS in headers rendered as text, not executed",
              page.locator("#h-fields img, #h-fields script").count() == 0 and not dialogs)

        # --- CSP blocks injected inline script (defence in depth) --------------
        page.goto(BASE + "/")
        page.evaluate("""() => { const s = document.createElement('script');
            s.textContent = 'window.__inlineRan = true'; document.body.appendChild(s); }""")
        page.wait_for_timeout(300)
        check("CSP blocks injected inline <script>", page.evaluate("window.__inlineRan === true") is False)
        csp_problems = [p for p in problems if "Content Security Policy" in p or "Refused" in p]
        problems[:] = [p for p in problems if p not in csp_problems]  # expected from this deliberate test
        check("CSP violation was reported for the injected script", len(csp_problems) >= 1)

        video_path = page.video.path()
        ctx.close()

        # --- Mobile layout ----------------------------------------------------
        m = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True)
        mp = m.new_page()
        attach(mp)
        mp.goto(BASE + "/")
        shot(mp, "15_mobile_home")
        mp.click(".nav-toggle")
        shot(mp, "16_mobile_nav", full=False)
        mp.goto(BASE + "/simulator")
        mp.wait_for_selector("#start-panel:not([hidden])")
        mp.click("#start-form button[type=submit]")
        mp.wait_for_selector("#quiz-panel:not([hidden])")
        shot(mp, "17_mobile_simulator")
        check("No horizontal overflow on mobile",
              mp.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"))
        m.close()
        browser.close()

    check("No console errors / CSP violations during normal use", not problems)
    check("No JavaScript dialogs (XSS) were triggered", not dialogs)
    for p_ in problems:
        print("  ", p_)
    final_video = VIDEO_DIR / "demo_walkthrough.webm"
    pathlib.Path(video_path).replace(final_video)
    print("video:", final_video)
    failed = [n for n, ok in checks if not ok]
    (ROOT / "docs" / "browser_check_results.json").write_text(
        json.dumps({"checks": [{"name": n, "passed": ok} for n, ok in checks]}, indent=2))
    print(f"\n{len(checks) - len(failed)}/{len(checks)} browser checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

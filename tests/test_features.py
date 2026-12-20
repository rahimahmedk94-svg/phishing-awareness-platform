"""Functional tests for the four required features."""
import pytest

from app.header_analyzer import SAMPLE_HEADERS, HeaderValidationError, analyze_headers
from app.scenarios import SCENARIOS
from app.scoring import performance_category, summarize
from app.url_analyzer import URLValidationError, analyze_url

PAGES = ["/", "/dashboard", "/simulator", "/url-analyzer", "/header-analyzer",
         "/results", "/resources", "/about"]


# ------------------------------------------------------------------ pages
@pytest.mark.parametrize("path", PAGES)
def test_all_pages_render(client, path):
    resp = client.get(path)
    assert resp.status_code == 200
    assert b"PhishGuard" in resp.data


def test_healthcheck(client):
    assert client.get("/healthz").get_json() == {"status": "ok"}


# -------------------------------------------------------------- scenarios
def test_scenario_set_meets_brief():
    assert 8 <= len(SCENARIOS) <= 10
    phishing = [s for s in SCENARIOS if s["is_phishing"]]
    legit = [s for s in SCENARIOS if not s["is_phishing"]]
    assert phishing and legit
    topics = " ".join(s["topic"].lower() for s in SCENARIOS)
    for required in ["login", "attachment", "verification", "payment", "delivery",
                     "password reset", "impersonation"]:
        assert required in topics, required
    for s in phishing:
        assert len(s["red_flags"]) >= 3 and s["explanation"]
    for s in legit:
        assert s["good_signs"] and s["explanation"]
    assert len({s["id"] for s in SCENARIOS}) == len(SCENARIOS)


def test_public_scenarios_hide_answer_key(client):
    data = client.get("/api/scenarios").get_json()
    assert data["total"] == len(SCENARIOS)
    for s in data["scenarios"]:
        for secret in ("is_phishing", "red_flags", "good_signs", "explanation", "highlights", "category"):
            assert secret not in s


# ------------------------------------------------------------------- quiz
def answer_all(api, correct=True):
    for s in SCENARIOS:
        right = "phishing" if s["is_phishing"] else "legitimate"
        wrong = "legitimate" if s["is_phishing"] else "phishing"
        resp = api.post("/api/quiz/answer", {"scenario_id": s["id"], "choice": right if correct else wrong})
        assert resp.status_code == 200
    return resp.get_json()


def test_full_quiz_flow_perfect_score(api):
    start = api.post("/api/quiz/start", {"display_name": "Ayesha"})
    assert start.status_code == 201
    last = answer_all(api, correct=True)
    assert last["summary"]["complete"] is True
    fin = api.post("/api/quiz/finish").get_json()["summary"]
    assert fin["points"] == 100 and fin["percentage"] == 100.0
    assert fin["correct"] == 10 and fin["incorrect"] == 0
    assert fin["category"]["label"] == "Excellent"
    latest = api.get("/api/results/latest").get_json()
    assert latest["available"] and latest["display_name"] == "Ayesha"
    history = api.get("/api/history").get_json()["history"]
    assert history[0]["completed_at"] and history[0]["percentage"] == 100.0


def test_all_wrong_gives_needs_improvement_and_recommendations(api):
    api.post("/api/quiz/start", {})
    answer_all(api, correct=False)
    s = api.post("/api/quiz/finish").get_json()["summary"]
    assert s["percentage"] == 0.0 and s["incorrect"] == 10
    assert s["category"]["label"] == "Needs Improvement"
    assert len(s["missed"]) == 10
    assert any("marked" in r and "phishing message" in r for r in s["recommendations"])
    assert any("legitimate message" in r for r in s["recommendations"])


def test_answer_gives_instant_feedback(api):
    api.post("/api/quiz/start", {})
    resp = api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "phishing"}).get_json()
    assert resp["correct"] is True and resp["is_phishing"] is True
    assert resp["red_flags"] and resp["explanation"] and resp["highlights"]
    assert resp["summary"]["points"] == 10 and resp["summary"]["answered"] == 1
    assert resp["summary"]["progress_percent"] == 10
    wrong = api.post("/api/quiz/answer", {"scenario_id": "legit-bank-statement", "choice": "phishing"}).get_json()
    assert wrong["correct"] is False and wrong["good_signs"]
    assert wrong["summary"]["incorrect"] == 1 and wrong["summary"]["accuracy_so_far"] == 50.0


def test_cannot_answer_same_scenario_twice(api):
    api.post("/api/quiz/start", {})
    first = api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "legitimate"})
    again = api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "phishing"})
    assert first.status_code == 200 and again.status_code == 409
    state = api.get("/api/quiz/state").get_json()
    assert state["summary"]["correct"] == 0 and state["summary"]["answered"] == 1


def test_quiz_state_rules(api):
    assert api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "phishing"}).status_code == 400
    api.post("/api/quiz/start", {})
    assert api.post("/api/quiz/finish").status_code == 400  # not all answered
    answer_all(api)
    assert api.post("/api/quiz/finish").status_code == 200
    # Answering after completion is rejected
    assert api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "phishing"}).status_code == 400


def test_resume_state(api):
    api.post("/api/quiz/start", {})
    api.post("/api/quiz/answer", {"scenario_id": "fake-login-alert", "choice": "phishing"})
    state = api.get("/api/quiz/state").get_json()
    assert state["active"] and not state["completed"]
    assert state["answers"][0]["scenario_id"] == "fake-login-alert"


@pytest.mark.parametrize("pct,label", [
    (100, "Excellent"), (90, "Excellent"), (89.9, "Good"), (75, "Good"), (74.9, "Average"),
    (50, "Average"), (49.9, "Needs Improvement"), (0, "Needs Improvement")])
def test_performance_categories(pct, label):
    assert performance_category(pct)["label"] == label


def test_summary_math_partial():
    answers = [{"scenario_id": s["id"], "choice": "phishing", "is_correct": s["is_phishing"]} for s in SCENARIOS]
    s = summarize(answers)
    expected_correct = sum(1 for x in SCENARIOS if x["is_phishing"])
    assert s["correct"] == expected_correct
    assert s["points"] == expected_correct * 10
    assert s["percentage"] == round(expected_correct / len(SCENARIOS) * 100, 1)
    assert s["correct"] + s["incorrect"] == s["answered"] == len(SCENARIOS)


# ------------------------------------------------------------ URL analyzer
@pytest.mark.parametrize("url,level,indicator", [
    ("http://paypa1.com/login", "High", "lookalike-domain"),
    ("https://rnicrosoft.com", "High", "lookalike-domain"),
    ("https://paypal.com.secure-login.xyz/verify", "High", "brand-in-subdomain"),
    ("https://amazon-account-update.com", "High", "brand-in-domain"),
    ("http://192.168.1.10/bank/login.php", "High", "ip-host"),
    ("http://3232235777/", "High", "obfuscated-ip"),
    ("https://google.com@evil.example/x", "High", "userinfo-at"),
    ("https://xn--pypal-4ve.com", "High", "homograph"),
    ("javascript:alert(1)", "High", "dangerous-scheme"),
    ("https://files.example.com/invoice.pdf.exe", "High", "double-extension"),
    ("https://bit.ly/abc", "Medium", "shortener"),
    ("http://example.com", "Medium", "no-https"),
    ("https://example.com/r?url=https://evil.tk", "Medium", "open-redirect"),
    ("https://example.com:8443/", "Medium", "non-standard-port"),
])
def test_url_red_flags(url, level, indicator):
    r = analyze_url(url)
    assert r["risk_level"] == level
    assert indicator in [i["id"] for i in r["indicators"]]
    assert r["submitted_url"] == url and r["recommendations"] and r["disclaimer"]


@pytest.mark.parametrize("url", [
    "https://www.parcelswift.com/track?id=1", "https://accounts.contoso365.com/reset",
    "https://github.com", "https://www.bbc.co.uk/news", "https://login.microsoftonline.com/",
    "https://www.amazon.co.uk/", "https://www.paypal.com/"])
def test_url_legitimate_low(url):
    assert analyze_url(url)["risk_level"] == "Low"


def test_url_disclaimer_says_not_guaranteed():
    assert "cannot guarantee" in analyze_url("https://github.com")["disclaimer"]


@pytest.mark.parametrize("bad", ["", "   ", "a b", "http://[::1", "x" * 3000, "http://:80", "mailto:a@b.com",
                                 "http://exa\nmple.com", "http://host:99999/"])
def test_url_malformed_rejected_cleanly(bad):
    with pytest.raises(URLValidationError):
        analyze_url(bad)


def test_url_api(api):
    r = api.post("/api/analyze/url", {"url": "http://paypa1.com/login"})
    assert r.status_code == 200 and r.get_json()["risk_level"] == "High"


# --------------------------------------------------------- header analyzer
def test_header_phishing_sample():
    r = analyze_headers(SAMPLE_HEADERS["phishing"])
    ids = {f["id"] for f in r["findings"]}
    assert r["risk_level"] == "High"
    for expected in ["display-name-spoof", "lookalike-from-domain", "reply-to-mismatch",
                     "return-path-mismatch", "spf-fail", "dkim-none", "dmarc-fail", "time-travel"]:
        assert expected in ids, expected
    assert r["authentication"]["spf"]["result"] == "fail"
    assert r["fields"]["reply_to"]["address"] == "paypal.resolution.center@gmail.com"
    assert len(r["received"]) == 2


def test_header_legitimate_sample():
    r = analyze_headers(SAMPLE_HEADERS["legitimate"])
    assert r["risk_level"] == "Low" and r["findings"] == []
    assert {r["authentication"][m]["result"] for m in ("spf", "dkim", "dmarc")} == {"pass"}
    assert "not that the sender is honest" in r["disclaimer"]


def test_header_received_spf_fallback():
    r = analyze_headers("From: a@example.com\nReceived-SPF: softfail (domain does not designate)\nDate: x")
    assert r["authentication"]["spf"]["result"] == "softfail"


@pytest.mark.parametrize("raw", [
    "From: a\nTo b", "From: <<<>>>@@@\nAuthentication-Results: spf=weird dkim= dmarc",
    "Subject: =?utf-8?B?invalid?=\nFrom: =?bad?Q?x?= <q@q.q>",
    "Received: from x by y; not a date\nReceived: by z; Mon, 14 Dec 2026 02:47:11 +0000\nFrom: a@b.c",
    "From: a@b.c\n\tcontinued\nnot a header line\nX: " + "y" * 5000,
])
def test_header_malformed_does_not_crash(raw):
    r = analyze_headers(raw)
    assert r["risk_level"] in {"Low", "Medium", "High"}


@pytest.mark.parametrize("bad", ["", "no headers here at all", "\tindented only", "x" * 20001])
def test_header_invalid_rejected(bad):
    with pytest.raises(HeaderValidationError):
        analyze_headers(bad)


def test_header_api(api):
    r = api.post("/api/analyze/headers", {"headers": SAMPLE_HEADERS["phishing"]})
    assert r.status_code == 200 and r.get_json()["risk_level"] == "High"
    samples = api.get("/api/header-samples").get_json()["samples"]
    assert set(samples) == {"phishing", "legitimate"}

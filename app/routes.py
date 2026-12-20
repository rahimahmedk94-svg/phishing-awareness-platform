"""Page routes and JSON API.

Each route accepts only the HTTP methods it needs (Flask answers 405 for any
other method). All POST endpoints are covered by the CSRF check in
security.py and validate their JSON input before doing anything else.
"""
import secrets

from flask import Blueprint, jsonify, render_template, session

from . import db
from .header_analyzer import SAMPLE_HEADERS, HeaderValidationError, analyze_headers
from .scenarios import SCENARIO_INDEX, SCENARIOS, feedback_view, public_view
from .scoring import summarize
from .security import (DISPLAY_NAME_RE, SCENARIO_ID_RE, json_body, reject,
                       require_choice, require_string)
from .url_analyzer import URLValidationError, analyze_url

bp = Blueprint("main", __name__)


def learner_id() -> str:
    """Anonymous learner identifier kept in the signed session cookie."""
    lid = session.get("learner_id")
    if not lid:
        lid = secrets.token_urlsafe(16)
        session["learner_id"] = lid
        session.permanent = True
    return lid


def current_attempt():
    attempt_id = session.get("attempt_id")
    if not isinstance(attempt_id, int):
        return None
    return db.get_attempt(attempt_id, learner_id())


# ---------------------------------------------------------------- pages
PAGES = {
    "/": ("index.html", "home"),
    "/dashboard": ("dashboard.html", "dashboard"),
    "/simulator": ("simulator.html", "simulator"),
    "/url-analyzer": ("url_analyzer.html", "url"),
    "/header-analyzer": ("header_analyzer.html", "headers"),
    "/results": ("results.html", "results"),
    "/resources": ("resources.html", "resources"),
    "/about": ("about.html", "about"),
}


def _make_page_view(template: str, active: str):
    def view():
        learner_id()  # make sure the session (and CSRF token) exists
        return render_template(template, active=active)
    view.__name__ = f"page_{active}"
    return view


for _path, (_template, _active) in PAGES.items():
    bp.add_url_rule(_path, endpoint=_active, view_func=_make_page_view(_template, _active),
                    methods=["GET"])


@bp.get("/healthz")
def healthz():
    return jsonify(status="ok")


# ------------------------------------------------------------- quiz API
@bp.get("/api/scenarios")
def api_scenarios():
    return jsonify(scenarios=[public_view(s) for s in SCENARIOS], total=len(SCENARIOS))


@bp.post("/api/quiz/start")
def api_quiz_start():
    data = json_body()
    name = require_string(data, "display_name", max_len=30, required=False, min_len=0)
    if name:
        if not DISPLAY_NAME_RE.fullmatch(name):
            reject(400, "Display name may only contain letters, numbers, spaces, dots, dashes and underscores (max 30).")
    else:
        name = None
    attempt_id = db.create_attempt(learner_id(), name)
    session["attempt_id"] = attempt_id
    return jsonify(attempt_id=attempt_id, display_name=name,
                   summary=summarize([])), 201


@bp.get("/api/quiz/state")
def api_quiz_state():
    attempt = current_attempt()
    if not attempt:
        return jsonify(active=False)
    answers = db.get_answers(attempt["id"])
    answered = []
    for a in answers:
        scenario = SCENARIO_INDEX.get(a["scenario_id"])
        if scenario:
            answered.append({"scenario_id": a["scenario_id"], "choice": a["choice"],
                             "correct": bool(a["is_correct"]), **feedback_view(scenario)})
    return jsonify(active=True, attempt_id=attempt["id"], display_name=attempt["display_name"],
                   completed=attempt["completed_at"] is not None,
                   answers=answered, summary=summarize(answers))


@bp.post("/api/quiz/answer")
def api_quiz_answer():
    data = json_body()
    scenario_id = require_string(data, "scenario_id", max_len=40)
    if not SCENARIO_ID_RE.fullmatch(scenario_id) or scenario_id not in SCENARIO_INDEX:
        reject(400, "Unknown scenario.")
    choice = require_choice(data, "choice", {"phishing", "legitimate"})

    attempt = current_attempt()
    if not attempt:
        reject(400, "No active quiz. Start the simulator first.")
    if attempt["completed_at"] is not None:
        reject(400, "This quiz is already finished. Start a new attempt to play again.")

    scenario = SCENARIO_INDEX[scenario_id]
    correct = (choice == "phishing") == scenario["is_phishing"]
    if not db.save_answer(attempt["id"], scenario_id, choice, correct):
        return jsonify(error="You have already answered this scenario."), 409

    answers = db.get_answers(attempt["id"])
    return jsonify(scenario_id=scenario_id, choice=choice, correct=correct,
                   **feedback_view(scenario), summary=summarize(answers))


@bp.post("/api/quiz/finish")
def api_quiz_finish():
    json_body()
    attempt = current_attempt()
    if not attempt:
        reject(400, "No active quiz to finish.")
    answers = db.get_answers(attempt["id"])
    if len(answers) < len(SCENARIOS):
        reject(400, f"Answer all {len(SCENARIOS)} scenarios before finishing.")
    db.complete_attempt(attempt["id"], learner_id())
    return jsonify(attempt_id=attempt["id"], summary=summarize(answers))


@bp.get("/api/results/latest")
def api_results_latest():
    attempt = db.latest_completed_attempt(learner_id())
    if not attempt:
        return jsonify(available=False)
    answers = db.get_answers(attempt["id"])
    return jsonify(available=True, attempt_id=attempt["id"],
                   display_name=attempt["display_name"],
                   completed_at=attempt["completed_at"], summary=summarize(answers))


@bp.get("/api/history")
def api_history():
    rows = db.list_attempts(learner_id())
    total = len(SCENARIOS)
    history = [{
        "attempt_id": r["id"], "display_name": r["display_name"],
        "started_at": r["started_at"], "completed_at": r["completed_at"],
        "answered": r["answered"], "correct": r["correct"], "total": total,
        "percentage": round(r["correct"] / total * 100, 1),
    } for r in rows]
    return jsonify(history=history)


# --------------------------------------------------------- analyzer API
@bp.post("/api/analyze/url")
def api_analyze_url():
    data = json_body()
    raw = require_string(data, "url", max_len=2048)
    try:
        return jsonify(analyze_url(raw))
    except URLValidationError as exc:
        return jsonify(error=str(exc)), 400


@bp.post("/api/analyze/headers")
def api_analyze_headers():
    data = json_body()
    raw = require_string(data, "headers", max_len=20000, allow_newlines=True)
    try:
        return jsonify(analyze_headers(raw))
    except HeaderValidationError as exc:
        return jsonify(error=str(exc)), 400


@bp.get("/api/header-samples")
def api_header_samples():
    return jsonify(samples=SAMPLE_HEADERS)

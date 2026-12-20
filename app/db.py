"""SQLite persistence for quiz attempts and answers.

Every query in this module uses `?` placeholders (parameterized queries), so
user-controlled values are never concatenated into SQL text.
"""
import sqlite3
from datetime import datetime, timezone

from flask import Flask, current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS attempts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    learner_id    TEXT    NOT NULL,
    display_name  TEXT,
    started_at    TEXT    NOT NULL,
    completed_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_attempts_learner ON attempts(learner_id);

CREATE TABLE IF NOT EXISTS answers (
    attempt_id   INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
    scenario_id  TEXT    NOT NULL,
    choice       TEXT    NOT NULL CHECK (choice IN ('phishing', 'legitimate')),
    is_correct   INTEGER NOT NULL CHECK (is_correct IN (0, 1)),
    answered_at  TEXT    NOT NULL,
    PRIMARY KEY (attempt_id, scenario_id)
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    conn = sqlite3.connect(current_app.config["DATABASE"])
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


def init_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()


# ---------------------------------------------------------------- attempts
def create_attempt(learner_id: str, display_name: str | None) -> int:
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO attempts (learner_id, display_name, started_at) VALUES (?, ?, ?)",
        (learner_id, display_name, _now()),
    )
    conn.commit()
    return cur.lastrowid


def get_attempt(attempt_id: int, learner_id: str):
    return get_db().execute(
        "SELECT * FROM attempts WHERE id = ? AND learner_id = ?",
        (attempt_id, learner_id),
    ).fetchone()


def complete_attempt(attempt_id: int, learner_id: str) -> None:
    conn = get_db()
    conn.execute(
        "UPDATE attempts SET completed_at = ? "
        "WHERE id = ? AND learner_id = ? AND completed_at IS NULL",
        (_now(), attempt_id, learner_id),
    )
    conn.commit()


def list_attempts(learner_id: str, limit: int = 20):
    return get_db().execute(
        "SELECT a.id, a.display_name, a.started_at, a.completed_at, "
        "       COUNT(ans.scenario_id) AS answered, "
        "       COALESCE(SUM(ans.is_correct), 0) AS correct "
        "FROM attempts a LEFT JOIN answers ans ON ans.attempt_id = a.id "
        "WHERE a.learner_id = ? GROUP BY a.id ORDER BY a.id DESC LIMIT ?",
        (learner_id, limit),
    ).fetchall()


def latest_completed_attempt(learner_id: str):
    return get_db().execute(
        "SELECT * FROM attempts WHERE learner_id = ? AND completed_at IS NOT NULL "
        "ORDER BY id DESC LIMIT 1",
        (learner_id,),
    ).fetchone()


# ----------------------------------------------------------------- answers
def save_answer(attempt_id: int, scenario_id: str, choice: str, is_correct: bool) -> bool:
    """Store an answer. Returns False if this scenario was already answered."""
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO answers (attempt_id, scenario_id, choice, is_correct, answered_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (attempt_id, scenario_id, choice, 1 if is_correct else 0, _now()),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        conn.rollback()
        return False


def get_answers(attempt_id: int):
    return get_db().execute(
        "SELECT scenario_id, choice, is_correct FROM answers WHERE attempt_id = ? "
        "ORDER BY answered_at, rowid",
        (attempt_id,),
    ).fetchall()

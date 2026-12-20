"""Scoring logic. All scoring happens on the server from stored answers, so a
learner cannot change their score by editing requests in the browser."""
from .scenarios import CATEGORY_ADVICE, POINTS_PER_CORRECT, SCENARIO_INDEX, SCENARIOS

CATEGORIES = [
    (90, "Excellent", "You spot phishing reliably. Keep sharing what you know with colleagues."),
    (75, "Good", "Solid awareness. Review the red flags you missed to close the remaining gaps."),
    (50, "Average", "You catch some attacks but miss others. Revisit the learning resources and retake the simulator."),
    (0, "Needs Improvement", "Phishing could catch you out. Study the red flags below and try the simulator again."),
]


def performance_category(percentage: float) -> dict:
    for threshold, label, message in CATEGORIES:
        if percentage >= threshold:
            return {"label": label, "message": message}
    return {"label": CATEGORIES[-1][1], "message": CATEGORIES[-1][2]}


def summarize(answers) -> dict:
    """Build a score summary from rows with scenario_id, choice, is_correct."""
    total = len(SCENARIOS)
    answered = len(answers)
    correct = sum(1 for a in answers if a["is_correct"])
    incorrect = answered - correct
    percentage = round(correct / total * 100, 1) if total else 0.0
    accuracy_so_far = round(correct / answered * 100, 1) if answered else 0.0

    missed = []
    false_alarms = 0
    missed_phish = 0
    for a in answers:
        if a["is_correct"]:
            continue
        scenario = SCENARIO_INDEX.get(a["scenario_id"])
        if not scenario:
            continue
        if scenario["is_phishing"]:
            missed_phish += 1
        else:
            false_alarms += 1
        missed.append({
            "scenario_id": scenario["id"],
            "topic": scenario["topic"],
            "your_answer": a["choice"],
            "correct_answer": "phishing" if scenario["is_phishing"] else "legitimate",
            "advice": CATEGORY_ADVICE.get(scenario["category"], ""),
        })

    recommendations = [m["advice"] for m in missed]
    if missed_phish:
        recommendations.append(
            f"You marked {missed_phish} phishing message(s) as safe. Slow down and check the sender domain, links and any request for credentials or money before trusting a message.")
    if false_alarms:
        recommendations.append(
            f"You flagged {false_alarms} legitimate message(s) as phishing. Caution is good, but look for positive signals too: matching domains, expected context and no unusual requests.")
    if answered == total and not missed:
        recommendations.append("Perfect score! Try the URL and Email Header analyzers to sharpen your technical skills.")

    return {
        "total_questions": total,
        "answered": answered,
        "correct": correct,
        "incorrect": incorrect,
        "points": correct * POINTS_PER_CORRECT,
        "max_points": total * POINTS_PER_CORRECT,
        "percentage": percentage,
        "accuracy_so_far": accuracy_so_far,
        "progress_percent": round(answered / total * 100) if total else 0,
        "complete": answered == total,
        "category": performance_category(percentage),
        "missed": missed,
        "recommendations": recommendations,
    }

"""Security Awareness Simulator: a closed, local quiz of SAMPLE messages. Nothing is sent to anyone,
no links are live, and no credentials are ever collected."""
from app.services.common import clamp

# id -> (is_phishing, channel, red-flag codes, difficulty)
SCENARIOS = {
    "s01": (True,  "sms",   ["urgency", "link", "payment"], 1),
    "s02": (False, "sms",   [], 1),
    "s03": (True,  "email", ["sender", "attachment", "urgency"], 2),
    "s04": (False, "email", [], 2),
    "s05": (True,  "chat",  ["secrecy", "payment", "authority"], 2),
    "s06": (True,  "sms",   ["code_request", "authority"], 1),
    "s07": (False, "sms",   [], 3),
    "s08": (True,  "email", ["lookalike_link", "credentials"], 3),
    "s09": (False, "chat",  [], 1),
    "s10": (True,  "chat",  ["too_good", "link"], 1),
    "s11": (True,  "email", ["lookalike_link", "urgency", "credentials"], 3),
    "s12": (False, "email", [], 3),
}
MIN_ATTEMPTS = 5


def score_attempt(scenario_id: str, decision: str) -> bool:
    is_phish = SCENARIOS[scenario_id][0]
    return (decision == "phishing") == is_phish


def awareness_risk(attempts: list[dict]) -> tuple[int | None, dict]:
    """Risk 0-100 (lower = better awareness). Falling for a scam (trusting phishing) costs 2x a false alarm."""
    n = len(attempts)
    stats = {"attempts": n, "correct": 0, "fell_for": 0, "false_alarms": 0, "weak_flags": {}}
    for a in attempts:
        is_phish = SCENARIOS[a["scenario_id"]][0]
        if a["correct"]:
            stats["correct"] += 1
        elif is_phish:
            stats["fell_for"] += 1
            for f in SCENARIOS[a["scenario_id"]][2]:
                stats["weak_flags"][f] = stats["weak_flags"].get(f, 0) + 1
        else:
            stats["false_alarms"] += 1
    if n < MIN_ATTEMPTS:
        return None, stats
    penalty = 2 * stats["fell_for"] + stats["false_alarms"]
    return clamp(100 * penalty / (2 * n)), stats

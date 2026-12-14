"""Shared primitives: coded findings (rendered per language at the API edge) and risk bands."""
from dataclasses import dataclass, field

from app.i18n import t


@dataclass
class Item:
    """A finding or recommendation identified by an i18n code, never by free text."""
    code: str
    params: dict = field(default_factory=dict)
    severity: str = "info"      # info | low | medium | high
    impact: int = 0             # recommendations only: 0-100, expected risk reduction if done
    effort: int = 1             # recommendations only: 1 (minutes) .. 3 (hours)

    def to_stored(self) -> dict:
        return {"code": self.code, "params": self.params, "severity": self.severity,
                "impact": self.impact, "effort": self.effort}


def render(stored: list[dict], lang: str) -> list[dict]:
    out = []
    for s in stored:
        out.append({"code": s["code"], "severity": s.get("severity", "info"),
                    "impact": s.get("impact", 0), "effort": s.get("effort", 1),
                    "text": t(s["code"], lang, **s.get("params", {}))})
    return out


def risk_level(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def clamp(value) -> int:
    return max(0, min(100, int(round(value))))

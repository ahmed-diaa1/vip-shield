"""Breach-exposure intelligence behind a provider interface.

Only a SYNTHETIC demo provider ships. To go live, implement `BreachProvider.lookup` against a
licensed service (e.g. a commercial breach-notification API) and keep the same return type.
No crawler is used and no stolen data is stored.
"""
import hashlib
import json
from dataclasses import dataclass
from typing import Protocol

from app import config
from app.services.common import Item, clamp


@dataclass
class BreachRecord:
    name: str
    date: str
    data_classes: list[str]


class BreachProvider(Protocol):
    name: str
    is_demo: bool

    def lookup(self, email: str) -> list[BreachRecord]: ...


class DemoProvider:
    name = "synthetic-demo"
    is_demo = True

    def __init__(self):
        raw = json.loads((config.DATA_DIR / "demo_breaches.json").read_text(encoding="utf-8"))
        self.breaches = raw["breaches"]
        self.emails = raw["emails"]
        self.common_sha1 = raw["common_sha1"]

    def lookup(self, email: str) -> list[BreachRecord]:
        ids = self.emails.get(hashlib.sha256(email.lower().encode()).hexdigest(), [])
        return [BreachRecord(**self.breaches[i]) for i in ids]

    def password_range(self, prefix: str) -> list[str]:
        """k-anonymity range: the client sends only the first 5 hex chars of SHA-1(password)."""
        prefix = prefix.upper()
        return [h[5:] for h in self.common_sha1 if h.startswith(prefix)]


provider: DemoProvider | None = None


def get_provider() -> DemoProvider:
    global provider
    if provider is None:
        provider = DemoProvider()
    return provider


CLASS_RISK = {"password_plaintext": 60, "financial": 65, "national_id": 55, "password_hash": 40,
              "phone": 22, "username": 15, "name": 10, "email": 8}


def assess_exposure(records: list[BreachRecord]) -> tuple[int, list[Item], list[Item], list[str]]:
    if not records:
        return 5, [Item("breach.none_demo", severity="info")], [Item("rec.breach.keep_hygiene", impact=3)], []
    classes = sorted({c for r in records for c in r.data_classes})
    top = max(CLASS_RISK.get(c, 5) for c in classes)
    score = clamp(top + 8 * (len(records) - 1))
    findings = [Item("breach.found", {"count": len(records)}, "high" if score >= 55 else "medium")]
    for r in records:
        findings.append(Item("breach.item", {"name": r.name, "date": r.date}, "medium"))
    recs = []
    if {"password_plaintext", "password_hash"} & set(classes):
        recs.append(Item("rec.breach.change_password", impact=30, effort=1, severity="high"))
        recs.append(Item("rec.breach.unique_passwords", impact=15, effort=2))
    if "financial" in classes:
        recs.append(Item("rec.breach.monitor_bank", impact=25, effort=1, severity="high"))
    if "national_id" in classes:
        recs.append(Item("rec.breach.id_fraud", impact=20, effort=2, severity="high"))
    if "phone" in classes:
        recs.append(Item("rec.breach.sim_phish", impact=10, effort=1))
    recs.append(Item("rec.breach.enable_mfa", impact=20, effort=1))
    return score, findings, recs, classes

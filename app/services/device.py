"""Device posture scoring. Input comes from a self-reported checklist or from the (planned) Android
agent, which may only read values exposed by official Android APIs (see docs/ANDROID_ROADMAP.md)."""
from app.services.common import Item, clamp

LOCK_RISK = {"none": 30, "pattern_or_short_pin": 12, "strong_pin_or_password": 3, "biometric": 0}


def assess_device(d: dict) -> tuple[int, list[Item], list[Item]]:
    risk = 0
    f: list[Item] = []
    r: list[Item] = []

    def bad(code, pts, sev, impact, effort=1, **params):
        nonlocal risk
        risk += pts
        f.append(Item(code, params, sev))
        r.append(Item("rec." + code, params, sev, impact=impact, effort=effort))

    lock = d["screen_lock"]
    if lock == "none":
        bad("dev.no_lock", LOCK_RISK[lock], "high", 30)
    elif lock == "pattern_or_short_pin":
        bad("dev.weak_lock", LOCK_RISK[lock], "medium", 10)
    else:
        risk += LOCK_RISK[lock]
    age = d.get("os_patch_age_days")
    if age is None:
        risk += 10
        f.append(Item("dev.patch_unknown", severity="low"))
    elif age > 180:
        bad("dev.patch_old", 30, "high", 28, 2, days=age)
    elif age > 90:
        bad("dev.patch_aging", 18, "medium", 16, 1, days=age)
    elif age > 30:
        risk += 8
        f.append(Item("dev.patch_recent", {"days": age}, "low"))
    if not d["os_supported"]:
        bad("dev.os_unsupported", 20, "high", 20, 3)
    if not d["encryption"]:
        bad("dev.no_encryption", 20, "high", 20, 1)
    if d["unknown_sources"]:
        bad("dev.unknown_sources", 15, "high", 15)
    if d["rooted"]:
        bad("dev.rooted", 25, "high", 25, 3)
    if not d["scanner_enabled"]:
        bad("dev.no_scanner", 8, "medium", 8)
    if not d["backup_enabled"]:
        bad("dev.no_backup", 4, "low", 4)
    if not d["find_my_device"]:
        bad("dev.no_find", 3, "low", 3)
    side = d.get("sideloaded_apps", 0)
    if side >= 4:
        bad("dev.sideloaded", 14, "high", 14, 2, count=side)
    elif side >= 1:
        bad("dev.sideloaded", 8, "medium", 8, 2, count=side)
    perm = d.get("risky_permission_apps", 0)
    if perm >= 4:
        bad("dev.permissions", 10, "medium", 10, 2, count=perm)
    elif perm >= 1:
        bad("dev.permissions", 4, "low", 4, 2, count=perm)
    if not f:
        f.append(Item("dev.all_good", severity="info"))
    return clamp(risk), f, r

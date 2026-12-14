"""Digital-identity impersonation triage. Works ONLY on data the owner types in: no platform is
crawled, scraped or queried. Evidence packages are sealed with a SHA-256 integrity hash."""
import hashlib
import json
import re
import unicodedata

from app.services.common import Item, clamp
from app.services.urlintel import (brand_lookalike, levenshtein, normalize_homoglyphs,
                                   registered_domain)
from urllib.parse import urlsplit

IMPERSONATION_TOKENS = ("official", "real", "backup", "support", "team", "page", "contact", "verified", "vip", "رسمي", "الدعم", "الرسمي", "حقيقي", "فريق", "خدمة", "عملاء")


def norm_handle(h: str) -> str:
    h = unicodedata.normalize("NFKC", h).lstrip("@").lower()
    return re.sub(r"[._\-\s]", "", h)


def norm_name(n: str) -> str:
    n = unicodedata.normalize("NFKC", n).lower()
    n = re.sub("[إأآٱ]", "ا", n).replace("ى", "ي").replace("ة", "ه")
    return re.sub(r"[^\w]+", " ", n).strip()


def similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    return 1 - levenshtein(a, b) / max(len(a), len(b), 1)


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return ""


def official_domain_map(official_urls: list[str]) -> dict[str, set[str]]:
    """Turn the owner's official URLs into a brand->domains map so lookalikes of THEM are caught."""
    out: dict[str, set[str]] = {}
    for u in official_urls:
        reg = registered_domain(_host(u))
        label = reg.split(".")[0]
        if len(label) >= 4:
            out.setdefault(label, set()).add(reg)
    return out


def assess_suspect(official: dict, suspect: dict, bio_score: int = 0) -> tuple[int, list[Item], list[Item]]:
    score, sig, rec = 5, [], []
    plat = suspect["platform"]
    off_handle = norm_handle(official["handles"].get(plat, ""))
    s_handle = norm_handle(suspect.get("handle", ""))
    raw_same = suspect.get("handle", "").lstrip("@").lower() == official["handles"].get(plat, "").lstrip("@").lower()

    if raw_same and off_handle:
        sig.append(Item("id.same_handle", severity="info"))
        score = 5
    elif off_handle and s_handle:
        if normalize_homoglyphs(s_handle) == normalize_homoglyphs(off_handle) or s_handle == off_handle:
            score += 50
            sig.append(Item("id.handle_visually_identical", severity="high"))
        else:
            d = levenshtein(s_handle, off_handle)
            if d <= 1:
                score += 38
                sig.append(Item("id.handle_near", {"distance": d}, "high"))
            elif d == 2 and len(off_handle) >= 6:
                score += 26
                sig.append(Item("id.handle_near", {"distance": d}, "medium"))
            elif off_handle in s_handle or s_handle in off_handle:
                extra = s_handle.replace(off_handle, "") if off_handle in s_handle else off_handle.replace(s_handle, "")
                tok = any(t in extra for t in IMPERSONATION_TOKENS) or extra.isdigit()
                score += 32 if tok else 20
                sig.append(Item("id.handle_contains", severity="high" if tok else "medium"))
    elif not off_handle:
        sig.append(Item("id.no_official_handle", {"platform": plat}, "low"))

    s_name, o_name = norm_name(suspect.get("display_name", "")), norm_name(official["display_name"])
    if s_name and o_name:
        sim = similarity(s_name, o_name)
        if s_name == o_name:
            score += 22
            sig.append(Item("id.name_identical", severity="medium"))
        elif sim >= 0.85:
            score += 14
            sig.append(Item("id.name_similar", {"pct": round(sim * 100)}, "medium"))

    url = suspect.get("profile_url", "")
    if url:
        host = _host(url)
        offs = official_domain_map(official.get("official_urls", []))
        off_hosts = {registered_domain(_host(u)) for u in official.get("official_urls", [])}
        look = brand_lookalike(host, offs) if host else None
        if look and registered_domain(host) not in off_hosts and look[0] in offs:
            score += 35
            sig.append(Item("id.url_lookalike", {"host": host}, "high"))

    age = suspect.get("account_age_days")
    if age is not None:
        if age < 30:
            score += 15
            sig.append(Item("id.new_account", {"days": age}, "medium"))
        elif age < 90:
            score += 7
            sig.append(Item("id.young_account", {"days": age}, "low"))
    if suspect.get("uses_my_photo"):
        score += 15
        sig.append(Item("id.uses_photo", severity="high"))
    if bio_score >= 35:
        score += 20
        sig.append(Item("id.bio_suspicious", {"score": bio_score}, "high"))
    if suspect.get("user_confirmed_suspicious"):
        score += 10
        sig.append(Item("id.user_flag", severity="medium"))

    # Optional user-supplied signals (still no platform access)
    followers = suspect.get("followers")
    if followers is not None and followers < 50 and (suspect.get("account_age_days") or 999) < 60:
        score += 12
        sig.append(Item("id.low_followers_new", {"followers": followers}, "medium"))
    if suspect.get("claims_verified") and not raw_same:
        score += 18
        sig.append(Item("id.claims_verified", severity="high"))
    if suspect.get("asks_for_money_or_data"):
        score += 25
        sig.append(Item("id.solicits_money_or_data", severity="high"))

    score = clamp(score)

    rec.append(Item("rec.id.preserve_evidence", impact=10, effort=1))
    if score >= 55:
        rec.append(Item("rec.id.report_platform", impact=35, effort=1, severity="high"))
        rec.append(Item("rec.id.warn_contacts", impact=18, effort=1, severity="high"))
        rec.append(Item("rec.id.dont_engage", impact=10, effort=1, severity="high"))
        rec.append(Item("rec.id.human_review", impact=12, effort=1, severity="medium"))
    elif score >= 35:
        rec.append(Item("rec.id.report_platform", impact=25, effort=1, severity="high"))
        rec.append(Item("rec.id.dont_engage", impact=8, effort=1))
        rec.append(Item("rec.id.monitor", impact=5, effort=1))
    else:
        rec.append(Item("rec.id.monitor", impact=5, effort=1))
    return score, sig, rec


def evidence_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

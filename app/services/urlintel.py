"""Static URL analysis. URLs are NEVER fetched: only their text is examined."""
import re
import unicodedata
from urllib.parse import urlsplit, unquote

from app.services.common import Item, clamp

URL_RE = re.compile(r"(?i)\b((?:https?://|www\.)[^\s<>\"'،؛]+|(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|click|link|support|online|site|co|me|eg|cc|ru|tk|ml|ga|cf|gq|zip|mov)(?:/[^\s<>\"'،؛]*)?)")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy",
              "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "link", "support", "loan", "work", "rest", "tk",
              "ml", "ga", "cf", "gq", "cc", "ru", "icu", "monster", "cam", "country", "men"}
SUSPICIOUS_WORDS = {"login", "signin", "verify", "verification", "secure", "security", "update",
                    "account", "wallet", "confirm", "recover", "unlock", "billing", "payment", "bonus"}
# Two-label public suffixes we need to treat correctly without shipping the full PSL.
SECOND_LEVEL = {"co.uk", "com.eg", "gov.eg", "org.eg", "edu.eg", "com.sa", "com.au", "co.in", "com.br"}

# brand keyword -> registered domains that are genuinely theirs
BRANDS = {
    "paypal": {"paypal.com"}, "google": {"google.com", "gmail.com", "youtube.com"},
    "facebook": {"facebook.com", "fb.com", "messenger.com"}, "instagram": {"instagram.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "apple": {"apple.com", "icloud.com"}, "amazon": {"amazon.com", "amazon.eg"},
    "whatsapp": {"whatsapp.com", "wa.me"}, "netflix": {"netflix.com"}, "telegram": {"telegram.org", "t.me"},
    "linkedin": {"linkedin.com"}, "twitter": {"twitter.com", "x.com"}, "tiktok": {"tiktok.com"},
    "binance": {"binance.com"}, "vodafone": {"vodafone.com", "vodafone.com.eg"},
    "fawry": {"fawry.com"}, "instapay": {"instapay.eg"}, "aramex": {"aramex.com"}, "dhl": {"dhl.com"},
    "fedex": {"fedex.com"}, "ups": {"ups.com"},
}
HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"})


def extract_urls(text: str, limit: int = 10) -> list[str]:
    seen, out = set(), []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:!?)»]")
        if u.lower() not in seen:
            seen.add(u.lower())
            out.append(u)
        if len(out) >= limit:
            break
    return out


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registered_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def normalize_homoglyphs(s: str) -> str:
    s = s.lower().translate(HOMOGLYPH).replace("rn", "m").replace("vv", "w")
    return s


def brand_lookalike(host: str, extra_domains: dict[str, set[str]] | None = None) -> tuple[str, str] | None:
    """Return (brand, matched_label) if `host` imitates a brand it does not belong to."""
    brands = dict(BRANDS)
    if extra_domains:
        brands.update(extra_domains)
    reg = registered_domain(host)
    labels = re.split(r"[.\-]", host.lower())
    candidates = set(labels) | {normalize_homoglyphs(x) for x in labels}
    for brand, official in brands.items():
        if reg in official:
            continue
        for lab in candidates:
            if not lab:
                continue
            if lab == brand or (len(brand) >= 5 and brand in lab):
                return brand, lab
            if len(brand) >= 5 and abs(len(lab) - len(brand)) <= 1 and levenshtein(lab, brand) == 1:
                return brand, lab
    return None


def _scripts(s: str) -> set[str]:
    out = set()
    for ch in s:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return out


def analyze_url(url: str) -> dict:
    """Return {'url','host','risk','signals':[Item...]} using lexical features only."""
    raw = url.strip()
    parse_target = raw if re.match(r"(?i)^https?://", raw) else "http://" + raw
    implicit_scheme = not re.match(r"(?i)^https?://", raw)
    try:
        parts = urlsplit(parse_target)
        host = (parts.hostname or "").lower()
    except ValueError:
        return {"url": raw, "host": "", "risk": 60, "signals": [Item("url.malformed", severity="medium")]}
    signals: list[Item] = []
    pts = 0

    def add(code, sev, pts_, **p):
        nonlocal pts
        signals.append(Item(code, p, sev))
        pts += pts_

    if not implicit_scheme and parts.scheme.lower() == "http":
        add("url.no_https", "medium", 15)
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or re.fullmatch(r"0x[0-9a-f]+|\d{8,}", host):
        add("url.ip_host", "high", 35)
    if "xn--" in host:
        add("url.punycode", "high", 35)
    if any(ord(c) > 127 for c in host):
        if len(_scripts(host)) > 1:
            add("url.mixed_script", "high", 35)
        else:
            add("url.idn", "medium", 15)
    if parts.username is not None or "@" in parts.netloc:
        add("url.userinfo", "high", 30)
    reg = registered_domain(host)
    if reg in SHORTENERS or host in SHORTENERS:
        add("url.shortener", "medium", 20, domain=reg)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        add("url.risky_tld", "medium", 15, tld=tld)
    depth = max(0, len(host.split(".")) - 2)
    if depth >= 3:
        add("url.deep_subdomain", "medium", 15, depth=depth)
    if host.count("-") >= 3:
        add("url.many_hyphens", "medium", 12)
    if len(raw) > 90:
        add("url.long", "low", 8, length=len(raw))
    look = brand_lookalike(host) if host else None
    if look:
        add("url.brand_lookalike", "high", 45, brand=look[0], label=look[1])
    decoded = unquote(parts.path + "?" + (parts.query or "")).lower()
    words = sorted({w for w in SUSPICIOUS_WORDS if w in host or w in decoded})
    if words:
        add("url.sensitive_words", "medium", min(10 + 4 * len(words), 22), words=", ".join(words[:4]))
    if re.search(r"(?i)(url|redirect|next|goto|continue|dest)=https?%?3?a?", parts.query or ""):
        add("url.redirect_param", "medium", 15)
    if len(re.findall(r"%[0-9a-f]{2}", raw, re.I)) >= 6:
        add("url.heavy_encoding", "low", 8)
    return {"url": raw, "host": host, "risk": clamp(pts), "signals": signals}

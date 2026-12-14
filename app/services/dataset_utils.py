"""Shared helpers for the real-data pipeline: language tags, leakage keys, PII scrubbing.

Leakage key = SHA-256 of the *model-normalised* text (Unicode/Arabic normalisation, URLs and long numbers
masked). Two messages that differ only in the link or a code therefore share a key, so near-duplicates cannot
straddle the train/test boundary.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata

from app.services.phishing import preprocess

_AR = re.compile(r"[\u0600-\u06FF]")
_LAT = re.compile(r"[A-Za-z]")
_URL = re.compile(r"(?i)(?:https?://|www\.)\S+|(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|click|link|online|site|ru|tk|cc|info|biz|app|co|me|eg)\b\S*")


def detect_lang(text: str) -> str:
    """'ar' when Arabic letters dominate, else 'en'. Coarse on purpose; sources may supply their own tag."""
    ar, lat = len(_AR.findall(text)), len(_LAT.findall(text))
    return "ar" if ar >= lat and ar > 0 else "en"


def has_url(text: str) -> bool:
    return bool(_URL.search(unicodedata.normalize("NFKC", text)))


def leak_key(text: str) -> str:
    return hashlib.sha256(preprocess(text).encode("utf-8")).hexdigest()


def normalise_label(v) -> int:
    s = str(v).strip().lower()
    if s in ("phishing", "1", "spam", "smishing", "true"):
        return 1
    if s in ("legitimate", "ham", "0", "false", "legit"):
        return 0
    raise ValueError(f"unknown label: {v!r}")


# ---------------------------------------------------------------- PII scrubbing
_DIGIT_MAP = {**{0x0660 + i: ord("0") + i for i in range(10)}, **{0x06F0 + i: ord("0") + i for i in range(10)}}
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}")
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_NID = re.compile(r"(?<!\d)[23]\d{13}(?!\d)")                 # Egyptian national ID: 14 digits, century digit 2/3
_PHONE = re.compile(r"(?<![\w])(?:\+|00)?\d[\d\s().-]{6,}\d(?![\w])")
_NUM = re.compile(r"\d{4,}")
_HANDLE = re.compile(r"(?<![\w@])@[A-Za-z0-9_.]{3,}")
_HOST = re.compile(r"^(?P<scheme>https?://)?(?:[^/@\s]*@)?(?P<host>[^/:?#\s]+)", re.I)
_SENT = re.compile("\uE000(\\d{1,3})\uE001")


def _host_only(url: str) -> str:
    """'https://evil.xyz/a?token=SECRET' -> 'https://evil.xyz' (scheme kept so URL analysis still sees a link)."""
    m = _HOST.match(url)
    if not m:
        return "[URL]"
    host = m.group("host").lower().rstrip(".,;)»]")
    return (m.group("scheme") or "") + host


def scrub_pii(text: str) -> tuple[str, dict]:
    """Best-effort removal of personal data. Returns (clean_text, {kind: count}).

    Removes e-mails, 14-digit national IDs, card numbers, phone numbers, @handles and every digit run of
    4+ (OTPs, amounts, account numbers). Links are reduced to scheme + host (paths/queries often carry
    tokens) so the domain signal that matters for phishing survives.
    NOT removed: personal names and free-text details. That is why a human reviews every report and why
    users see the scrubbed text before sending.
    """
    t = unicodedata.normalize("NFKC", text).translate(_DIGIT_MAP)
    counts: dict[str, int] = {}

    def sub(rx, repl, kind, s):
        s, n = rx.subn(repl, s)
        if n:
            counts[kind] = counts.get(kind, 0) + n
        return s

    t = sub(_EMAIL, "[EMAIL]", "email", t)
    hosts: list[str] = []

    def stash(m: re.Match) -> str:
        hosts.append(_host_only(m.group(0)))
        return f"\uE000{len(hosts) - 1}\uE001"

    t = sub(_URL, stash, "url", t)                                  # protect links from the digit rules below
    t = sub(_NID, "[NID]", "national_id", t)
    t = sub(_CARD, "[CARD]", "card", t)
    t = sub(_PHONE, "[PHONE]", "phone", t)
    t = sub(_HANDLE, "[HANDLE]", "handle", t)
    t = sub(_NUM, "[NUM]", "number", t)
    t = _SENT.sub(lambda m: hosts[int(m.group(1))], t)
    return re.sub(r"[ \t]+", " ", t).strip(), counts


# ---------------------------------------------------------------- corpus I/O
CORPUS_COLUMNS = ["row_id", "text", "label", "lang", "source", "group", "dialect"]


def read_corpus(path):
    """Read a corpus CSV and return a DataFrame with columns text,label(0/1),lang,source,group,dialect
    (+ row_id when present). Only `text` and `label` are mandatory in the file; `source` defaults to the file name."""
    import pandas as pd
    from pathlib import Path
    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    missing = {"text", "label"} - set(df.columns)
    if missing:
        raise ValueError(f"{path}: missing column(s) {sorted(missing)}")
    df["text"] = df["text"].astype(str).str.strip()
    df = df[df["text"] != ""].copy()
    df["label"] = [normalise_label(v) for v in df["label"]]
    for col, default in (("source", Path(path).stem), ("group", ""), ("dialect", ""), ("lang", "")):
        if col not in df.columns:
            df[col] = default
        df[col] = df[col].astype(str).str.strip()
    df.loc[df["source"] == "", "source"] = Path(path).stem
    miss = df["lang"] == ""
    df.loc[miss, "lang"] = [detect_lang(t) for t in df.loc[miss, "text"]]
    return df.reset_index(drop=True)

"""Hybrid, explainable phishing analysis for Arabic and English text.

Components
  1. ML text model  : word + char n-gram TF-IDF -> Logistic Regression (trained on the bundled dataset)
  2. Rule indicators: bilingual regex indicators (human readable reasons, small weight)
  3. URL analysis   : lexical features of every link (links are never fetched)
  4. Explainability : occlusion attribution - "how many points does the score drop if this word is removed?"
Final score = blend(ML, rules) refined by the worst link, then mapped to LOW / MEDIUM / HIGH.
"""
import json
import re
import threading
import unicodedata
from datetime import datetime, timezone

from app import config
from app.services.common import Item, clamp
from app.services.urlintel import analyze_url, extract_urls

DATASET = config.DATA_DIR / "phishing_synthetic_v2.csv"
MODEL_PATH = config.MODEL_DIR / "phishing_model.joblib"
META_PATH = config.MODEL_DIR / "phishing_model.meta.json"

_DIACRITICS = re.compile(r"[ؐ-ًؚ-ٰٟۖ-ۭـ]")
_URL_PLACEHOLDER = re.compile(r"(?i)(?:https?://|www\.)\S+|(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|click|link|online|site|ru|tk|cc)\b\S*")
_NUM = re.compile(r"\d{4,}")


def preprocess(text: str) -> str:
    """Normalize Arabic/English text so the model sees stable tokens (URLs and long numbers masked)."""
    t = unicodedata.normalize("NFKC", text)
    t = _URL_PLACEHOLDER.sub(" urltoken ", t)
    t = _DIACRITICS.sub("", t)
    t = re.sub("[إأآٱ]", "ا", t)
    t = t.replace("ى", "ي").replace("ة", "ه")
    t = _NUM.sub(" numtoken ", t)
    t = re.sub(r"[^\w\s]", " ", t.lower())
    return re.sub(r"\s+", " ", t).strip()


def build_pipeline():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import FeatureUnion, Pipeline
    feats = FeatureUnion([
        ("word", TfidfVectorizer(preprocessor=preprocess, ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("char", TfidfVectorizer(preprocessor=preprocess, analyzer="char_wb", ngram_range=(2, 5),
                                 min_df=3, sublinear_tf=True, max_features=60000)),
    ])
    return Pipeline([("features", feats),
                     ("clf", LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced"))])


def load_dataset():
    import pandas as pd
    return pd.read_csv(DATASET).dropna()


def train_and_save():
    import joblib
    import sklearn
    df = load_dataset()
    model = build_pipeline()
    model.fit(df["text"], (df["label"] == "phishing").astype(int))
    config.MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    META_PATH.write_text(json.dumps({
        "sklearn": sklearn.__version__, "rows": int(len(df)),
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset": DATASET.name}, indent=2), encoding="utf-8")
    return model


_model = None
_lock = threading.Lock()


def get_model():
    """Load the persisted model; retrain automatically if missing or built with another scikit-learn."""
    global _model
    with _lock:
        if _model is not None:
            return _model
        try:
            import joblib
            import sklearn
            meta = json.loads(META_PATH.read_text(encoding="utf-8"))
            if meta.get("sklearn") != sklearn.__version__:
                raise RuntimeError("scikit-learn version changed")
            _model = joblib.load(MODEL_PATH)
        except Exception:
            _model = train_and_save()
        return _model


def ml_probability(texts: list[str]) -> list[float]:
    return [float(p) for p in get_model().predict_proba(texts)[:, 1]]


# --------------------------------------------------------------------------- rule indicators
RULES = [
    ("phish.rule.urgency", "medium", 16,
     r"urgent|immediately|within \d+ ?(hours|hrs)|final warning|act now|expires? today|right away|"
     r"عاجل|فورا|فوراً|فورًا|خلال \d+ ساعة|تنبيه اخير|تنبيه أخير|حالا|حالاً|دلوقتي|النهاردة|ستتوقف|هيتقفل|هتتوقف"),
    ("phish.rule.credentials", "high", 24,
     r"password|pin\b|cvv|card number|recovery phrase|seed phrase|login details|"
     r"كلمة المرور|كلمه المرور|الرقم السري|رقم البطاقة|عبارة الاسترداد|رقم القومي|الرقم القومي"),
    ("phish.rule.send_code", "high", 30,
     r"(send|reply with|read me|give|share|forward|provide)[^.]{0,40}\b(code|otp)\b|"
     r"(ابعت|أرسل|ارسل|اعطني|أعطني|زودنا)[^.]{0,40}(كود|رمز|الكود|الرمز)"),
    ("phish.rule.payment_request", "medium", 18,
     r"gift cards?|processing fee|registration fee|redelivery fee|pay (a )?(small )?fee|transfer \$?\d|wire|"
     r"كروت شحن|رسوم|ادفع|حوّل|حول المبلغ|حوّل المبلغ"),
    ("phish.rule.secrecy", "high", 20,
     r"keep (this|it) (confidential|secret)|do not tell|don't tell|confidential|"
     r"سري|متقولش لحد|لا تخبر|لا تخبر أحدا"),
    ("phish.rule.too_good", "medium", 16,
     r"you (have )?won|winner|congratulations|guaranteed|double your|free gift|"
     r"مبروك|ربحت|الفائز|بضمان|ضاعف|هدية مجانية|تهانينا"),
    ("phish.rule.impersonation", "medium", 12,
     r"support team|customer service|security team|your bank|bank card|your account (has been|is|will be)|"
     r"خدمة عملاء|فريق الأمان|حسابك|بطاقتك"),
]
_RULES_C = [(c, s, w, re.compile(p, re.I)) for c, s, w, p in RULES]


_NEGATED = re.compile(r"(?i)\b(do not|don't|dont|never|won't|will not|not)\b|لا (تشارك|تعط|ترسل|تقل|تخبر)|لن |ابدا|أبدا|أبداً")
_NEGATION_SENSITIVE = {"phish.rule.send_code", "phish.rule.credentials"}


def _affirmative(text: str) -> str:
    """Drop sentences that warn AGAINST sharing ("never share this code") before code/credential rules."""
    parts = re.split(r"(?<=[.!؟?\n])\s+", text)
    return " ".join(p for p in parts if not _NEGATED.search(p))


def rule_indicators(text: str) -> tuple[list[Item], int]:
    norm = unicodedata.normalize("NFKC", text)
    affirmative = _affirmative(norm)
    items, pts = [], 0
    for code, sev, weight, rx in _RULES_C:
        if rx.search(affirmative if code in _NEGATION_SENSITIVE else norm):
            items.append(Item(code, severity=sev))
            pts += weight
    return items, min(pts, 100)


# --------------------------------------------------------------------------- explainability
def explain_tokens(text: str, max_tokens: int = 120, top: int = 6) -> list[dict]:
    """Occlusion attribution: score drop (in points) when each token is removed."""
    toks = preprocess(text).split()
    if not toks:
        return []
    toks = toks[:max_tokens]
    base = ml_probability([" ".join(toks)])[0]
    variants = [" ".join(toks[:i] + toks[i + 1:]) for i in range(len(toks))]
    probs = ml_probability(variants)
    agg: dict[str, float] = {}
    for tok, p in zip(toks, probs):
        if tok in ("urltoken", "numtoken"):
            continue
        agg[tok] = max(agg.get(tok, -100.0), (base - p) * 100)
    ranked = sorted(agg.items(), key=lambda kv: kv[1], reverse=True)
    return [{"token": k, "delta": round(v, 1)} for k, v in ranked[:top] if v >= 3.0]


# --------------------------------------------------------------------------- main entry
def verdict_code(score: int) -> str:
    return "phish.verdict.high" if score >= 70 else ("phish.verdict.medium" if score >= 35 else "phish.verdict.low")


def analyze_message(text: str, *, ml_fn=None, explain: bool = True) -> dict:
    """Full hybrid analysis. `ml_fn(text) -> probability in [0,1]` swaps the text model (used by the
    evaluation harness to score retrained or external models with the SAME blend); `explain=False`
    skips the (slow) occlusion attribution for bulk evaluation. Defaults keep production behaviour."""
    ml = (ml_fn(text) if ml_fn else ml_probability([text])[0]) * 100
    rule_items, rule_score = rule_indicators(text)
    base = 0.7 * ml + 0.3 * rule_score

    urls = [analyze_url(u) for u in extract_urls(text)]
    url_items: list[Item] = []
    worst = 0
    for u in urls:
        worst = max(worst, u["risk"])
        url_items.extend(u["signals"])
    score = base
    if urls:
        score = 0.75 * base + 0.25 * worst
        if worst >= 60:
            score = max(score, 70)
    if not rule_items and not url_items and ml < 20:
        score = min(score, 20)
    score = clamp(score)

    indicators = list(rule_items)
    for it in url_items:
        if all(it.code != x.code for x in indicators):
            indicators.append(it)
    if ml >= 60 and not rule_items:
        indicators.append(Item("phish.ml_pattern", severity="medium"))
    if not indicators:
        indicators.append(Item("phish.none_matched", severity="info"))

    return {
        "score": score, "verdict": verdict_code(score), "indicators": indicators,
        "components": {"ml": round(ml, 1), "rules": rule_score, "url": worst},
        "urls": [{"url": u["url"], "host": u["host"], "risk": u["risk"],
                  "signals": u["signals"]} for u in urls],
        "attribution": explain_tokens(text) if explain else [],
    }

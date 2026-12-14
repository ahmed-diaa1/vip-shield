"""Metric primitives, PII scrubbing and leakage keys."""
import numpy as np
import pytest

from app.services import evaluation as ev
from app.services.dataset_utils import detect_lang, has_url, leak_key, normalise_label, scrub_pii


def test_average_precision_known_values():
    assert ev.average_precision([1, 1, 0, 0], [0.9, 0.8, 0.2, 0.1]) == pytest.approx(1.0)
    # ranking 1,0,1,0 -> precision at recalls 0.5 and 1.0 = 1 and 2/3 -> AP = 0.5*1 + 0.5*(2/3)
    assert ev.average_precision([1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1]) == pytest.approx(0.5 + 0.5 * 2 / 3)
    assert np.isnan(ev.average_precision([1, 1], [0.2, 0.3]))


def test_roc_auc_and_ties():
    assert ev.roc_auc([1, 1, 0, 0], [0.9, 0.8, 0.2, 0.1]) == 1.0
    assert ev.roc_auc([1, 0], [0.5, 0.5]) == 0.5


def test_recall_at_fpr_respects_budget():
    y = [1] * 5 + [0] * 100  # 1% FPR budget = 1 false positive
    s = [0.9, 0.8, 0.7, 0.6, 0.5] + [0.55, 0.52] + [0.1] * 98   # two negatives (2% FPR) outrank the lowest positive
    r = ev.recall_at_fpr(y, s, 0.01)
    assert r["fpr"] <= 0.01 and r["recall"] == pytest.approx(0.8)


def test_calibration_metrics():
    y = [0, 0, 1, 1]
    assert ev.ece(y, [0.0, 0.0, 1.0, 1.0]) == pytest.approx(0.0)
    assert ev.ece([1, 1, 1, 1], [0.1] * 4) == pytest.approx(0.9)
    assert ev.brier([1, 0], [1.0, 0.0]) == 0.0


def test_tune_threshold_and_metrics():
    y = [0, 0, 0, 1, 1, 1]
    s = [0.1, 0.2, 0.3, 0.6, 0.7, 0.9]
    t = ev.tune_threshold(y, s)
    assert 0.3 < t["threshold"] <= 0.6 and t["f1"] == 1.0
    m = ev.metrics_at(y, s, 0.65)
    assert m["confusion"] == {"tp": 2, "fp": 0, "fn": 1, "tn": 3}


def test_group_bootstrap_is_wider_than_row_bootstrap():
    rng = np.random.default_rng(0)
    groups = np.repeat(np.arange(40), 5)                      # 40 groups of 5 near-identical rows
    base = rng.random(40) < 0.5
    y = np.repeat(base, 5).astype(int)
    s = np.where(np.repeat(rng.random(40) < 0.8, 5), y, 1 - y).astype(float)
    rows = ev.bootstrap_ci(y, s, 0.5, n_boot=300)["f1_ci95"]
    grp = ev.bootstrap_ci(y, s, 0.5, n_boot=300, groups=groups)["f1_ci95"]
    assert (grp[1] - grp[0]) >= (rows[1] - rows[0]) * 0.9


def test_scrub_removes_personal_data_but_keeps_link_host():
    raw = ("Call 01012345678 or mail ahmed@mail.com, ID 29801011234567, card 4111 1111 1111 1111 "
           "http://paypa1-login.xyz/a?token=SECRET123456 @ahmed_9 كودك ١٢٣٤٥٦")
    clean, counts = scrub_pii(raw)
    for secret in ("01012345678", "ahmed@mail.com", "29801011234567", "4111", "SECRET", "ahmed_9", "123456", "١٢٣"):
        assert secret not in clean
    assert "http://paypa1-login.xyz" in clean                  # domain is the signal that matters for phishing
    assert {"email", "national_id", "card", "phone", "handle", "url", "number"} <= set(counts)


def test_scrub_keeps_ordinary_text_and_is_idempotent():
    t = "Your subscription renewed for $250. Manage it in settings."
    assert scrub_pii(t)[0] == t
    once = scrub_pii("OTP ١٢٣٤٥٦ http://a.xyz/p")[0]
    assert scrub_pii(once)[0] == once


def test_leak_key_ignores_links_and_codes():
    assert leak_key("Verify now http://a.xyz/1 code 123456") == leak_key("Verify now http://b.top/9 code 987654")
    assert leak_key("verify now") != leak_key("verify later")


def test_helpers():
    assert detect_lang("حسابك تم إيقافه") == "ar" and detect_lang("Your account") == "en"
    assert has_url("see paypa1-login.xyz/a") and not has_url("hello there")
    assert normalise_label("ham") == 0 and normalise_label("Phishing") == 1
    with pytest.raises(ValueError):
        normalise_label("maybe")

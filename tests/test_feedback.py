"""Error-report loop (API + review + export) and the frozen-split tooling."""
import importlib.util
import json
from pathlib import Path

import pandas as pd
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from app import config, db  # noqa: E402
from app.main import app  # noqa: E402
from app.services import feedback as fb  # noqa: E402
from app.services.dataset_utils import leak_key  # noqa: E402

PW = "Str0ng-Passphrase-1"
SCAM = "URGENT: your account is blocked. Send your password to ahmed@mail.com or call 01012345678 http://paypa1-login.xyz/a?t=SECRET99"


@pytest.fixture()
def client(env):
    with TestClient(app) as c:
        yield c


def reg(c, email):
    r = c.post("/api/auth/register", json={"email": email, "name": "Fb User", "password": PW, "lang": "en"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def make_admin(email):
    with db.connect() as c:
        c.execute("UPDATE users SET role='admin' WHERE email=?", (email,))


def test_preview_shows_scrubbed_text_and_stores_nothing(client):
    h = reg(client, "u1@example.test")
    r = client.post("/api/feedback/preview", headers=h, json={"text": SCAM})
    assert r.status_code == 200 and "ahmed@mail.com" not in r.json()["scrubbed"] and "SECRET" not in r.json()["scrubbed"]
    assert client.get("/api/feedback", headers=h).json() == []


def test_submit_requires_consent_and_stores_only_scrubbed(client):
    h = reg(client, "u1@example.test")
    body = {"text": SCAM, "user_label": "phishing", "consent": False}
    assert client.post("/api/feedback", headers=h, json=body).status_code == 422
    r = client.post("/api/feedback", headers=h, json={**body, "consent": True})
    assert r.status_code == 201 and r.json()["status"] == "pending"
    with db.connect() as c:
        stored = c.execute("SELECT text_scrubbed FROM feedback_reports").fetchone()["text_scrubbed"]
    assert "ahmed@mail.com" not in stored and "01012345678" not in stored and "SECRET" not in stored
    assert client.post("/api/feedback", headers=h, json={**body, "consent": True}).status_code == 409   # duplicate
    assert client.post("/api/feedback", headers=h, json={**body, "consent": True, "x": 1}).status_code == 422


def test_review_requires_admin_and_hides_reporter(client):
    h = reg(client, "u1@example.test")
    client.post("/api/feedback", headers=h, json={"text": SCAM, "user_label": "legitimate", "consent": True})
    assert client.get("/api/admin/feedback", headers=h).status_code == 403
    ha = reg(client, "boss@example.test")
    make_admin("boss@example.test")
    q = client.get("/api/admin/feedback", headers=ha).json()
    assert len(q["items"]) == 1 and "user_id" not in q["items"][0] and q["stats"]["disagreements"] in (0, 1)
    rid = q["items"][0]["id"]
    assert client.post(f"/api/admin/feedback/{rid}/review", headers=h, json={"decision": "approve"}).status_code == 403
    assert client.post(f"/api/admin/feedback/{rid}/review", headers=ha, json={"decision": "approve"}).json()["status"] == "approved"
    assert client.post(f"/api/admin/feedback/{rid}/review", headers=ha, json={"decision": "reject"}).status_code == 409
    assert client.get("/api/feedback", headers=h).json()[0]["status"] == "approved"


def test_only_approved_rows_are_exported_without_identifiers(client):
    h = reg(client, "u1@example.test")
    ha = reg(client, "boss@example.test")
    make_admin("boss@example.test")
    for text in (SCAM, "Your parcel will arrive tomorrow, track it in the app."):
        client.post("/api/feedback", headers=h, json={"text": text, "user_label": "phishing", "consent": True})
    ids = [i["id"] for i in client.get("/api/admin/feedback", headers=ha).json()["items"]]
    client.post(f"/api/admin/feedback/{ids[0]}/review", headers=ha, json={"decision": "approve"})
    client.post(f"/api/admin/feedback/{ids[1]}/review", headers=ha, json={"decision": "reject", "note": "not phishing"})
    rows = fb.approved_rows()
    assert len(rows) == 1 and rows[0]["label"] == "phishing" and rows[0]["source"] == "user_feedback"
    assert not any(k in rows[0] for k in ("user_id", "email"))


def test_account_erasure_removes_reports_and_export_includes_them(client):
    h = reg(client, "u1@example.test")
    client.post("/api/feedback", headers=h, json={"text": SCAM, "user_label": "phishing", "consent": True})
    assert len(client.get("/api/me/export", headers=h).json()["feedback_reports"]) == 1
    assert client.request("DELETE", "/api/me", headers=h, json={"password": PW}).status_code == 200
    with db.connect() as c:
        assert c.execute("SELECT COUNT(*) n FROM feedback_reports").fetchone()["n"] == 0


# ------------------------------------------------------------------ frozen split + merge guard
def load_script(name):
    spec = importlib.util.spec_from_file_location(name, Path(config.ROOT) / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def workspace(tmp_path, monkeypatch):
    sf = load_script("split_frozen")
    monkeypatch.setattr(sf, "ROOT", tmp_path)
    (tmp_path / "data").mkdir()
    rows = []
    for src in ("S1", "S2", "S3"):
        for i in range(30):
            rows.append({"text": f"{src} scam number {i}: verify your password now {'x' * i}", "label": "phishing",
                         "source": src, "group": f"{src}-p{i}", "dialect": ""})
            rows.append({"text": f"{src} receipt {i}: your order shipped {'y' * i} thanks", "label": "legitimate",
                         "source": src, "group": f"{src}-l{i}", "dialect": ""})
    # a translation-like twin of an S3 (test) row living in S1 (train) via a shared group
    rows.append({"text": "completely different words but same group as test", "label": "phishing",
                 "source": "S1", "group": "S3-p0", "dialect": ""})
    pd.DataFrame(rows).to_csv(tmp_path / "data" / "all.csv", index=False)
    pd.DataFrame({"source": ["S1", "S2", "S3"], "license": ["CC0", "CC0", ""], "url": "u"}).to_csv(tmp_path / "data" / "sources.csv", index=False)
    return sf, tmp_path


def args(sf, **kw):
    import argparse
    base = dict(input=["data/all.csv"], test_sources="S3", registry="data/sources.csv", val_fraction=0.2, seed=7,
                no_scrub=False, force=False, outdir="data/real", frozen_dir="data/frozen")
    base.update(kw)
    return argparse.Namespace(**base)


def fix_license(tmp_path):
    pd.DataFrame({"source": ["S1", "S2", "S3"], "license": "CC0", "url": "u"}).to_csv(tmp_path / "data" / "sources.csv", index=False)


def test_split_refuses_unlicensed_sources(workspace):
    sf, tmp = workspace
    sf.ROOT = tmp
    with pytest.raises(SystemExit) as e:
        sf.build(args(sf, input=[str(tmp / "data" / "all.csv")]))
    assert "licen" in str(e.value).lower()


def test_split_is_source_based_write_once_and_verifiable(workspace):
    sf, tmp = workspace
    fix_license(tmp)
    a = args(sf, input=[str(tmp / "data" / "all.csv")])
    sf.build(a)
    test = pd.read_csv(tmp / "data/frozen/test.csv")
    train = pd.read_csv(tmp / "data/real/train.csv")
    val = pd.read_csv(tmp / "data/real/val.csv")
    assert set(test["source"]) == {"S3"} and "S3" not in (set(train["source"]) | set(val["source"]))
    assert "completely different words but same group as test" not in set(train["text"]) | set(val["text"])   # group leakage removed
    assert set(test["text"]).isdisjoint(train["text"]) and "row_id" in test.columns
    m = json.loads((tmp / "data/frozen/MANIFEST.json").read_text())
    assert m["build_report"]["removed_from_train_for_overlap_with_test"] >= 1
    sf.verify(args(sf))                                                   # intact -> returns normally
    with pytest.raises(SystemExit):                                       # write-once
        sf.build(a)
    (tmp / "data/frozen/test.csv").write_text((tmp / "data/frozen/test.csv").read_text() + "t99999,x,phishing,en,S3,g,\n")
    with pytest.raises(SystemExit) as e:                                  # tampering detected
        sf.verify(args(sf))
    assert e.value.code == 1


def test_merge_never_lets_feedback_into_the_frozen_test_set(client, workspace, monkeypatch):
    sf, tmp = workspace
    fix_license(tmp)
    sf.build(args(sf, input=[str(tmp / "data" / "all.csv")]))
    frozen_text = pd.read_csv(tmp / "data/frozen/test.csv")["text"].iloc[0]
    h = reg(client, "u1@example.test")
    ha = reg(client, "boss@example.test")
    make_admin("boss@example.test")
    for text in (frozen_text, "Brand new scam: pay the redelivery fee at once or lose your parcel"):
        client.post("/api/feedback", headers=h, json={"text": text, "user_label": "phishing", "consent": True})
    for item in client.get("/api/admin/feedback", headers=ha).json()["items"]:
        client.post(f"/api/admin/feedback/{item['id']}/review", headers=ha, json={"decision": "approve"})
    mf = load_script("merge_feedback")
    monkeypatch.setattr(config, "ROOT", tmp)
    monkeypatch.setattr("sys.argv", ["merge_feedback.py"])
    mf.main()
    out = pd.read_csv(tmp / "data/real/feedback_train.csv")
    assert len(out) == 1 and "Brand new scam" in out["text"].iloc[0]
    assert leak_key(frozen_text) not in {leak_key(t) for t in out["text"]}
    mf.main()                                                              # idempotent
    assert len(pd.read_csv(tmp / "data/real/feedback_train.csv")) == 1
    sf.verify(args(sf))                                                    # feedback_train.csv has no leakage

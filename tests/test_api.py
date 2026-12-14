"""HTTP-level smoke tests through the real FastAPI stack (skipped when fastapi is not installed)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

PW = "Str0ng-Passphrase-1"


@pytest.fixture()
def client(env):
    with TestClient(app) as c:
        yield c


def auth(c, email="api1@example.test"):
    r = c.post("/api/auth/register", json={"email": email, "name": "Api User", "password": PW, "lang": "en"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_health_and_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in client.get("/").headers["content-security-policy"]


def test_protected_routes_require_token(client):
    for path in ("/api/me", "/api/risk/summary", "/api/assessments", "/api/admin/stats"):
        assert client.get(path).status_code == 401


def test_full_flow_over_http(client):
    h = auth(client)
    r = client.post("/api/scan/phishing", headers=h, json={"text": "URGENT verify your password http://paypa1-login.xyz/a"})
    assert r.status_code == 200 and r.json()["risk"] in ("MEDIUM", "HIGH")
    aid = r.json()["assessment_id"]
    assert client.get(f"/api/report/{aid}/html?lang=ar", headers=h).text.count('dir="rtl"') == 1
    assert client.get("/api/risk/summary?lang=ar", headers=h).json()["domains"][0]["label"]
    assert client.post("/api/scan/phishing", headers=h, json={"text": "hi", "x": 1}).status_code == 422
    other = auth(client, "api2@example.test")
    assert client.get(f"/api/report/{aid}", headers=other).status_code == 404


def test_errors_are_localized(client):
    r = client.post("/api/auth/login?lang=ar", json={"email": "nobody@example.test", "password": "x"})
    assert r.status_code == 401 and "غير صحيحة" in r.json()["detail"]
    assert client.request("DELETE", "/api/me", headers=auth(client), json={"password": "wrong"}).status_code == 401

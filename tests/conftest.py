import pytest

from app import config, db, security


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Fresh SQLite database per test."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test.db")
    db.init_db()
    security.limiter.reset()
    return tmp_path

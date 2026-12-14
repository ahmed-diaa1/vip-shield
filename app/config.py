"""Central configuration. Everything security-relevant can be overridden by env vars."""
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "2.1.0"

DB_PATH = Path(os.environ.get("VIP_DB_PATH", ROOT / "vip_shield.db"))
DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "models"

TOKEN_TTL_MINUTES = int(os.environ.get("VIP_TOKEN_TTL_MINUTES", "60"))
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
MIN_PASSWORD_LENGTH = 10

# Optional: the account registered with this email becomes an administrator.
ADMIN_EMAIL = os.environ.get("VIP_ADMIN_EMAIL", "").strip().lower()

# Simple in-memory rate limits (requests per window, window in seconds).
RATE_AUTH = (10, 60)
RATE_SCAN = (60, 60)
RATE_FEEDBACK = (20, 60)
# Phishing score at or above which the model "says phishing" (MEDIUM+). Used to label feedback reports.
FLAG_THRESHOLD = 35


def secret_key() -> str:
    """Return the JWT signing key: env var first, else a generated key persisted locally."""
    env = os.environ.get("VIP_SECRET_KEY")
    if env:
        return env
    path = ROOT / ".secret_key"
    if path.exists():
        return path.read_text().strip()
    key = secrets.token_urlsafe(48)
    path.write_text(key)
    try:
        path.chmod(0o600)
    except OSError:  # Windows
        pass
    return key

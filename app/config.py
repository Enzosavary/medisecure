"""Central configuration. Every security parameter lives here so it can be
explained (and changed) in one place."""
import json
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"
SECRETS_FILE = INSTANCE_DIR / "secrets.json"


def load_or_create_secrets(path: Path = SECRETS_FILE) -> dict:
    """Three independent keys (key separation):
    - SECRET_KEY : signs the session cookie (HMAC, via itsdangerous)
    - DATA_KEY   : AES-256-GCM key for medical data at rest
    - LOG_KEY    : HMAC-SHA256 key for the tamper-evident audit-log chain
    Keys are stored OUTSIDE the database, in a file readable only by the owner
    (chmod 600), so a leaked database alone does not reveal medical data."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return json.loads(path.read_text())
    keys = {
        "SECRET_KEY": secrets.token_hex(32),
        "DATA_KEY": secrets.token_hex(32),   # 256-bit
        "LOG_KEY": secrets.token_hex(32),
    }
    path.write_text(json.dumps(keys, indent=2))
    os.chmod(path, 0o600)
    return keys


class Config:
    DATABASE = str(INSTANCE_DIR / "medisecure.db")
    SECURITY_LOG_FILE = str(BASE_DIR / "logs" / "security.log")

    # --- Session cookie hardening ---------------------------------------
    SESSION_COOKIE_NAME = "medisecure_session"
    SESSION_COOKIE_HTTPONLY = True          # not readable from JavaScript (XSS)
    SESSION_COOKIE_SAMESITE = "Strict"      # not sent on cross-site requests (CSRF)
    SESSION_COOKIE_SECURE = os.environ.get("MEDISECURE_HTTPS", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 8 * 3600   # absolute lifetime: 8 h
    IDLE_TIMEOUT_SECONDS = 15 * 60          # idle timeout: 15 min

    # --- Authentication -------------------------------------------------
    MAX_FAILED_LOGINS = 5                   # per account
    LOCKOUT_SECONDS = 15 * 60
    IP_LOGIN_LIMIT = int(os.environ.get("MEDISECURE_IP_LOGIN_LIMIT", "20"))  # per IP, all accounts (spraying)
    IP_LOGIN_WINDOW_SECONDS = 5 * 60
    PASSWORD_MIN_LENGTH = 12

    MAX_CONTENT_LENGTH = 64 * 1024          # reject oversized requests
    TESTING = False

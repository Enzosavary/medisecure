"""All security mechanisms of MediSecure, grouped by concept.

  1. Password storage      -> Argon2id (salted, slow, memory-hard)
  2. Password policy       -> length + blocklist + no username
  3. Data confidentiality  -> AES-256-GCM authenticated encryption (+ AAD binding)
  4. Audit logging         -> HMAC-SHA256 hash chain (tamper evidence)
  5. Authorization (RBAC)  -> role -> permission table + decorator
  6. CSRF protection       -> per-session synchronizer token
"""
import hashlib
import hmac
import logging
import os
import secrets
from datetime import datetime, timezone
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import abort, current_app, g, request, session

from .db import get_db

# ---------------------------------------------------------------------------
# 1. Password storage (Lecture 5: never store plaintext, hash + per-user salt)
# ---------------------------------------------------------------------------
# Argon2id generates a random 16-byte salt per password and embeds it in the
# hash string ($argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>). Its memory cost
# makes offline brute-force / dictionary / rainbow-table attacks expensive.
_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)
# Used when the username does not exist, so the response time is the same
# (prevents user enumeration through timing).
_DUMMY_HASH = _ph.hash("dummy-password-for-timing-equalisation")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    try:
        return _ph.verify(stored_hash or _DUMMY_HASH, password) and stored_hash is not None
    except (VerificationError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# 2. Password policy
# ---------------------------------------------------------------------------
COMMON_PASSWORDS = {
    "password", "password123", "123456789012", "qwertyuiop12", "letmein12345",
    "football2024", "september2026", "welcome12345", "admin1234567",
    "iloveyou1234", "passwordpassword", "azertyuiop12",
}


def password_problems(password: str, username: str) -> list[str]:
    problems = []
    min_len = current_app.config["PASSWORD_MIN_LENGTH"]
    if len(password) < min_len:
        problems.append(f"Password must be at least {min_len} characters long.")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("Password is too common.")
    if username and username.lower() in password.lower():
        problems.append("Password must not contain the username.")
    classes = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                   any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if classes < 3:
        problems.append("Use at least 3 of: lowercase, uppercase, digits, symbols.")
    return problems


# ---------------------------------------------------------------------------
# 3. Confidentiality + integrity of medical data at rest (Lecture 4)
# ---------------------------------------------------------------------------
# AES-GCM = symmetric encryption (confidentiality) + built-in MAC (integrity).
# The Associated Data (AAD) binds a ciphertext to its record: if someone with
# DB access copies patient A's ciphertext into patient B's row, decryption
# fails instead of silently showing the wrong data.
def _aesgcm() -> AESGCM:
    return AESGCM(bytes.fromhex(current_app.config["DATA_KEY"]))


def record_aad(patient_id: int, doctor_id: int, field: str) -> bytes:
    return f"medisecure|patient={patient_id}|doctor={doctor_id}|field={field}".encode()


def encrypt_field(plaintext: str, aad: bytes) -> bytes:
    nonce = os.urandom(12)                     # unique 96-bit nonce per encryption
    return nonce + _aesgcm().encrypt(nonce, plaintext.encode(), aad)


def decrypt_field(blob: bytes, aad: bytes) -> str:
    try:
        return _aesgcm().decrypt(blob[:12], blob[12:], aad).decode()
    except InvalidTag:
        audit("DATA_INTEGRITY_FAILURE", "failure", f"aad={aad.decode()}")
        return "[INTEGRITY ERROR - record has been tampered with]"


# ---------------------------------------------------------------------------
# 4. Tamper-evident audit log (HMAC chain, Lecture 4 HMAC)
# ---------------------------------------------------------------------------
# mac_i = HMAC(LOG_KEY, mac_{i-1} || fields_i). Modifying or deleting any
# entry breaks every following MAC; without LOG_KEY the attacker cannot
# recompute a valid chain.
_file_logger = logging.getLogger("medisecure.security")


def _entry_bytes(prev_mac, ts, user_id, username, role, ip, event, outcome, detail) -> bytes:
    parts = [prev_mac, ts, str(user_id), username or "", role or "", ip or "",
             event, outcome, detail or ""]
    return "\x1f".join(parts).encode()


def _mac(prev_mac, *fields) -> str:
    key = bytes.fromhex(current_app.config["LOG_KEY"])
    return hmac.new(key, _entry_bytes(prev_mac, *fields), hashlib.sha256).hexdigest()


def audit(event: str, outcome: str, detail: str = "", user=None):
    """Write one security event to the DB chain AND to logs/security.log."""
    db = get_db()
    user = user if user is not None else g.get("user")
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    user_id = user["id"] if user else None
    username = user["username"] if user else None
    role = user["role"] if user else None
    ip = request.remote_addr if request else None
    row = db.execute("SELECT mac FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["mac"] if row else "GENESIS"
    mac = _mac(prev, ts, user_id, username, role, ip, event, outcome, detail)
    db.execute(
        "INSERT INTO audit_log (ts,user_id,username,role,ip,event,outcome,detail,mac)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (ts, user_id, username, role, ip, event, outcome, detail, mac))
    db.commit()
    _file_logger.info("%s event=%s outcome=%s user=%s role=%s ip=%s detail=%s",
                      ts, event, outcome, username or "-", role or "-", ip or "-",
                      (detail or "-").replace("\n", " "))


def verify_audit_chain() -> tuple[bool, int | None, int]:
    """Returns (ok, first_broken_id, number_of_entries)."""
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    prev = "GENESIS"
    for r in rows:
        expected = _mac(prev, r["ts"], r["user_id"], r["username"], r["role"], r["ip"],
                        r["event"], r["outcome"], r["detail"])
        if not hmac.compare_digest(expected, r["mac"]):
            return False, r["id"], len(rows)
        prev = r["mac"]
    return True, None, len(rows)


# ---------------------------------------------------------------------------
# 5. Authorization: RBAC (Lecture 6) + least privilege
# ---------------------------------------------------------------------------
# Permissions are given to ROLES, users get a role. Note what is NOT here:
# the admin has no medical-data permission (least privilege / separation of
# duties): managing accounts does not require reading diagnoses.
ROLE_PERMISSIONS = {
    "patient": {"appointment:book", "appointment:read_own", "appointment:cancel_own",
                "record:read_own", "profile:read_own"},
    "doctor":  {"appointment:read_assigned", "appointment:update_assigned",
                "record:read_assigned", "record:create_assigned", "profile:read_own"},
    "admin":   {"user:list", "user:create", "user:update", "audit:read", "profile:read_own"},
}


def has_permission(user, permission: str) -> bool:
    return bool(user) and permission in ROLE_PERMISSIONS.get(user["role"], set())


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            from flask import redirect, url_for
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def require_permission(permission: str):
    """Decorator: deny by default unless the current role holds `permission`."""
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not has_permission(g.user, permission):
                audit("ACCESS_DENIED", "failure", f"missing permission {permission} on {request.path}")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def deny_object_access(what: str):
    """Object-level check failed (e.g. IDOR attempt on someone else's record)."""
    audit("ACCESS_DENIED", "failure", f"object-level check failed: {what}")
    abort(403)


# ---------------------------------------------------------------------------
# 6. CSRF protection (synchronizer token pattern)
# ---------------------------------------------------------------------------
def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            audit("CSRF_REJECTED", "failure", request.path)
            abort(400, description="Invalid or missing CSRF token.")

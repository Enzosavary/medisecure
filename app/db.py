"""SQLite access. ALL queries use parameter binding (?), never string
formatting, which removes SQL injection by construction."""
import os
import sqlite3

from flask import current_app, g

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT    NOT NULL UNIQUE,
    full_name        TEXT    NOT NULL,
    role             TEXT    NOT NULL CHECK (role IN ('patient','doctor','admin')),
    password_hash    TEXT    NOT NULL,              -- Argon2id, salted
    is_active        INTEGER NOT NULL DEFAULT 1,
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until     REAL    NOT NULL DEFAULT 0,
    session_epoch    INTEGER NOT NULL DEFAULT 0,    -- bump => all sessions invalid
    created_at       TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS appointments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id  INTEGER NOT NULL REFERENCES users(id),
    doctor_id   INTEGER NOT NULL REFERENCES users(id),
    start_time  TEXT    NOT NULL,
    reason      TEXT    NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'requested'
                CHECK (status IN ('requested','confirmed','cancelled','completed')),
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Medical content is stored ONLY as AES-256-GCM ciphertext (nonce || ct || tag)
CREATE TABLE IF NOT EXISTS medical_records (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id      INTEGER NOT NULL REFERENCES users(id),
    doctor_id       INTEGER NOT NULL REFERENCES users(id),
    appointment_id  INTEGER REFERENCES appointments(id),
    diagnosis_enc   BLOB    NOT NULL,
    notes_enc       BLOB    NOT NULL,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Append-only, HMAC-chained audit log
CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT    NOT NULL,
    user_id   INTEGER,
    username  TEXT,
    role      TEXT,
    ip        TEXT,
    event     TEXT    NOT NULL,
    outcome   TEXT    NOT NULL,
    detail    TEXT,
    mac       TEXT    NOT NULL       -- HMAC(LOG_KEY, previous mac || this entry)
);
"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_schema(db_path: str):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    con.commit()
    con.close()
    os.chmod(db_path, 0o600)     # DB file readable only by the service account

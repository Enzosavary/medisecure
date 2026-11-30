"""The SAME attacks, run against the insecure baseline.
Here a PASS means the attack SUCCEEDS (the vulnerability is real).
Test numbers match tests/test_security.py.
Run:  python -m pytest -v tests/test_baseline_attacks.py"""
import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "insecure_baseline"))
import app_insecure  # noqa: E402


@pytest.fixture
def bad(tmp_path, monkeypatch):
    monkeypatch.setattr(app_insecure, "DB_PATH", str(tmp_path / "insecure.db"))
    app_insecure.init_db()
    return app_insecure.app.test_client()


def login(c, u, p):
    return c.post("/login", data={"username": u, "password": p})


def status(aid):
    return sqlite3.connect(app_insecure.DB_PATH).execute(
        "SELECT status FROM appointments WHERE id=?", (aid,)).fetchone()[0]


def test_TC01_passwords_in_plaintext(bad):
    row = sqlite3.connect(app_insecure.DB_PATH).execute(
        "SELECT password FROM users WHERE username='alice'").fetchone()
    assert row[0] == "Alice-Patient#2026"


def test_TC02_unlimited_bruteforce(bad):
    for i in range(50):
        login(bad, "bob", f"guess{i}")
    assert login(bad, "bob", "Bob-Patient#2026").status_code == 302    # never locked


def test_TC03_sql_injection_login_bypass(bad):
    r = login(bad, "admin' --", "anything")
    assert r.status_code == 302
    assert any("role=admin" in h for h in r.headers.getlist("Set-Cookie"))


def test_TC04_idor_read_other_patients_record(bad):
    login(bad, "alice", "Alice-Patient#2026")
    r = bad.get("/record/2")                    # Bob's record
    assert r.status_code == 200 and b"Patellofemoral" in r.data


def test_TC05_patient_reaches_admin_page(bad):
    login(bad, "alice", "Alice-Patient#2026")
    r = bad.get("/admin/users")
    assert r.status_code == 200 and b"password=Admin-Secure#2026" in r.data


def test_TC08_privilege_escalation_by_editing_cookie(bad):
    login(bad, "alice", "Alice-Patient#2026")
    bad.set_cookie("role", "admin")
    assert b"(admin)" in bad.get("/admin/users").data


def test_TC09_stored_xss(bad):
    login(bad, "alice", "Alice-Patient#2026")
    bad.post("/appointments", data={"doctor_id": 2, "start_time": "x",
                                    "reason": "<script>alert(document.cookie)</script>"})
    assert b"<script>alert(document.cookie)</script>" in bad.get("/doctor").data


def test_TC10_no_csrf_protection(bad):
    login(bad, "bob", "Bob-Patient#2026")
    bad.get("/appointments/3/cancel")           # a simple link is enough
    assert status(3) == "cancelled"


def test_TC11_medical_data_in_plaintext(bad):
    assert b"Patellofemoral" in open(app_insecure.DB_PATH, "rb").read()

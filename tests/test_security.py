"""Security test cases for MediSecure.
Each test = one attack. A PASS means the attack is BLOCKED.
Run:  python -m pytest -v tests/test_security.py"""
import sqlite3

from conftest import audit_events, login, token

DB = lambda app: sqlite3.connect(app.config["DATABASE"])  # noqa: E731


# ---------------------------------------------------------------- Authentication (C1)
def test_TC01_passwords_are_salted_argon2_hashes(app):
    """T2: the database only contains Argon2id hashes; same password -> different hashes."""
    from app.security import hash_password
    con = DB(app)
    for _, h in con.execute("SELECT username, password_hash FROM users"):
        assert h.startswith("$argon2id$")
        assert "#2026" not in h                       # no clear-text password
    assert hash_password("Same-Password#1") != hash_password("Same-Password#1")   # random salt


def test_TC02_account_lockout_after_5_failures(app, client):
    """T3: after 5 wrong passwords, even the correct password is refused."""
    for _ in range(5):
        login(client, "bob", "Wrong-Guess#1234")
    assert login(client, "bob").status_code == 401
    assert "ACCOUNT_LOCKED" in [e[0] for e in audit_events(app)]


def test_TC03_sql_injection_on_login_is_rejected(client):
    """T1: classic SQL-injection payloads do not log the attacker in."""
    for payload in ["admin' --", "' OR '1'='1' --"]:
        assert login(client, payload, "x").status_code == 401
        assert client.get("/admin/users").status_code == 302    # still not logged in


# ---------------------------------------------------------------- Authorization (C3)
def test_TC04_patient_cannot_read_another_patients_record(app, client):
    """T4 (IDOR): Alice changes the record number in the URL to read Bob's record."""
    login(client, "alice")
    bob_record = DB(app).execute("SELECT id FROM medical_records WHERE patient_id=?",
                                 (app.ids["bob"],)).fetchone()[0]
    r = client.get(f"/patient/records/{bob_record}")
    assert r.status_code == 403 and b"Patellofemoral" not in r.data
    assert "ACCESS_DENIED" in [e[0] for e in audit_events(app)]


def test_TC05_patient_cannot_use_admin_functions(app, client):
    """T5: a patient opens the admin pages and tries to create an admin account."""
    login(client, "alice")
    assert client.get("/admin/users").status_code == 403
    r = client.post("/admin/users", data={"username": "evil", "full_name": "Evil", "role": "admin",
                                          "password": "Evil-Admin#2026!", "csrf_token": token(client)})
    assert r.status_code == 403
    assert DB(app).execute("SELECT COUNT(*) FROM users WHERE username='evil'").fetchone()[0] == 0


def test_TC06_doctor_only_sees_his_own_patients(app, client):
    """T6: Dr Martin treats Alice but not Bob."""
    login(client, "dr.martin")
    assert client.get(f"/doctor/patients/{app.ids['alice']}").status_code == 200
    assert client.get(f"/doctor/patients/{app.ids['bob']}").status_code == 403


def test_TC07_admin_cannot_read_medical_data(app, client):
    """T7 (least privilege): the administrator has no access to medical records."""
    login(client, "admin")
    assert client.get("/patient/records").status_code == 403
    assert client.get(f"/doctor/patients/{app.ids['alice']}").status_code == 403


# ---------------------------------------------------------------- Sessions (C2)
def test_TC08_modified_session_cookie_is_rejected(client):
    """T8: changing the content of the signed session cookie breaks its signature."""
    login(client, "alice")
    c = client.get_cookie("medisecure_session")
    payload, rest = c.value.split(".", 1)
    forged = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB") + "." + rest
    client.set_cookie("medisecure_session", forged)
    r = client.get("/patient/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# ---------------------------------------------------------------- Input / output (C5)
def test_TC09_stored_xss_is_escaped(app, client):
    """T9: a <script> typed by a patient is shown as text to the doctor."""
    login(client, "alice")
    client.post("/patient/appointments", data={
        "doctor_id": app.ids["dr.martin"], "start_time": "2030-01-01T10:00",
        "reason": "<script>alert(document.cookie)</script>", "csrf_token": token(client)})
    client.post("/logout", data={"csrf_token": token(client)})
    login(client, "dr.martin")
    r = client.get("/doctor/")
    assert b"<script>alert(document.cookie)</script>" not in r.data
    assert b"&lt;script&gt;" in r.data
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]


def test_TC10_csrf_token_required(app, client):
    """T10: a request without the secret form token is refused."""
    login(client, "alice")
    appt = DB(app).execute("SELECT id FROM appointments WHERE patient_id=? AND status='confirmed'",
                           (app.ids["alice"],)).fetchone()[0]
    assert client.post(f"/patient/appointments/{appt}/cancel").status_code == 400
    assert DB(app).execute("SELECT status FROM appointments WHERE id=?", (appt,)).fetchone()[0] == "confirmed"


# ---------------------------------------------------------------- Data protection (C4)
def test_TC11_medical_data_encrypted_and_tampering_detected(app, client):
    """T11 + T12: diagnoses are unreadable in the DB file, and a copied ciphertext is detected."""
    raw = open(app.config["DATABASE"], "rb").read()
    assert b"Acute bronchitis" not in raw and b"Patellofemoral" not in raw
    con = DB(app)
    alice_ct = con.execute("SELECT diagnosis_enc FROM medical_records WHERE patient_id=?",
                           (app.ids["alice"],)).fetchone()[0]
    con.execute("UPDATE medical_records SET diagnosis_enc=? WHERE patient_id=?", (alice_ct, app.ids["bob"]))
    con.commit()
    login(client, "bob")
    page = client.get("/patient/records").get_data(as_text=True)
    assert "INTEGRITY ERROR" in page and "Acute bronchitis" not in page


# ---------------------------------------------------------------- Logging (C6)
def test_TC12_audit_log_is_tamper_evident(app, client):
    """T13: an insider edits a log line directly in the database; the chain shows it."""
    login(client, "alice", "bad-password-xx")
    login(client, "admin")
    assert b"HMAC chain verified" in client.get("/admin/audit").data
    con = DB(app)
    target = con.execute("SELECT id FROM audit_log WHERE event='LOGIN_FAILED'").fetchone()[0]
    con.execute("UPDATE audit_log SET detail='nothing to see' WHERE id=?", (target,))
    con.commit()
    assert f"chain is broken at entry #{target}" in client.get("/admin/audit").get_data(as_text=True)

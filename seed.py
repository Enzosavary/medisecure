"""(Re)creates the demo database with sample users and data.
Usage:  python seed.py            (refuses if DB exists)
        python seed.py --reset    (deletes and recreates)"""
import os
import sys
from datetime import datetime, timedelta

from app import create_app
from app.db import get_db
from app.security import encrypt_field, hash_password, record_aad

# DEMO CREDENTIALS - for the local prototype only.
DEMO_USERS = [
    ("admin",      "Sara Admin",        "admin",   "Admin-Secure#2026"),
    ("dr.martin",  "Dr. Paul Martin",   "doctor",  "Martin-Clinic#2026"),
    ("dr.lindqvist", "Dr. Eva Lindqvist", "doctor", "Lindqvist-Clinic#2026"),
    ("alice",      "Alice Dupont",      "patient", "Alice-Patient#2026"),
    ("bob",        "Bob Svensson",      "patient", "Bob-Patient#2026"),
    ("carol",      "Carol Nilsson",     "patient", "Carol-Patient#2026"),
]


def main():
    app = create_app()
    db_path = app.config["DATABASE"]
    if os.path.exists(db_path) and os.path.getsize(db_path) > 0:
        if "--reset" not in sys.argv:
            con_check = __import__("sqlite3").connect(db_path)
            n = con_check.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            con_check.close()
            if n:
                print("Database already seeded. Use --reset to recreate it.")
                return
        else:
            os.remove(db_path)
            app = create_app()
    seed(app)
    print("Demo database created:", db_path)
    for u, _, role, pw in DEMO_USERS:
        print(f"  {role:8s} {u:14s} {pw}")


def seed(app):
    """Inserts demo users, appointments and encrypted records. Returns {username: id}."""
    with app.app_context():
        db = get_db()
        ids = {}
        for username, name, role, pw in DEMO_USERS:
            cur = db.execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (?,?,?,?)",
                             (username, name, role, hash_password(pw)))
            ids[username] = cur.lastrowid
        soon = datetime.now() + timedelta(days=3)
        past = datetime.now() - timedelta(days=20)
        appts = [
            ("alice", "dr.martin", past, "Persistent cough", "completed"),
            ("alice", "dr.martin", soon, "Follow-up", "confirmed"),
            ("bob", "dr.lindqvist", past, "Knee pain after running", "completed"),
            ("bob", "dr.lindqvist", soon + timedelta(days=1), "Physiotherapy plan", "requested"),
            ("carol", "dr.lindqvist", soon + timedelta(days=2), "Annual check-up", "requested"),
        ]
        appt_ids = []
        for p, d, when, reason, status in appts:
            cur = db.execute("INSERT INTO appointments (patient_id, doctor_id, start_time, reason, status)"
                             " VALUES (?,?,?,?,?)",
                             (ids[p], ids[d], when.strftime("%Y-%m-%d %H:%M"), reason, status))
            appt_ids.append(cur.lastrowid)
        records = [
            ("alice", "dr.martin", appt_ids[0], "Acute bronchitis",
             "Dry cough for 2 weeks, no fever. Prescribed rest and fluids. Re-check in 3 weeks."),
            ("bob", "dr.lindqvist", appt_ids[2], "Patellofemoral pain syndrome",
             "Pain on stairs. Reduce running volume, strengthening exercises, physiotherapy referral."),
        ]
        for p, d, aid, diag, notes in records:
            pid, did = ids[p], ids[d]
            db.execute("INSERT INTO medical_records (patient_id, doctor_id, appointment_id, diagnosis_enc, notes_enc)"
                       " VALUES (?,?,?,?,?)",
                       (pid, did, aid, encrypt_field(diag, record_aad(pid, did, "diagnosis")),
                        encrypt_field(notes, record_aad(pid, did, "notes"))))
        db.commit()
    return ids


if __name__ == "__main__":
    main()

"""Simulates an attacker / malicious insider who has direct access to the
database file (bypassing the web app). Used in the live demo.

  python scripts/insider_demo.py peek    -> what a stolen DB reveals (hashes + ciphertext only)
  python scripts/insider_demo.py swap    -> copy Alice's encrypted diagnosis into Bob's record
  python scripts/insider_demo.py log     -> silently edit the latest failed-login log entry
"""
import sqlite3
import sys
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "instance" / "medisecure.db"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("peek", "swap", "log"):
        print(__doc__)
        sys.exit(1)
    con = sqlite3.connect(DB)
    cmd = sys.argv[1]
    if cmd == "peek":
        print("users (username | role | password_hash):")
        for u, r, h in con.execute("SELECT username, role, password_hash FROM users"):
            print(f"  {u:13s} {r:8s} {h[:60]}...")
        print("\nmedical_records (patient_id | diagnosis_enc as hex):")
        for pid, blob in con.execute("SELECT patient_id, diagnosis_enc FROM medical_records"):
            print(f"  patient {pid}: {blob.hex()[:64]}...")
    elif cmd == "swap":
        alice = con.execute("SELECT id FROM users WHERE username='alice'").fetchone()[0]
        bob = con.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
        ct = con.execute("SELECT diagnosis_enc FROM medical_records WHERE patient_id=? LIMIT 1",
                         (alice,)).fetchone()[0]
        con.execute("UPDATE medical_records SET diagnosis_enc=? WHERE patient_id=?", (ct, bob))
        con.commit()
        print("Alice's encrypted diagnosis copied into Bob's record. Now log in as bob and open 'My medical records'.")
    else:
        row = con.execute("SELECT id, detail FROM audit_log WHERE event='LOGIN_FAILED' "
                          "ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            print("No LOGIN_FAILED entry yet: try a wrong password first.")
            return
        con.execute("UPDATE audit_log SET detail='harmless', event='LOGIN_SUCCESS' WHERE id=?", (row[0],))
        con.commit()
        print(f"Audit entry #{row[0]} rewritten. Now open Admin > Audit log.")


if __name__ == "__main__":
    main()

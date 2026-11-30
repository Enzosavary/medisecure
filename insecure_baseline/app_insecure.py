"""
!!! DELIBERATELY VULNERABLE BASELINE - FOR THE LOCAL DEMO ONLY !!!

The same medical scenario written the "naive" way, so that each attack can be
shown succeeding here and failing on MediSecure. Binds to 127.0.0.1 only.
Never deploy it. Each weakness is tagged [Vn] and listed in the report.

  python insecure_baseline/app_insecure.py   ->  http://127.0.0.1:5001
"""
import os
import sqlite3

from flask import Flask, make_response, redirect, render_template_string, request

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "insecure.db")
app = Flask(__name__)


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    con = db()
    con.executescript("""
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, full_name TEXT);
    CREATE TABLE appointments (id INTEGER PRIMARY KEY, patient_id INT, doctor_id INT,
                               start_time TEXT, reason TEXT, status TEXT);
    CREATE TABLE records (id INTEGER PRIMARY KEY, patient_id INT, doctor_id INT,
                          diagnosis TEXT, notes TEXT);
    -- [V1] passwords stored in plaintext   [V10] medical data stored in plaintext
    INSERT INTO users VALUES (1,'admin','Admin-Secure#2026','admin','Sara Admin');
    INSERT INTO users VALUES (2,'dr.martin','Martin-Clinic#2026','doctor','Dr. Paul Martin');
    INSERT INTO users VALUES (3,'dr.lindqvist','Lindqvist-Clinic#2026','doctor','Dr. Eva Lindqvist');
    INSERT INTO users VALUES (4,'alice','Alice-Patient#2026','patient','Alice Dupont');
    INSERT INTO users VALUES (5,'bob','Bob-Patient#2026','patient','Bob Svensson');
    INSERT INTO users VALUES (6,'carol','Carol-Patient#2026','patient','Carol Nilsson');
    INSERT INTO appointments VALUES (1,4,2,'2026-10-20 09:00','Persistent cough','completed');
    INSERT INTO appointments VALUES (2,5,3,'2026-10-21 10:00','Knee pain after running','completed');
    INSERT INTO appointments VALUES (3,5,3,'2026-12-01 10:00','Physiotherapy plan','requested');
    INSERT INTO records VALUES (1,4,2,'Acute bronchitis','Dry cough for 2 weeks, no fever.');
    INSERT INTO records VALUES (2,5,3,'Patellofemoral pain syndrome','Pain on stairs. Physiotherapy referral.');
    """)
    con.commit()
    con.close()


PAGE = """<!doctype html><title>Clinic (INSECURE)</title>
<p style="background:#b3261e;color:#fff;padding:6px">INSECURE BASELINE - demo only</p>
{% if user %}<p>Logged in as {{ user }} ({{ role }}) | <a href="/logout">logout</a></p>{% endif %}
{{ body|safe }}"""


def current():
    # [V3] identity and role come from plain, unsigned cookies the client can edit
    return request.cookies.get("uid"), request.cookies.get("role"), request.cookies.get("user")


def page(body):
    uid, role, user = current()
    return render_template_string(PAGE, body=body, user=user, role=role)


@app.route("/")
def index():
    uid, role, _ = current()
    if not uid:
        return redirect("/login")
    return redirect({"admin": "/admin/users", "doctor": "/doctor"}.get(role, "/patient"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page('<form method=post>User <input name=username> Pass <input name=password type=password>'
                    '<button>Login</button></form>')
    u, p = request.form.get("username", ""), request.form.get("password", "")
    # [V2] SQL built by string concatenation -> SQL injection
    query = f"SELECT * FROM users WHERE username = '{u}' AND password = '{p}'"
    try:
        row = db().execute(query).fetchone()
    except sqlite3.Error as e:
        return page(f"<p>Database error: {e}</p><pre>{query}</pre>"), 500   # [V11] verbose errors
    if not row:
        # [V8] no lockout, no rate limit; [V12] message reveals whether the user exists
        exists = db().execute(f"SELECT 1 FROM users WHERE username='{u}'").fetchone()
        return page("<p>Wrong password</p>" if exists else "<p>Unknown user</p>"), 401
    resp = make_response(redirect("/"))
    resp.set_cookie("uid", str(row["id"]))      # [V3] no HttpOnly, no signature
    resp.set_cookie("role", row["role"])
    resp.set_cookie("user", row["username"])
    return resp


@app.route("/logout")
def logout():
    resp = make_response(redirect("/login"))
    for c in ("uid", "role", "user"):
        resp.delete_cookie(c)
    return resp


@app.route("/patient")
def patient():
    uid, _, _ = current()
    if not uid:
        return redirect("/login")
    rows = db().execute(f"SELECT * FROM appointments WHERE patient_id={uid}").fetchall()
    recs = db().execute(f"SELECT * FROM records WHERE patient_id={uid}").fetchall()
    body = "<h2>My appointments</h2>" + "".join(
        f"<p>#{a['id']} {a['start_time']} - {a['reason']} [{a['status']}] "
        f"<a href='/appointments/{a['id']}/cancel'>cancel</a></p>" for a in rows)   # [V6] reason not escaped
    body += "<h2>My records</h2>" + "".join(
        f"<p><a href='/record/{r['id']}'>record {r['id']}</a></p>" for r in recs)
    body += ("<h2>Book</h2><form method=post action=/appointments>doctor id <input name=doctor_id>"
             " time <input name=start_time> reason <input name=reason><button>Book</button></form>")
    return page(body)


@app.route("/appointments", methods=["POST"])
def book():                                     # [V7] no CSRF token
    uid, _, _ = current()
    con = db()
    con.execute("INSERT INTO appointments (patient_id, doctor_id, start_time, reason, status) "
                "VALUES (?,?,?,?,'requested')",
                (uid, request.form.get("doctor_id"), request.form.get("start_time"), request.form.get("reason")))
    con.commit()
    return redirect("/patient")


@app.route("/appointments/<int:aid>/cancel")    # [V7] state change via GET, no CSRF, [V4] no owner check
def cancel(aid):
    con = db()
    con.execute("UPDATE appointments SET status='cancelled' WHERE id=?", (aid,))
    con.commit()
    return redirect("/patient")


@app.route("/record/<int:rid>")
def record(rid):
    uid, _, _ = current()
    if not uid:
        return redirect("/login")
    # [V4] IDOR: no check that the record belongs to the logged-in patient
    r = db().execute("SELECT * FROM records WHERE id=?", (rid,)).fetchone()
    if not r:
        return page("not found"), 404
    return page(f"<h2>{r['diagnosis']}</h2><p>{r['notes']}</p>")


@app.route("/doctor")
def doctor():
    uid, _, _ = current()
    rows = db().execute("SELECT * FROM appointments").fetchall()     # [V5] every appointment, not only own
    return page("<h2>Appointments</h2>" + "".join(
        f"<p>#{a['id']} patient {a['patient_id']} - {a['reason']}</p>" for a in rows))   # [V6] stored XSS


@app.route("/admin/users")
def admin_users():
    uid, _, _ = current()
    if not uid:                                 # [V5] only checks "logged in", not "is admin"
        return redirect("/login")
    rows = db().execute("SELECT * FROM users").fetchall()
    return page("<h2>Users</h2>" + "".join(
        f"<p>{u['id']} {u['username']} {u['role']} password={u['password']}</p>" for u in rows))
    # [V9] nothing is logged anywhere


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)

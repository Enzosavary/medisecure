import time
from collections import defaultdict, deque

from flask import (Blueprint, current_app, flash, g, redirect, render_template,
                   request, session, url_for)

from .db import get_db
from .security import (audit, hash_password, login_required, password_problems,
                       verify_password)

bp = Blueprint("auth", __name__)

# In-memory sliding window of login attempts per IP (online-attack throttling
# across many accounts = password spraying). A real deployment would use a
# shared store (e.g. Redis) or a reverse proxy rule.
_ip_attempts: dict[str, deque] = defaultdict(deque)

GENERIC_ERROR = "Invalid username or password."   # same message for every failure


def _ip_rate_limited(ip: str) -> bool:
    now = time.time()
    window = current_app.config["IP_LOGIN_WINDOW_SECONDS"]
    q = _ip_attempts[ip]
    while q and now - q[0] > window:
        q.popleft()
    q.append(now)
    return len(q) > current_app.config["IP_LOGIN_LIMIT"]


@bp.route("/")
def index():
    if g.user is None:
        return redirect(url_for("auth.login"))
    return redirect(url_for({"patient": "patient.dashboard", "doctor": "doctor.dashboard",
                             "admin": "admin.users"}[g.user["role"]]))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip()[:64]
    password = request.form.get("password", "")[:256]

    if _ip_rate_limited(request.remote_addr or "?"):
        audit("LOGIN_RATE_LIMITED", "failure", f"ip throttled, username={username}")
        return render_template("login.html", error="Too many attempts. Try again later."), 429

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    now = time.time()

    if user and user["locked_until"] > now:
        verify_password(None, password)          # keep timing uniform
        audit("LOGIN_BLOCKED_LOCKED", "failure", f"username={username}", user=user)
        return render_template("login.html", error=GENERIC_ERROR), 401

    if user is None or not verify_password(user["password_hash"], password) or not user["is_active"]:
        if user is not None:
            attempts = user["failed_attempts"] + 1
            locked_until = 0
            if attempts >= current_app.config["MAX_FAILED_LOGINS"]:
                locked_until = now + current_app.config["LOCKOUT_SECONDS"]
                audit("ACCOUNT_LOCKED", "failure", f"after {attempts} failed attempts", user=user)
                attempts = 0
            db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                       (attempts, locked_until, user["id"]))
            db.commit()
        audit("LOGIN_FAILED", "failure", f"username={username}", user=user)
        return render_template("login.html", error=GENERIC_ERROR), 401

    # Success: reset counters, NEW session (prevents session fixation)
    db.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (user["id"],))
    db.commit()
    session.clear()
    session["uid"] = user["id"]
    session["epoch"] = user["session_epoch"]
    session["login_at"] = session["last_seen"] = now
    g.user = user
    audit("LOGIN_SUCCESS", "success")
    return redirect(url_for("auth.index"))


@bp.route("/logout", methods=["POST"])      # POST + CSRF token: no logout-CSRF
@login_required
def logout():
    audit("LOGOUT", "success")
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    errors = []
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        if not verify_password(g.user["password_hash"], current):
            errors.append("Current password is incorrect.")
            audit("PASSWORD_CHANGE", "failure", "wrong current password")
        elif new != confirm:
            errors.append("New passwords do not match.")
        else:
            errors = password_problems(new, g.user["username"])
        if not errors:
            db = get_db()
            db.execute("UPDATE users SET password_hash=?, session_epoch=session_epoch+1 WHERE id=?",
                       (hash_password(new), g.user["id"]))
            db.commit()
            audit("PASSWORD_CHANGE", "success")
            session["epoch"] = g.user["session_epoch"] + 1   # keep THIS session, revoke others
            flash("Password changed. Other sessions have been signed out.")
            return redirect(url_for("auth.profile"))
    return render_template("profile.html", errors=errors)

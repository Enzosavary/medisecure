import time

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import (audit, hash_password, password_problems, require_permission,
                       verify_audit_chain)

bp = Blueprint("admin", __name__, url_prefix="/admin")

ROLES = ("patient", "doctor", "admin")


@bp.route("/users")
@require_permission("user:list")
def users():
    rows = get_db().execute(
        "SELECT id, username, full_name, role, is_active, locked_until, created_at "
        "FROM users ORDER BY role, username").fetchall()
    return render_template("admin/users.html", users=rows, roles=ROLES, now_ts=time.time())


@bp.route("/users", methods=["POST"])
@require_permission("user:create")
def create_user():
    username = request.form.get("username", "").strip()
    full_name = request.form.get("full_name", "").strip()
    role = request.form.get("role", "")
    password = request.form.get("password", "")
    errors = []
    if not (3 <= len(username) <= 32) or not username.replace(".", "").replace("_", "").isalnum():
        errors.append("Username: 3-32 chars, letters/digits/._ only.")
    if not (2 <= len(full_name) <= 80):
        errors.append("Full name: 2-80 chars.")
    if role not in ROLES:                     # allow-list validation
        errors.append("Invalid role.")
    errors += password_problems(password, username)
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        errors.append("Username already exists.")
    if errors:
        for e in errors:
            flash(e, "error")
        audit("USER_CREATE", "failure", f"username={username}: {'; '.join(errors)}")
        return redirect(url_for("admin.users"))
    db.execute("INSERT INTO users (username, full_name, role, password_hash) VALUES (?,?,?,?)",
               (username, full_name, role, hash_password(password)))
    db.commit()
    audit("USER_CREATE", "success", f"username={username} role={role}")
    flash(f"User {username} created.")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@require_permission("user:update")
def toggle_active(user_id):
    if user_id == g.user["id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin.users"))
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if u is None:
        return redirect(url_for("admin.users"))
    new_state = 0 if u["is_active"] else 1
    # bumping session_epoch kills the user's existing sessions immediately
    db.execute("UPDATE users SET is_active=?, session_epoch=session_epoch+1 WHERE id=?",
               (new_state, user_id))
    db.commit()
    audit("USER_ACTIVATE" if new_state else "USER_DEACTIVATE", "success", f"username={u['username']}")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@require_permission("user:update")
def unlock(user_id):
    db = get_db()
    db.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (user_id,))
    db.commit()
    audit("USER_UNLOCK", "success", f"user_id={user_id}")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@require_permission("audit:read")
def audit_log():
    ok, broken_id, count = verify_audit_chain()
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    audit("AUDIT_VIEW", "success", f"chain_ok={ok}")
    return render_template("admin/audit.html", rows=rows, ok=ok, broken_id=broken_id, count=count)

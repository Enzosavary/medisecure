from datetime import datetime

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import (audit, decrypt_field, deny_object_access, record_aad,
                       require_permission)

bp = Blueprint("patient", __name__, url_prefix="/patient")


@bp.route("/")
@require_permission("appointment:read_own")
def dashboard():
    # The query is scoped to g.user["id"]: the patient id NEVER comes from the client.
    appts = get_db().execute(
        "SELECT a.*, d.full_name AS doctor_name FROM appointments a "
        "JOIN users d ON d.id = a.doctor_id WHERE a.patient_id = ? ORDER BY a.start_time",
        (g.user["id"],)).fetchall()
    doctors = get_db().execute(
        "SELECT id, full_name FROM users WHERE role='doctor' AND is_active=1 ORDER BY full_name"
    ).fetchall()
    return render_template("patient/dashboard.html", appts=appts, doctors=doctors)


@bp.route("/appointments", methods=["POST"])
@require_permission("appointment:book")
def book():
    db = get_db()
    doctor_id = request.form.get("doctor_id", type=int)
    start = request.form.get("start_time", "")
    reason = request.form.get("reason", "").strip()
    errors = []
    doctor = db.execute("SELECT id FROM users WHERE id=? AND role='doctor' AND is_active=1",
                        (doctor_id,)).fetchone()
    if doctor is None:
        errors.append("Unknown doctor.")
    try:
        when = datetime.strptime(start, "%Y-%m-%dT%H:%M")
        if when < datetime.now():
            errors.append("Appointment must be in the future.")
    except ValueError:
        errors.append("Invalid date/time.")
    if not (3 <= len(reason) <= 300):
        errors.append("Reason must be 3-300 characters.")
    if errors:
        for e in errors:
            flash(e, "error")
        audit("APPOINTMENT_BOOK", "failure", "; ".join(errors))
        return redirect(url_for("patient.dashboard"))
    cur = db.execute(
        "INSERT INTO appointments (patient_id, doctor_id, start_time, reason) VALUES (?,?,?,?)",
        (g.user["id"], doctor_id, when.strftime("%Y-%m-%d %H:%M"), reason))
    db.commit()
    audit("APPOINTMENT_BOOK", "success", f"appointment={cur.lastrowid} doctor={doctor_id}")
    flash("Appointment requested.")
    return redirect(url_for("patient.dashboard"))


@bp.route("/appointments/<int:appt_id>/cancel", methods=["POST"])
@require_permission("appointment:cancel_own")
def cancel(appt_id):
    db = get_db()
    appt = db.execute("SELECT * FROM appointments WHERE id=?", (appt_id,)).fetchone()
    # Object-level authorization: the role check is not enough, the object
    # must also belong to the requester (prevents IDOR).
    if appt is None or appt["patient_id"] != g.user["id"]:
        deny_object_access(f"cancel appointment {appt_id}")
    if appt["status"] in ("requested", "confirmed"):
        db.execute("UPDATE appointments SET status='cancelled' WHERE id=?", (appt_id,))
        db.commit()
        audit("APPOINTMENT_CANCEL", "success", f"appointment={appt_id}")
        flash("Appointment cancelled.")
    return redirect(url_for("patient.dashboard"))


@bp.route("/records")
@require_permission("record:read_own")
def records():
    rows = get_db().execute(
        "SELECT r.*, d.full_name AS doctor_name FROM medical_records r "
        "JOIN users d ON d.id = r.doctor_id WHERE r.patient_id = ? ORDER BY r.created_at DESC",
        (g.user["id"],)).fetchall()
    recs = [_decrypt(r) for r in rows]
    audit("RECORD_READ", "success", f"own records ({len(recs)})")
    return render_template("patient/records.html", records=recs)


@bp.route("/records/<int:rec_id>")
@require_permission("record:read_own")
def record_detail(rec_id):
    r = get_db().execute(
        "SELECT r.*, d.full_name AS doctor_name FROM medical_records r "
        "JOIN users d ON d.id = r.doctor_id WHERE r.id = ?", (rec_id,)).fetchone()
    if r is None or r["patient_id"] != g.user["id"]:
        deny_object_access(f"read record {rec_id}")
    audit("RECORD_READ", "success", f"record={rec_id}")
    return render_template("patient/records.html", records=[_decrypt(r)])


def _decrypt(r):
    d = dict(r)
    d["diagnosis"] = decrypt_field(r["diagnosis_enc"], record_aad(r["patient_id"], r["doctor_id"], "diagnosis"))
    d["notes"] = decrypt_field(r["notes_enc"], record_aad(r["patient_id"], r["doctor_id"], "notes"))
    return d

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .routes_patient import _decrypt
from .security import (audit, deny_object_access, encrypt_field, record_aad,
                       require_permission)

bp = Blueprint("doctor", __name__, url_prefix="/doctor")


def _is_treating_doctor(doctor_id: int, patient_id: int) -> bool:
    """Least privilege: a doctor sees a patient only if a care relationship
    exists (an appointment with this doctor that was not cancelled)."""
    return get_db().execute(
        "SELECT 1 FROM appointments WHERE doctor_id=? AND patient_id=? AND status!='cancelled'",
        (doctor_id, patient_id)).fetchone() is not None


@bp.route("/")
@require_permission("appointment:read_assigned")
def dashboard():
    appts = get_db().execute(
        "SELECT a.*, p.full_name AS patient_name FROM appointments a "
        "JOIN users p ON p.id = a.patient_id WHERE a.doctor_id = ? ORDER BY a.start_time",
        (g.user["id"],)).fetchall()
    return render_template("doctor/dashboard.html", appts=appts)


@bp.route("/appointments/<int:appt_id>/status", methods=["POST"])
@require_permission("appointment:update_assigned")
def set_status(appt_id):
    db = get_db()
    appt = db.execute("SELECT * FROM appointments WHERE id=?", (appt_id,)).fetchone()
    if appt is None or appt["doctor_id"] != g.user["id"]:
        deny_object_access(f"update appointment {appt_id}")
    new = request.form.get("status")
    allowed = {"requested": {"confirmed", "cancelled"}, "confirmed": {"completed", "cancelled"}}
    if new not in allowed.get(appt["status"], set()):
        flash("Invalid status transition.", "error")
        return redirect(url_for("doctor.dashboard"))
    db.execute("UPDATE appointments SET status=? WHERE id=?", (new, appt_id))
    db.commit()
    audit("APPOINTMENT_STATUS", "success", f"appointment={appt_id} {appt['status']}->{new}")
    return redirect(url_for("doctor.dashboard"))


@bp.route("/patients/<int:patient_id>")
@require_permission("record:read_assigned")
def patient_file(patient_id):
    db = get_db()
    patient = db.execute("SELECT id, full_name, username FROM users WHERE id=? AND role='patient'",
                         (patient_id,)).fetchone()
    if patient is None or not _is_treating_doctor(g.user["id"], patient_id):
        deny_object_access(f"patient file {patient_id}")
    rows = db.execute(
        "SELECT r.*, d.full_name AS doctor_name FROM medical_records r "
        "JOIN users d ON d.id = r.doctor_id WHERE r.patient_id=? ORDER BY r.created_at DESC",
        (patient_id,)).fetchall()
    appts = db.execute("SELECT * FROM appointments WHERE patient_id=? AND doctor_id=? "
                       "ORDER BY start_time", (patient_id, g.user["id"])).fetchall()
    audit("RECORD_READ", "success", f"patient={patient_id} records={len(rows)}")
    return render_template("doctor/patient.html", patient=patient,
                           records=[_decrypt(r) for r in rows], appts=appts)


@bp.route("/patients/<int:patient_id>/records", methods=["POST"])
@require_permission("record:create_assigned")
def add_record(patient_id):
    if not _is_treating_doctor(g.user["id"], patient_id):
        deny_object_access(f"create record for patient {patient_id}")
    diagnosis = request.form.get("diagnosis", "").strip()
    notes = request.form.get("notes", "").strip()
    appt_id = request.form.get("appointment_id", type=int)
    if not (2 <= len(diagnosis) <= 200) or len(notes) > 4000:
        flash("Diagnosis 2-200 chars, notes max 4000 chars.", "error")
        return redirect(url_for("doctor.patient_file", patient_id=patient_id))
    db = get_db()
    if appt_id is not None:
        ok = db.execute("SELECT 1 FROM appointments WHERE id=? AND doctor_id=? AND patient_id=?",
                        (appt_id, g.user["id"], patient_id)).fetchone()
        if not ok:
            deny_object_access(f"link record to appointment {appt_id}")
    did = g.user["id"]
    cur = db.execute(
        "INSERT INTO medical_records (patient_id, doctor_id, appointment_id, diagnosis_enc, notes_enc)"
        " VALUES (?,?,?,?,?)",
        (patient_id, did, appt_id,
         encrypt_field(diagnosis, record_aad(patient_id, did, "diagnosis")),
         encrypt_field(notes, record_aad(patient_id, did, "notes"))))
    db.commit()
    audit("RECORD_CREATE", "success", f"record={cur.lastrowid} patient={patient_id}")
    flash("Consultation record saved (encrypted at rest).")
    return redirect(url_for("doctor.patient_file", patient_id=patient_id))

import logging
import os
import time

from flask import Flask, g, render_template, request, session

from .config import Config, load_or_create_secrets
from .db import close_db, get_db, init_schema
from .security import audit, check_csrf, csrf_token, has_permission


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(load_or_create_secrets())
    if overrides:
        app.config.update(overrides)

    init_schema(app.config["DATABASE"])
    _setup_file_logging(app.config["SECURITY_LOG_FILE"])
    app.teardown_appcontext(close_db)

    from .routes_auth import bp as auth_bp
    from .routes_patient import bp as patient_bp
    from .routes_doctor import bp as doctor_bp
    from .routes_admin import bp as admin_bp
    for bp in (auth_bp, patient_bp, doctor_bp, admin_bp):
        app.register_blueprint(bp)

    @app.before_request
    def load_user_and_enforce_session():
        """Runs on EVERY request: re-validates the session against the DB.
        The role is read from the database, never trusted from the client."""
        g.user = None
        uid = session.get("uid")
        if uid is None:
            return
        now = time.time()
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        reason = None
        if user is None or not user["is_active"]:
            reason = "account missing or deactivated"
        elif session.get("epoch") != user["session_epoch"]:
            reason = "session revoked (password reset / deactivation)"
        elif now - session.get("last_seen", 0) > app.config["IDLE_TIMEOUT_SECONDS"]:
            reason = "idle timeout"
        elif now - session.get("login_at", 0) > app.config["PERMANENT_SESSION_LIFETIME"]:
            reason = "absolute session timeout"
        if reason:
            session.clear()
            audit("SESSION_ENDED", "info", reason, user=user)
            return
        g.user = user
        session["last_seen"] = now

    @app.before_request
    def csrf_protect():
        check_csrf()

    @app.after_request
    def security_headers(resp):
        h = resp.headers
        h["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cache-Control"] = "no-store"          # medical pages must not be cached
        if app.config["SESSION_COOKIE_SECURE"]:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    @app.context_processor
    def inject_helpers():
        return {"csrf_token": csrf_token, "can": lambda p: has_permission(g.get("user"), p)}

    @app.errorhandler(400)
    def bad_request(e):
        return render_template("errors/error.html", code=400, message=e.description), 400

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("errors/error.html", code=403,
                               message="You are not authorised to access this resource."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("errors/error.html", code=404, message="Page not found."), 404

    @app.errorhandler(413)
    def too_large(_e):
        return render_template("errors/error.html", code=413, message="Request too large."), 413

    @app.errorhandler(500)
    def server_error(_e):
        # Generic message: no stack trace or SQL error is ever shown to the user.
        return render_template("errors/error.html", code=500, message="Internal error."), 500

    return app


def _setup_file_logging(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    logger = logging.getLogger("medisecure.security")
    if not any(isinstance(h, logging.FileHandler) and h.baseFilename == os.path.abspath(path)
               for h in logger.handlers):
        fh = logging.FileHandler(path)
        fh.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(fh)
    logger.setLevel(logging.INFO)
    logger.propagate = False

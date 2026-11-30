import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app          # noqa: E402
from app import routes_auth         # noqa: E402
from seed import DEMO_USERS, seed   # noqa: E402

PASSWORDS = {u: pw for u, _, _, pw in DEMO_USERS}


@pytest.fixture
def app(tmp_path):
    app = create_app({"DATABASE": str(tmp_path / "test.db"),
                      "SECURITY_LOG_FILE": str(tmp_path / "security.log"),
                      "TESTING": True})
    app.ids = seed(app)
    routes_auth._ip_attempts.clear()
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def login(client, username, password=None):
    page = client.get("/login").get_data(as_text=True)
    return client.post("/login", data={"username": username,
                                       "password": password or PASSWORDS[username],
                                       "csrf_token": csrf_from(page)})


def token(client, path="/profile"):
    """CSRF token of the current (logged-in) session."""
    return csrf_from(client.get(path).get_data(as_text=True))


def audit_events(app):
    import sqlite3
    con = sqlite3.connect(app.config["DATABASE"])
    rows = con.execute("SELECT event, outcome, username, detail FROM audit_log ORDER BY id").fetchall()
    con.close()
    return rows

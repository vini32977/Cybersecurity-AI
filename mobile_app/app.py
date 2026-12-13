
import os
import sqlite3
import secrets
from datetime import datetime, timezone, timedelta
from functools import wraps
from streamlit_autorefresh import st_autorefresh
from core.event_generator import EventGenerator

from flask import (
    Flask, request, redirect, url_for,
    session, flash, render_template_string, make_response
)
from flask_wtf.csrf import CSRFProtect
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash


# --------------------------------------------------
# APP CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "sentinelai-local-development-secret-2026"
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

csrf = CSRFProtect(app)

DB_NAME = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "sentinel.db"
)


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def connect():
    db = sqlite3.connect(DB_NAME)
    db.row_factory = sqlite3.Row
    return db


def initialize():
    db = connect()

    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'employee'
        );

        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            first_seen TEXT,
            UNIQUE(user_id, device_id)
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            device_id TEXT,
            user_agent TEXT,
            login_time TEXT,
            active INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        activity TEXT,
        risk INTEGER,
        details TEXT,
        timestamp TEXT,
        status TEXT DEFAULT 'NEW',
        session_id TEXT
        );
    """)
        # Safely migrate existing databases
    columns = [
        row[1] for row in
        db.execute("PRAGMA table_info(events)").fetchall()
    ]

    if "session_id" not in columns:
        db.execute(
            "ALTER TABLE events ADD COLUMN session_id TEXT"
        )
    db.commit()
    db.close()


def log_event(username, activity, risk, details, session_id=None):

    db = connect()

    db.execute("""
        INSERT INTO events(
            username,
            activity,
            risk,
            details,
            timestamp,
            session_id
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        username,
        activity,
        risk,
        details,
        datetime.now(timezone.utc).isoformat(),
        session_id
    ))

    db.commit()
    db.close()
  


# --------------------------------------------------
# HTML LAYOUT
# --------------------------------------------------

BASE = """
<!DOCTYPE html>
<html>
<head>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#101827">

    <title>SentinelAI Employee Portal</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            padding: 20px;
            background: #101827;
            color: #f1f5f9;
            font-family: Arial, sans-serif;
        }

        .container {
            max-width: 480px;
            margin: 35px auto;
        }

        .header {
            text-align: center;
            margin-bottom: 25px;
        }

        .header h2 {
            color: #60a5fa;
        }

        .card {
            background: #1e293b;
            padding: 22px;
            margin-bottom: 18px;
            border-radius: 14px;
        }

        input {
            width: 100%;
            padding: 13px;
            margin: 9px 0;
            border: 1px solid #475569;
            border-radius: 8px;
            background: #0f172a;
            color: white;
        }

        button, .btn {
            display: block;
            width: 100%;
            padding: 13px;
            margin-top: 12px;
            border: none;
            border-radius: 8px;
            background: #2563eb;
            color: white;
            font-weight: bold;
            text-align: center;
            text-decoration: none;
            cursor: pointer;
        }

        a {
            color: #60a5fa;
        }

        .status {
            color: #4ade80;
            font-weight: bold;
        }

        .muted {
            color: #94a3b8;
            font-size: 13px;
        }

        .flash {
            background: #7f1d1d;
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 15px;
        }
    </style>
    <link rel="manifest" href="/static/manifest.json">
    <link rel="icon" href="/static/icon.svg">

    <script>
    if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
    navigator.serviceWorker.register("/static/sw.js");
    });
}
</script>
</head>

<body>
<div class="container">

    <div class="header">
        <h2>🛡️ SentinelAI</h2>
        <p class="muted">Employee Security Portal</p>
    </div>

    {% with messages = get_flashed_messages() %}
        {% for message in messages %}
            <div class="flash">{{ message }}</div>
        {% endfor %}
    {% endwith %}

    {{ content }}

</div>
</body>
</html>
"""


def page(body, **context):
    rendered_body = render_template_string(body, **context)

    return render_template_string(
        BASE,
        content=Markup(rendered_body)
    )


# --------------------------------------------------
# SESSION SECURITY
# --------------------------------------------------

def current_session_active():
    sid = session.get("sid")

    if not sid:
        return False

    db = connect()

    result = db.execute("""
        SELECT active FROM sessions WHERE id=?
    """, (sid,)).fetchone()

    db.close()

    return bool(result and result["active"])


@app.before_request
def enforce_session():

    if request.endpoint in ("login", "register", "static"):
        return

    if session.get("user_id"):

        if not current_session_active():
            session.clear()

            flash("Your session has expired or been revoked.")

            return redirect(url_for("login"))


def login_required(func):

    @wraps(func)
    def wrapper(*args, **kwargs):

        if not session.get("user_id"):
            return redirect(url_for("login"))

        return func(*args, **kwargs)

    return wrapper


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/")
def home():

    if session.get("user_id"):
        return redirect(url_for("employee"))

    return redirect(url_for("login"))


# --------------------------------------------------
# EMPLOYEE REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"].strip()
        password = request.form["password"]

        if len(username) < 3:
            flash("Username must contain at least 3 characters.")
            return redirect(url_for("register"))

        if len(password) < 10:
            flash("Password must contain at least 10 characters.")
            return redirect(url_for("register"))

        db = connect()

        try:
            db.execute("""
                INSERT INTO users(username, password, role)
                VALUES (?, ?, 'employee')
            """, (
                username,
                generate_password_hash(password)
            ))

            db.commit()

        except sqlite3.IntegrityError:
            db.close()
            flash("Username already exists.")
            return redirect(url_for("register"))

        db.close()

        log_event(
            username,
            "EMPLOYEE_REGISTERED",
            0,
            "New employee account created"
        )

        flash("Registration successful. Please log in.")

        return redirect(url_for("login"))

    return page("""
        <div class="card">
            <h3>Create Employee Account</h3>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="{{ csrf_token() }}">

                <input name="username"
                       placeholder="Choose username" required>

                <input name="password"
                       type="password"
                       placeholder="Create password (10+ characters)"
                       required>

                <button type="submit">Register</button>
            </form>

            <p class="muted">
                Already registered?
                <a href="/login">Login</a>
            </p>
        </div>
    """)


# --------------------------------------------------
# EMPLOYEE LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"].strip()
        password = request.form["password"]

        ip = request.remote_addr or "unknown"

        now = datetime.now(timezone.utc)

        ten_minutes_ago = (
            now - timedelta(minutes=10)
        ).isoformat()

        db = connect()

        recent = db.execute("""
            SELECT COUNT(*) AS total
            FROM events
            WHERE username=?
            AND activity='FAILED_LOGIN'
            AND timestamp > ?
        """, (
            username,
            ten_minutes_ago
        )).fetchone()["total"]

        if recent >= 5:

            db.close()

            log_event(
                username,
                "LOGIN_RATE_LIMIT",
                85,
                "Login blocked after repeated failed attempts"
            )

            flash("Too many attempts. Try again later.")

            return redirect(url_for("login"))

        user = db.execute("""
            SELECT * FROM users WHERE username=?
        """, (username,)).fetchone()

        if (
            not user
            or user["role"] != "employee"
            or not check_password_hash(user["password"], password)
        ):

            db.close()

            log_event(
                username,
                "FAILED_LOGIN",
                65,
                f"Failed login from {ip}"
            )

            flash("Invalid credentials.")

            return redirect(url_for("login"))

        # Identify browser device

        device_id = request.cookies.get("sentinel_device")

        if not device_id:
            device_id = secrets.token_urlsafe(24)

        known = db.execute("""
            SELECT id FROM devices
            WHERE user_id=? AND device_id=?
        """, (
            user["id"],
            device_id
        )).fetchone()

        new_device = not known

        # Count active sessions

        active = db.execute("""
            SELECT COUNT(*) AS total
            FROM sessions
            WHERE user_id=? AND active=1
        """, (user["id"],)).fetchone()["total"]

        if new_device:

            db.execute("""
                INSERT OR IGNORE INTO devices(
                    user_id, device_id, first_seen
                )
                VALUES (?, ?, ?)
            """, (
                user["id"],
                device_id,
                now.isoformat()
            ))

        # Create employee session

        sid = secrets.token_urlsafe(32)

        db.execute("""
            INSERT INTO sessions(
                id, user_id, device_id,
                user_agent, login_time
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            sid,
            user["id"],
            device_id,
            request.headers.get("User-Agent", "")[:250],
            now.isoformat()
        ))

        db.commit()
        db.close()

        session.clear()

        session["user_id"] = user["id"]
        session["username"] = username
        session["role"] = "employee"
        session["sid"] = sid

        # Security monitoring events

        if new_device:
            log_event(
                username,
                "NEW_DEVICE",
                35,
                "Login from an unrecognized browser device",
                session_id=sid
            )
            

        if active > 0:
            log_event(
                username,
                "MULTIPLE_SESSIONS",
                55,
                f"New login while {active} session(s) were active",
                session_id=sid
    )

        response = redirect(url_for("employee"))

        response.set_cookie(
            "sentinel_device",
            device_id,
            httponly=True,
            samesite="Lax",
            max_age=31536000
        )

        return response

    return page("""
        <div class="card">
            <h3>Employee Login</h3>

            <form method="POST">

                <input type="hidden" name="csrf_token"
                       value="{{ csrf_token() }}">

                <input name="username"
                       placeholder="Username" required>

                <input name="password"
                       type="password"
                       placeholder="Password" required>

                <button type="submit">Login Securely</button>

            </form>

            <p class="muted">
                New employee?
                <a href="/register">Create an account</a>
            </p>
        </div>
    """)


# --------------------------------------------------
# EMPLOYEE PORTAL
# --------------------------------------------------

@app.route("/employee")
@login_required
def employee():

    db = connect()

    active = db.execute("""
        SELECT COUNT(*) AS total
        FROM sessions
        WHERE user_id=? AND active=1
    """, (
        session["user_id"],
    )).fetchone()["total"]

    db.close()

    return page("""
        <div class="card">

            <h3>Welcome, {{ username }} 👋</h3>

            <p class="status">● Account Active</p>

            <p>
                Your SentinelAI employee account is active.
            </p>

        </div>

        <div class="card">

            <h3>My Security</h3>

            <p>Account status:
                <b class="status">Protected</b>
            </p>

            <p>Active sessions:
                <b>{{ active }}</b>
            </p>

            <p>Device monitoring:
                <b>Enabled</b>
            </p>

        </div>

        <div class="card">

            <h3>Security Information</h3>

            <p class="muted">
                Your login and session activity is monitored
                by SentinelAI to help protect your account.
            </p>

        </div>

        <a class="btn" href="/logout">Logout</a>

    """,
        username=session["username"],
        active=active
    )


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout")
@login_required
def logout():

    sid = session.get("sid")
    username = session.get("username")

    db = connect()

    db.execute("""
        UPDATE sessions
        SET active=0
        WHERE id=?
    """, (sid,))

    db.commit()
    db.close()

    log_event(
        username,
        "LOGOUT",
        0,
        "Employee logged out"
    )

    session.clear()

    flash("You have logged out successfully.")

    return redirect(url_for("login"))


# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    initialize()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )

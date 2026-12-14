
import os
import sys
import sqlite3
import secrets
from pathlib import Path
from datetime import datetime, timezone, timedelta
from functools import wraps

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.database import DB_PATH, initialize_database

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

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

csrf = CSRFProtect(app)

DB_NAME = DB_PATH


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def connect():
    db = sqlite3.connect(DB_NAME)
    db.row_factory = sqlite3.Row
    return db


def initialize():
    """Initialize the shared SentinelAI database schema."""
    return initialize_database()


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
        :root { color-scheme: dark; }
        * { box-sizing: border-box; }
        body {
            margin:0; min-height:100vh; padding:24px;
            background:radial-gradient(circle at 15% 10%,#183b61 0,#101d31 42%,#091321 100%);
            color:#e5edf8; font-family:Inter,"Segoe UI",Arial,sans-serif;
        }
        .container { width:100%; max-width:470px; margin:42px auto; }
        .header { text-align:center; margin-bottom:28px; }
        .header h2 {
            color:#f8fbff; font-size:29px; font-weight:850;
            letter-spacing:-.7px; margin:0 0 8px;
        }
        .header h2::first-letter { color:#60a5fa; }
        .header .muted { color:#9fb2cc; font-size:14px; }
        .card {
            background:linear-gradient(155deg,rgba(31,51,78,.98),rgba(20,34,55,.98));
            border:1px solid #344b69; border-radius:18px;
            padding:25px; margin-bottom:17px;
            box-shadow:0 18px 40px rgba(0,0,0,.22);
        }
        .card h3 { color:#f8fafc; font-size:19px; margin:0 0 17px; }
        .card p { color:#d4deeb; line-height:1.6; }
        form { margin:0; }
        input {
            display:block; width:100%; padding:14px 15px; margin:11px 0;
            border:1px solid #49617f; border-radius:10px;
            background:#0d192a; color:#f8fafc; font-size:15px;
            outline:none; transition:border-color .15s,box-shadow .15s;
        }
        input::placeholder { color:#8da1bc; }
        input:focus {
            border-color:#60a5fa; box-shadow:0 0 0 3px rgba(96,165,250,.16);
        }
        button, .btn {
            display:block; width:100%; padding:14px 16px; margin-top:14px;
            border:1px solid #3b82f6; border-radius:10px;
            background:linear-gradient(135deg,#2563eb,#1d4ed8);
            color:#fff; font-size:15px; font-weight:750;
            text-align:center; text-decoration:none; cursor:pointer;
            transition:transform .15s,filter .15s,box-shadow .15s;
            box-shadow:0 8px 18px rgba(37,99,235,.2);
        }
        button:hover, .btn:hover {
            filter:brightness(1.1); transform:translateY(-1px);
            box-shadow:0 11px 22px rgba(37,99,235,.28);
        }
        a { color:#93c5fd; font-weight:650; text-decoration:none; }
        a:hover { color:#bfdbfe; text-decoration:underline; }
        .status { color:#86efac !important; font-weight:750; }
        .muted { color:#9fb2cc !important; font-size:13px; }
        .flash {
            background:#4c1d2b; color:#ffe4e6; border:1px solid #9f4257;
            padding:13px 15px; border-radius:11px; margin-bottom:15px;
            line-height:1.5;
        }
        @media (max-width:560px) {
            body { padding:14px; }
            .container { margin:20px auto; }
            .card { padding:20px; }
            .header h2 { font-size:25px; }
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
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1"
    )

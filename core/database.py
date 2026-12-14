"""Shared SQLite database initialization for SentinelAI."""
import os
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
configured = os.environ.get("SENTINELAI_DB_PATH")
if configured:
    candidate = Path(configured).expanduser()
    DB_PATH = str(candidate if candidate.is_absolute() else PROJECT_ROOT / candidate)
else:
    DB_PATH = str(PROJECT_ROOT / "mobile_app" / "sentinel.db")


def initialize_database():
    """Create the database and migrate the event session_id column if needed."""
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH, timeout=30) as db:
        db.execute("PRAGMA busy_timeout=30000")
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
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_event_id INTEGER UNIQUE,
                username TEXT,
                activity TEXT,
                risk_score INTEGER,
                severity TEXT,
                findings TEXT,
                summary TEXT,
                recommendations TEXT,
                status TEXT DEFAULT 'OPEN',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS agent_execution_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                agent_name TEXT NOT NULL,
                status TEXT NOT NULL,
                result TEXT,
                executed_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS approval_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                action_type TEXT NOT NULL,
                target_session_id TEXT,
                target_username TEXT,
                reason TEXT,
                source TEXT NOT NULL,
                status TEXT DEFAULT 'PENDING',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                decided_at TEXT,
                decided_by TEXT,
                executed_at TEXT,
                result TEXT,
                UNIQUE(incident_id, action_type)
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                approval_id INTEGER,
                incident_id INTEGER,
                actor TEXT,
                action TEXT,
                details TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP
            );
        """)
        columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
        if "session_id" not in columns:
            db.execute("ALTER TABLE events ADD COLUMN session_id TEXT")
        db.execute("CREATE INDEX IF NOT EXISTS idx_events_status_id ON events(status, id)")
    return DB_PATH


if __name__ == "__main__":
    print(f"SentinelAI database ready: {initialize_database()}")

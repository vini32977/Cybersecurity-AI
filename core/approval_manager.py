
import os
import sqlite3
from datetime import datetime, timezone


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")


class ApprovalManager:

    def connect(self):
        db = sqlite3.connect(DB_PATH, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def initialize(self):
        with self.connect() as db:
            db.execute("""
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
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id INTEGER,
                    incident_id INTEGER,
                    actor TEXT,
                    action TEXT,
                    details TEXT,
                    timestamp TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)


    def create_request(self, incident_id, decision, source):
        if source not in ("LIVE", "SIMULATED"):
            return None

        self.initialize()

        with self.connect() as db:
            db.execute("""
                INSERT OR IGNORE INTO approval_requests (
                    incident_id,
                    action_type,
                    target_session_id,
                    target_username,
                    reason,
                    source
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                incident_id,
                decision["action_type"],
                decision.get("target_session_id"),
                decision.get("target_username"),
                decision.get("reason"),
                source
            ))

            row = db.execute("""
                SELECT id
                FROM approval_requests
                WHERE incident_id = ? AND action_type = ?
                ORDER BY id DESC
                LIMIT 1
            """, (
                incident_id,
                decision["action_type"]
            )).fetchone()

            return row["id"] if row else None



    def get_for_incident(self, incident_id):
        self.initialize()

        with self.connect() as db:
            rows = db.execute("""
                SELECT * FROM approval_requests
                WHERE incident_id = ?
                ORDER BY id DESC
            """, (incident_id,)).fetchall()

        return [dict(row) for row in rows]

    def get_pending(self):
        self.initialize()

        with self.connect() as db:
            rows = db.execute("""
                SELECT * FROM approval_requests
                WHERE status = 'PENDING'
                ORDER BY id DESC
            """).fetchall()

        return [dict(row) for row in rows]

    def decide(self, approval_id, approved, actor="SOC_OPERATOR"):
        self.initialize()

        new_status = "APPROVED" if approved else "REJECTED"
        action = "APPROVAL_GRANTED" if approved else "APPROVAL_REJECTED"

        with self.connect() as db:
            cursor = db.execute("""
                UPDATE approval_requests
                SET status = ?,
                    decided_at = ?,
                    decided_by = ?
                WHERE id = ? AND status = 'PENDING'
            """, (
                new_status,
                datetime.now(timezone.utc).isoformat(),
                actor,
                approval_id
            ))

            if cursor.rowcount != 1:
                return False

            request = db.execute("""
                SELECT incident_id FROM approval_requests
                WHERE id = ?
            """, (approval_id,)).fetchone()

            db.execute("""
                UPDATE incidents
                SET status = ?
                WHERE id = ?
            """, (new_status, request["incident_id"]))
            db.execute("""
                INSERT INTO audit_logs (
                    approval_id, incident_id, actor, action, details
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                approval_id,
                request["incident_id"],
                actor,
                action,
                f"Approval request {approval_id}: {new_status}"
            ))

        return True

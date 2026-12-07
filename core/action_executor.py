
import os
import sqlite3
from datetime import datetime, timezone


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")


class ActionExecutor:

    def connect(self):
        db = sqlite3.connect(DB_PATH, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def execute(self, approval_id):

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            request = db.execute("""
                SELECT * FROM approval_requests
                WHERE id = ?
            """, (approval_id,)).fetchone()

            if not request:
                return {"success": False, "message": "Approval not found"}

            if request["status"] != "APPROVED":
                return {
                    "success": False,
                    "message": "Action has not been approved"
                }

            if request["source"] != "LIVE":
                return {
                    "success": False,
                    "message": "Simulated events cannot execute real actions"
                }

            if request["action_type"] != "REVOKE_SESSION":
                return {
                    "success": False,
                    "message": "Unsupported action type"
                }

            session_id = request["target_session_id"]
            username = request["target_username"]

            if not session_id or not username:
                return {
                    "success": False,
                    "message": "Missing session or account target"
                }

            db.execute("""
                UPDATE approval_requests
                SET status = 'EXECUTING'
                WHERE id = ? AND status = 'APPROVED'
            """, (approval_id,))

            cursor = db.execute("""
                UPDATE sessions
                SET active = 0
                WHERE id = ?
                  AND active = 1
                  AND user_id = (
                      SELECT id FROM users WHERE username = ?
                  )
            """, (session_id, username))

            now = datetime.now(timezone.utc).isoformat()

            if cursor.rowcount == 1:
                status = "EXECUTED"
                result = f"Session {session_id} revoked for {username}"
                success = True
            else:
                status = "FAILED"
                result = (
                    "Target session was not found, was already inactive, "
                    "or did not belong to the specified employee."
                )
                success = False

            db.execute("""
                UPDATE approval_requests
                SET status = ?, executed_at = ?, result = ?
                WHERE id = ?
            """, (status, now, result, approval_id))

            db.execute("""
                INSERT INTO audit_logs (
                    approval_id, incident_id, actor, action, details
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                approval_id,
                request["incident_id"],
                "ACTION_EXECUTOR",
                status,
                result
            ))

            return {
                "success": success,
                "status": status,
                "message": result
            }


import os
import sqlite3
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")


class ActionExecutor:

    SIMULATED_RESULTS = {
        "LOCK_DEMO_ACCOUNT": "Demo employee account locked.",
        "REVOKE_DEMO_SESSION": "Demo suspicious session revoked.",
        "REVOKE_DEMO_SESSIONS": "Demo concurrent sessions revoked.",
        "BLOCK_DEMO_FINANCIAL_ACCESS": "Demo financial system access blocked.",
        "BLOCK_DEMO_SERVER_ACCESS": "Demo unauthorized server access blocked.",
        "RESTRICT_DEMO_SERVER_ACCESS": "Demo server privileges restricted.",
        "BLOCK_DEMO_SOURCE_IP": "Demo suspicious source IP blocked.",
        "BLOCK_DEMO_NETWORK_TRAFFIC": "Demo suspicious network traffic blocked.",
        "ISOLATE_DEMO_ENDPOINT": "Demo endpoint isolated.",
        "SUSPEND_DEMO_CLOUD_SESSION": "Demo cloud session suspended.",
        "REVOKE_DEMO_CLOUD_PRIVILEGES": "Demo cloud privileges revoked.",
        "BLOCK_DEMO_API_KEY": "Demo suspicious API key blocked.",
        "RATE_LIMIT_DEMO_API": "Demo API rate limit applied.",
        "QUARANTINE_DEMO_TRANSFER": "Demo data transfer quarantined.",
        "RESTRICT_DEMO_FILE_ACCESS": "Demo sensitive file access restricted."
    }

    def connect(self):
        db = sqlite3.connect(DB_PATH, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def execute(self, approval_id):

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            request = db.execute("""
                SELECT * FROM approval_requests WHERE id = ?
            """, (approval_id,)).fetchone()

            if not request:
                return {"success": False, "message": "Approval not found"}

            if request["status"] != "APPROVED":
                return {
                    "success": False,
                    "message": "Action has not been approved"
                }

            now = datetime.now(timezone.utc).isoformat()
            source = request["source"]
            action = request["action_type"]

            # SIMULATED ACTIONS: NEVER MODIFY REAL SYSTEM RESOURCES.
            if source == "SIMULATED":

                result = self.SIMULATED_RESULTS.get(action)

                if not result:
                    return {
                        "success": False,
                        "message": "Unknown simulated action. Nothing executed."
                    }

                result = (
                    f"SIMULATED ACTION COMPLETED: {result} "
                    "No real account, session, device, API or network "
                    "resource was changed."
                )

                db.execute("""
                    UPDATE approval_requests
                    SET status='EXECUTED', executed_at=?, result=?
                    WHERE id=? AND status='APPROVED'
                """, (now, result, approval_id))

                db.execute("""
                    INSERT INTO audit_logs (
                        approval_id, incident_id, actor, action, details
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    approval_id,
                    request["incident_id"],
                    "SIMULATION_EXECUTOR",
                    "SIMULATED_EXECUTED",
                    result
                ))

                db.execute("""
                    UPDATE incidents
                    SET status = ?
                    WHERE id = ?
                """, ("EXECUTED", request["incident_id"]))

                return {
                    "success": True,
                    "status": "EXECUTED",
                    "message": result
                }

            # LIVE ACTIONS: ONLY THE EXISTING VERIFIED SESSION REVOCATION.

            if source != "LIVE":
                return {
                    "success": False,
                    "message": "Unknown execution source. Action blocked."
                }

            if action != "REVOKE_SESSION":
                return {
                    "success": False,
                    "message": "Unsupported live action. Nothing executed."
                }

            session_id = request["target_session_id"]
            username = request["target_username"]

            if not session_id or not username:
                return {
                    "success": False,
                    "message": "Missing session or account target"
                }

            cursor = db.execute("""
                UPDATE sessions
                SET active = 0
                WHERE id = ?
                  AND active = 1
                  AND user_id = (
                      SELECT id FROM users WHERE username = ?
                  )
            """, (session_id, username))

            if cursor.rowcount == 1:
                status = "EXECUTED"
                result = f"Live session {session_id} revoked for {username}."
                success = True
            else:
                status = "FAILED"
                result = (
                    "Session not found, already inactive, "
                    "or does not belong to the specified employee."
                )
                success = False

            db.execute("""
                UPDATE approval_requests
                SET status=?, executed_at=?, result=?
                WHERE id=?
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

            db.execute("""
                UPDATE incidents
                SET status = ?
                WHERE id = ?
            """, (status, request["incident_id"]))

            return {
                "success": success,
                "status": status,
                "message": result
            }

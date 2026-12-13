
import os
import sqlite3
import json
from datetime import datetime, timedelta, timezone

from agents.detection_agent import DetectionAgent
from agents.investigation_agent import InvestigationAgent
from agents.risk_agent import RiskAssessmentAgent
from agents.explanation_agent import ExplanationAgent
from agents.threat_intelligence_agent import ThreatIntelligenceAgent
from agents.response_agent import ResponseAgent
from core.approval_manager import ApprovalManager

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")


class LiveIncidentEngine:

    def __init__(self):
        self.detection_agent = DetectionAgent()
        self.investigator = InvestigationAgent()
        self.risk_agent = RiskAssessmentAgent()
        self.threat_agent = ThreatIntelligenceAgent()
        self.response_agent = ResponseAgent()
        self.explanation_agent = ExplanationAgent()
        self.approval_manager = ApprovalManager()
        self.initialize()

    def connect(self):
        return sqlite3.connect(DB_PATH, timeout=15)

    def initialize(self):
        with self.connect() as db:
            db.execute("""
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
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS agent_execution_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    agent_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result TEXT,
                    executed_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)

            columns = [
                row[1] for row in db.execute(
                    "PRAGMA table_info(events)"
                ).fetchall()
            ]

            if "session_id" not in columns:
                db.execute(
                    "ALTER TABLE events ADD COLUMN session_id TEXT"
                )

        self.approval_manager.initialize()

    def save_agent_log(self, incident_id, agent_name, status, result):
        with self.connect() as db:
            db.execute("""
                INSERT INTO agent_execution_logs (
                    incident_id, agent_name, status, result
                )
                VALUES (?, ?, ?, ?)
            """, (
                incident_id,
                agent_name,
                status,
                json.dumps(result, default=str)
            ))

    def get_agent_logs(self, incident_id):
        with self.connect() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""
                SELECT agent_name, status, result, executed_at
                FROM agent_execution_logs
                WHERE incident_id = ?
                ORDER BY id ASC
            """, (incident_id,)).fetchall()

        return [dict(row) for row in rows]

    def process_events(self, event_ids=None):

        query = """
            SELECT e.id, e.username, e.activity, e.risk,
                   e.details, e.timestamp, e.session_id
            FROM events e
            LEFT JOIN incidents i ON e.id = i.source_event_id
            WHERE i.source_event_id IS NULL
              AND COALESCE(e.status, 'NEW') != 'IGNORED'
        """

        params = []

        if event_ids is not None:
            if not event_ids:
                return 0

            placeholders = ",".join("?" for _ in event_ids)
            query += f" AND e.id IN ({placeholders})"
            params.extend(event_ids)

        query += " ORDER BY e.id ASC"

        with self.connect() as db:
            events = db.execute(query, params).fetchall()

        processed = 0

        for row in events:
            event = {
                "id": row[0],
                "username": row[1],
                "activity": row[2],
                "risk": row[3] or 0,
                "details": row[4] or "",
                "timestamp": row[5],
                "session_id": row[6]
            }

            source = (
                "SIMULATED"
                if event["details"].startswith("SIMULATED |")
                else "LIVE"
            )

            detection = self.detection_agent.analyze(event)

            if not detection["suspicious"]:
                with self.connect() as db:
                    db.execute(
                        "UPDATE events SET status='IGNORED' WHERE id=?",
                        (event["id"],)
                    )
                continue

            cutoff = (
                datetime.now(timezone.utc) -
                timedelta(minutes=10)
            ).isoformat()

            with self.connect() as db:
                failed_count = db.execute("""
                    SELECT COUNT(*)
                    FROM events
                    WHERE username=?
                      AND activity='FAILED_LOGIN'
                      AND timestamp >= ?
                """, (event["username"], cutoff)).fetchone()[0]

            investigation = self.investigator.investigate_live(
                event, failed_count
            )

            risk = self.risk_agent.assess_live(
                event, investigation, failed_count
            )

            threat = self.threat_agent.analyze(event)

            if threat.get("matches"):
                investigation["findings"].append(
                    "Local IOC match: " + ", ".join(threat["matches"])
                )
            else:
                investigation["findings"].append(
                    "Threat intelligence check completed: "
                    + threat.get("source", "No source information")
                )

            explanation = self.explanation_agent.explain_live(
                event, investigation, risk
            )

            response = self.response_agent.decide(
                event, risk, threat, source
            )

            findings = list(investigation.get("findings", []))
            findings.insert(0, detection["reason"])

            with self.connect() as db:
                cursor = db.execute("""
                    INSERT OR IGNORE INTO incidents (
                        source_event_id, username, activity,
                        risk_score, severity, findings,
                        summary, recommendations, status
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["id"],
                    event["username"],
                    event["activity"],
                    risk["risk_score"],
                    risk["severity"],
                    json.dumps(findings),
                    explanation["incident_summary"],
                    json.dumps(explanation["recommendations"]),
                    "AWAITING_APPROVAL" if response else "OPEN"
                ))

                if cursor.rowcount != 1:
                    continue

                incident_id = cursor.lastrowid

                db.execute("""
                    UPDATE events SET status='PROCESSED'
                    WHERE id=?
                """, (event["id"],))

            self.save_agent_log(
                incident_id, "Detection Agent", "COMPLETED", detection
            )
            self.save_agent_log(
                incident_id, "Investigation Agent", "COMPLETED",
                investigation
            )
            self.save_agent_log(
                incident_id, "Risk Assessment Agent", "COMPLETED", risk
            )
            self.save_agent_log(
                incident_id, "Threat Intelligence Agent", "COMPLETED",
                threat
            )
            self.save_agent_log(
                incident_id, "Explanation Agent", "COMPLETED", explanation
            )

            if response:
                approval_id = self.approval_manager.create_request(
                    incident_id, response, source
                )

                response["approval_request_id"] = approval_id
                response["approval_status"] = "PENDING"

                self.save_agent_log(
                    incident_id, "Response Agent", "ACTION_PROPOSED",
                    response
                )
            else:
                self.save_agent_log(
                    incident_id, "Response Agent", "NO_ACTION",
                    {"message": "No safe automated response was proposed."}
                )

            processed += 1

        return processed

    def get_incidents(self):
        with self.connect() as db:
            return db.execute("""
                SELECT * FROM incidents ORDER BY id DESC
            """).fetchall()

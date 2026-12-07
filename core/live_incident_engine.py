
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

        return sqlite3.connect(DB_PATH, timeout=10)

    def initialize(self):

        with self.connect() as conn:

            conn.execute("""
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

            columns = [
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(events)"
                ).fetchall()
            ]

            if "session_id" not in columns:
                conn.execute(
                    "ALTER TABLE events ADD COLUMN session_id TEXT"
                )

        self.approval_manager.initialize()

    def process_events(self):

        with self.connect() as conn:

            events = conn.execute("""
                SELECT
                    e.id,
                    e.username,
                    e.activity,
                    e.risk,
                    e.details,
                    e.timestamp,
                    e.session_id
                FROM events e
                LEFT JOIN incidents i
                    ON e.id = i.source_event_id
                WHERE i.source_event_id IS NULL
                  AND COALESCE(e.status, 'NEW') != 'IGNORED'
                ORDER BY e.id ASC
            """).fetchall()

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

            # Agent 1: Detection
            detection = self.detection_agent.analyze(event)

            if not detection["suspicious"]:

                with self.connect() as conn:
                    conn.execute("""
                        UPDATE events
                        SET status = 'IGNORED'
                        WHERE id = ?
                    """, (event["id"],))

                continue

            # Calculate failed logins in the previous ten minutes.
            cutoff = (
                datetime.now(timezone.utc) -
                timedelta(minutes=10)
            ).isoformat()

            with self.connect() as conn:

                failed_count = conn.execute("""
                    SELECT COUNT(*)
                    FROM events
                    WHERE username = ?
                      AND activity = 'FAILED_LOGIN'
                      AND timestamp >= ?
                """, (event["username"], cutoff)).fetchone()[0]

            # Agent 2: Investigation
            investigation = self.investigator.investigate_live(
                event,
                failed_count
            )

            # Agent 3: Risk assessment
            risk = self.risk_agent.assess_live(
                event,
                investigation,
                failed_count
            )

            # Agent 4: Threat intelligence
            threat = self.threat_agent.analyze(event)

            if threat.get("matches"):
                investigation["findings"].append(
                    "Local threat intelligence matched: "
                    + ", ".join(threat["matches"])
                )

            # Agent 5: Response decision
            response = self.response_agent.decide(
                event,
                risk,
                threat,
                source
            )

            # Agent 6: Explanation
            explanation = self.explanation_agent.explain_live(
                event,
                investigation,
                risk
            )

            # Persist the incident first.
            incident_id = None

            with self.connect() as conn:

                cursor = conn.execute("""
                    INSERT OR IGNORE INTO incidents (
                        source_event_id,
                        username,
                        activity,
                        risk_score,
                        severity,
                        findings,
                        summary,
                        recommendations
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["id"],
                    event["username"],
                    event["activity"],
                    risk["risk_score"],
                    risk["severity"],
                    json.dumps(investigation["findings"]),
                    explanation["incident_summary"],
                    json.dumps(explanation["recommendations"])
                ))

                if cursor.rowcount == 1:
                    incident_id = cursor.lastrowid

                    conn.execute("""
                        UPDATE events
                        SET status = 'PROCESSED'
                        WHERE id = ?
                    """, (event["id"],))

            if incident_id is None:
                continue

            # Create approval only after incident commit.
            # Simulated events cannot create executable approvals.
            if response and source == "LIVE":

                self.approval_manager.create_request(
                    incident_id,
                    response,
                    source
                )

            processed += 1

        return processed

    def get_incidents(self):

        with self.connect() as conn:

            rows = conn.execute("""
                SELECT *
                FROM incidents
                ORDER BY id DESC
            """).fetchall()

        return rows


if __name__ == "__main__":

    engine = LiveIncidentEngine()

    count = engine.process_events()

    print("SentinelAI Autonomous Incident Engine")
    print("-------------------------------------")
    print("New incidents processed:", count)

    incidents = engine.get_incidents()

    print("Total incidents:", len(incidents))

    for incident in incidents[:10]:

        print(
            incident[0],
            incident[2],
            incident[4],
            incident[5],
            incident[7]
        )

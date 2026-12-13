
import os
import random
import sqlite3
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")

EMPLOYEES = [
    "demo_employee_01",
    "demo_employee_02",
    "demo_employee_03",
    "demo_employee_04"
]

MODULE_EVENTS = {
    "Identity & Employee Security": [
        ("FAILED_LOGIN", 75, "Repeated failed authentication attempts"),
        ("NEW_DEVICE", 70, "Account accessed from an unfamiliar device"),
        ("MULTIPLE_SESSIONS", 80, "Multiple concurrent sessions detected")
    ],
    "Financial Access Security": [
        ("SUSPICIOUS_FINANCIAL_ACCESS", 88, "Unusual financial system access detected"),
        ("UNUSUAL_TRANSACTION_ACCESS", 85, "Suspicious transaction records accessed")
    ],
    "Data Centre Security": [
        ("UNAUTHORIZED_SERVER_ACCESS", 92, "Unauthorized server administrator access"),
        ("SERVER_PRIVILEGE_ESCALATION", 90, "Unexpected server privilege escalation")
    ],
    "Network Intelligence": [
        ("PORT_SCAN", 82, "Multiple unusual network connection attempts"),
        ("SUSPICIOUS_NETWORK_TRAFFIC", 85, "Abnormal outbound network traffic")
    ],
    "Endpoint & Device Security": [
        ("SUSPICIOUS_PROCESS", 88, "Suspicious process execution detected"),
        ("MALWARE_LIKE_ACTIVITY", 95, "Malware-like endpoint behaviour detected")
    ],
    "Cloud Security": [
        ("CLOUD_ACCOUNT_ANOMALY", 85, "Unusual cloud account activity"),
        ("CLOUD_PRIVILEGE_ESCALATION", 92, "Unexpected cloud privilege escalation")
    ],
    "Application & API Security": [
        ("API_ABUSE", 85, "Abnormal API request pattern detected"),
        ("API_AUTH_FAILURE_SPIKE", 80, "Unusual API authentication failures")
    ],
    "Data Loss & Insider Threats": [
        ("BULK_DATA_TRANSFER", 92, "Unusual bulk data transfer detected"),
        ("SENSITIVE_FILE_ACCESS", 88, "Unusual access to sensitive files")
    ]
}


class EventGenerator:

    def __init__(self):
        if not os.path.exists(DB_PATH):
            raise FileNotFoundError(DB_PATH)

    def generate_one(self):
        module = random.choice(list(MODULE_EVENTS.keys()))
        activity, risk, description = random.choice(MODULE_EVENTS[module])
        username = random.choice(EMPLOYEES)

        device = f"DEMO-{random.randint(1000, 9999)}"
        now = datetime.now(timezone.utc).isoformat()

        details = (
            f"SIMULATED | {description} | "
            f"Module: {module} | "
            f"Device: {device} | "
            f"Source: isolated demo environment"
        )

        with sqlite3.connect(DB_PATH, timeout=10) as db:
            cursor = db.execute("""
                INSERT INTO events (
                    username, activity, risk,
                    details, timestamp, status
                )
                VALUES (?, ?, ?, ?, ?, 'NEW')
            """, (username, activity, risk, details, now))

            event_id = cursor.lastrowid

        return {
            "event_id": event_id,
            "username": username,
            "activity": activity,
            "module": module,
            "risk": risk,
            "details": details
        }

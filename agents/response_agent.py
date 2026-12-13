
class ResponseAgent:

    SIMULATED_ACTIONS = {
        "FAILED_LOGIN": "LOCK_DEMO_ACCOUNT",
        "NEW_DEVICE": "REVOKE_DEMO_SESSION",
        "MULTIPLE_SESSIONS": "REVOKE_DEMO_SESSIONS",

        "SUSPICIOUS_FINANCIAL_ACCESS": "BLOCK_DEMO_FINANCIAL_ACCESS",
        "UNUSUAL_TRANSACTION_ACCESS": "BLOCK_DEMO_FINANCIAL_ACCESS",

        "UNAUTHORIZED_SERVER_ACCESS": "BLOCK_DEMO_SERVER_ACCESS",
        "SERVER_PRIVILEGE_ESCALATION": "RESTRICT_DEMO_SERVER_ACCESS",

        "PORT_SCAN": "BLOCK_DEMO_SOURCE_IP",
        "SUSPICIOUS_NETWORK_TRAFFIC": "BLOCK_DEMO_NETWORK_TRAFFIC",

        "SUSPICIOUS_PROCESS": "ISOLATE_DEMO_ENDPOINT",
        "MALWARE_LIKE_ACTIVITY": "ISOLATE_DEMO_ENDPOINT",

        "CLOUD_ACCOUNT_ANOMALY": "SUSPEND_DEMO_CLOUD_SESSION",
        "CLOUD_PRIVILEGE_ESCALATION": "REVOKE_DEMO_CLOUD_PRIVILEGES",

        "API_ABUSE": "BLOCK_DEMO_API_KEY",
        "API_AUTH_FAILURE_SPIKE": "RATE_LIMIT_DEMO_API",

        "BULK_DATA_TRANSFER": "QUARANTINE_DEMO_TRANSFER",
        "SENSITIVE_FILE_ACCESS": "RESTRICT_DEMO_FILE_ACCESS"
    }

    ACTION_DESCRIPTIONS = {
        "LOCK_DEMO_ACCOUNT": "Lock the simulated employee account",
        "REVOKE_DEMO_SESSION": "Revoke the simulated suspicious session",
        "REVOKE_DEMO_SESSIONS": "Revoke simulated concurrent sessions",
        "BLOCK_DEMO_FINANCIAL_ACCESS": "Block simulated financial system access",
        "BLOCK_DEMO_SERVER_ACCESS": "Block simulated unauthorized server access",
        "RESTRICT_DEMO_SERVER_ACCESS": "Restrict simulated server privileges",
        "BLOCK_DEMO_SOURCE_IP": "Block the simulated suspicious source IP",
        "BLOCK_DEMO_NETWORK_TRAFFIC": "Block simulated suspicious network traffic",
        "ISOLATE_DEMO_ENDPOINT": "Isolate the simulated endpoint",
        "SUSPEND_DEMO_CLOUD_SESSION": "Suspend the simulated cloud session",
        "REVOKE_DEMO_CLOUD_PRIVILEGES": "Revoke simulated cloud privileges",
        "BLOCK_DEMO_API_KEY": "Block the simulated suspicious API key",
        "RATE_LIMIT_DEMO_API": "Apply a simulated API rate limit",
        "QUARANTINE_DEMO_TRANSFER": "Quarantine the simulated data transfer",
        "RESTRICT_DEMO_FILE_ACCESS": "Restrict simulated sensitive file access"
    }

    def decide(self, event, risk, threat_intelligence, source):

        activity = event.get("activity", "").upper()

        # Simulations always receive a proposed mock response.
        if source == "SIMULATED":
            action = self.SIMULATED_ACTIONS.get(activity)

            if not action:
                return None

            return {
                "action_type": action,
                "target_username": event.get("username"),
                "target_session_id": None,
                "reason": (
                    f"{self.ACTION_DESCRIPTIONS[action]}. "
                    f"Proposed because {activity} was detected "
                    f"with {risk['severity']} severity "
                    f"and risk score {risk['risk_score']}."
                ),
                "execution_mode": "SIMULATED"
            }

        # Real actions remain tightly restricted.
        if source != "LIVE":
            return None

        session_id = event.get("session_id")

        if not session_id:
            return None

        if activity not in {"NEW_DEVICE", "MULTIPLE_SESSIONS"}:
            return None

        if risk["risk_score"] < 55 and not threat_intelligence.get("matches"):
            return None

        return {
            "action_type": "REVOKE_SESSION",
            "target_session_id": session_id,
            "target_username": event.get("username"),
            "reason": (
                "Suspicious live session activity detected. "
                "Revoke the identified session after operator approval."
            ),
            "execution_mode": "LIVE"
        }

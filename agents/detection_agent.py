
class DetectionAgent:

    BENIGN_EVENTS = {
        "EMPLOYEE_REGISTERED",
        "LOGOUT",
        "LOGIN_SUCCESS"
    }

    SUSPICIOUS_EVENTS = {
        "FAILED_LOGIN",
        "NEW_DEVICE",
        "MULTIPLE_SESSIONS",
        "SESSION_REVOKED",
        "SUSPICIOUS_FINANCIAL_ACCESS",
        "UNAUTHORIZED_SERVER_ACCESS",
        "PORT_SCAN",
        "SUSPICIOUS_PROCESS",
        "CLOUD_ACCOUNT_ANOMALY",
        "API_ABUSE",
        "BULK_DATA_TRANSFER"
    }

    def analyze(self, event):
        activity = str(event.get("activity", "")).upper()
        risk = int(event.get("risk") or 0)

        if activity in self.BENIGN_EVENTS:
            return {
                "suspicious": False,
                "reason": "Recognized normal account activity"
            }

        if activity in self.SUSPICIOUS_EVENTS:
            return {
                "suspicious": True,
                "reason": f"Suspicious activity classified: {activity}"
            }

        if risk >= 60:
            return {
                "suspicious": True,
                "reason": f"Unclassified event exceeded risk threshold: {risk}"
            }

        return {
            "suspicious": False,
            "reason": "No configured detection rule matched"
        }

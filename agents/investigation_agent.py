
class InvestigationAgent:

    def investigate(self, event):

        findings = []

        if event["failed_logins"] >= 8:
            findings.append("Multiple failed login attempts")

        if event["login_hour"] <= 4:
            findings.append("Login activity during unusual hours")

        if event["unique_ips"] >= 5:
            findings.append("Access from multiple IP addresses")

        if event["bytes_sent"] >= 20000:
            findings.append("Unusually high data transfer")

        if event["connections"] >= 40:
            findings.append("Abnormally high connection count")

        if event["duration"] >= 20:
            findings.append("Unusually long session duration")

        return {
            "findings": findings,
            "evidence_count": len(findings)
        }
    
    def investigate_live(self, event, failed_login_count=1):

        findings = []
        activity = event["activity"]
        details = event["details"]

        if activity == "FAILED_LOGIN":
            findings.append("Failed authentication attempt recorded")

            if failed_login_count >= 5:
                findings.append(
                    f"Repeated failed logins: {failed_login_count} attempts"
                )

        elif activity == "NEW_DEVICE":
            findings.append("Login from an unrecognized device")

        elif activity == "MULTIPLE_SESSIONS":
            findings.append("Multiple active sessions detected")

        elif activity == "SESSION_REVOKED":
            findings.append("A security session was revoked")

        if details:
            findings.append("Event evidence: " + details)

        return {
            "findings": findings,
            "evidence_count": len(findings)
        }


class InvestigationAgent:

    def investigate(self, event):

        findings = []

        if event["failed_logins"] >= 8:
            findings.append("Multiple failed login attempts")

        if event["login_hour"] <= 4:
            findings.append("Unusual login time")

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

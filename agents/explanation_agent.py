
class ExplanationAgent:

    def explain(self, event, investigation, risk):

        findings = investigation.get("findings", [])
        severity = risk["severity"]
        score = risk["risk_score"]

        if not findings:
            summary = (
                "An unusual activity pattern was detected, "
                "but no specific suspicious indicators were identified."
            )
        else:
            summary = (
                "The system detected suspicious activity involving "
                + ", ".join(findings).lower()
                + "."
            )

        if severity == "CRITICAL":
            risk_text = (
                "This incident has a critical risk rating and requires "
                "priority investigation."
            )
        elif severity == "HIGH":
            risk_text = (
                "This incident has a high risk rating and should be "
                "investigated promptly."
            )
        elif severity == "MEDIUM":
            risk_text = (
                "This incident has a moderate risk rating and requires "
                "further verification."
            )
        else:
            risk_text = (
                "This incident has a low risk rating. "
                "Continue routine monitoring."
            )

        recommendations = []

        if event["failed_logins"] >= 8:
            recommendations.append(
                "Review authentication logs and check for repeated "
                "failed login attempts."
            )

        if event["unique_ips"] >= 5:
            recommendations.append(
                "Investigate the source IP addresses and their "
                "associated login activity."
            )

        if event["bytes_sent"] >= 20000:
            recommendations.append(
                "Inspect outbound network traffic to identify "
                "unusual data transfers."
            )

        if event["connections"] >= 40:
            recommendations.append(
                "Review network connection logs for unusual "
                "connection patterns."
            )

        if event["login_hour"] <= 4:
            recommendations.append(
                "Verify whether the login activity during this hour "
                "was expected."
            )

        if not recommendations:
            recommendations.append(
                "Review the event logs and continue monitoring."
            )

        return {
            "incident_summary": summary,
            "risk_assessment": risk_text,
            "risk_score": score,
            "severity": severity,
            "recommendations": recommendations,
            "findings": findings,
            "status": "Requires analyst verification"
        }
    
    def explain_live(self, event, investigation, risk):

        activity = event["activity"]
        severity = risk["severity"]

        recommendations = {
            "FAILED_LOGIN": [
                "Review authentication attempts for this account.",
                "Verify the source IP and account owner."
            ],
            "NEW_DEVICE": [
                "Verify whether the employee recognizes this device.",
                "Review the associated login session."
            ],
            "MULTIPLE_SESSIONS": [
                "Review all active sessions for this account.",
                "Verify whether concurrent access is authorized."
            ],
            "SESSION_REVOKED": [
                "Review the reason for session revocation.",
                "Check for related suspicious account activity."
            ]
        }

        return {
            "incident_summary": (
                f"{activity.replace('_', ' ').title()} detected "
                f"for account {event['username']}."
            ),
            "risk_assessment": (
                f"{severity} risk. "
                "Assessment is based on recorded event evidence."
            ),
            "risk_score": risk["risk_score"],
            "severity": severity,
            "recommendations": recommendations.get(
                activity,
                ["Review the event and investigate related activity."]
            ),
            "findings": investigation["findings"],
            "status": "Requires analyst verification"
        }

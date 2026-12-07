
class RiskAssessmentAgent:

    def assess(self, event, investigation):

        score = 0

        # Authentication anomalies
        if event["failed_logins"] >= 15:
            score += 25
        elif event["failed_logins"] >= 8:
            score += 15
        elif event["failed_logins"] >= 4:
            score += 8

        # Multiple source IPs
        if event["unique_ips"] >= 10:
            score += 20
        elif event["unique_ips"] >= 5:
            score += 12
        elif event["unique_ips"] >= 3:
            score += 5

        # Unusual login time
        if event["login_hour"] <= 4:
            score += 10

        # Outbound data volume
        if event["bytes_sent"] >= 50000:
            score += 20
        elif event["bytes_sent"] >= 20000:
            score += 12

        # Network connections
        if event["connections"] >= 100:
            score += 15
        elif event["connections"] >= 40:
            score += 8

        # Investigation evidence
        evidence_count = investigation["evidence_count"]

        if evidence_count >= 5:
            score += 10
        elif evidence_count >= 3:
            score += 5

        score = min(score, 100)

        if score >= 80:
            severity = "CRITICAL"
        elif score >= 60:
            severity = "HIGH"
        elif score >= 35:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return {
            "risk_score": score,
            "severity": severity
        }
    
    def assess_live(self, event, investigation, failed_login_count=1):

        score = int(event["risk"])

        if event["activity"] == "FAILED_LOGIN":
            if failed_login_count >= 5:
                score += 20
            elif failed_login_count >= 3:
                score += 10

        score = min(score, 100)

        if score >= 80:
            severity = "CRITICAL"
        elif score >= 60:
            severity = "HIGH"
        elif score >= 35:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return {
            "risk_score": score,
            "severity": severity
        }

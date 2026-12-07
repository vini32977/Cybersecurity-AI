class ResponseAgent:

    def decide(
        self,
        event,
        risk,
        threat_intelligence,
        source
    ):

        activity = event.get("activity", "").upper()
        session_id = event.get("session_id")

        if source != "LIVE":
            return None

        if not session_id:
            return None

        suspicious_activity = {
            "MULTIPLE_SESSIONS",
            "NEW_DEVICE"
        }

        threat_match = bool(
            threat_intelligence.get("matches")
        )

        if (
            activity in suspicious_activity
            and (
                risk["risk_score"] >= 55
                or threat_match
            )
        ):
            return {
                "action_type": "REVOKE_SESSION",
                "target_session_id": session_id,
                "target_username": event["username"],
                "reason": (
                    "Suspicious session activity detected. "
                    "Investigation and risk assessment "
                    "recommend reviewing this session."
                )
            }

        return None
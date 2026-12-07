class DetectionAgent:

    BENIGN_EVENTS = {
        "EMPLOYEE_REGISTERED",
        "LOGOUT"
    }

    def analyze(self, event):

        activity = event.get("activity", "").upper()

        if activity in self.BENIGN_EVENTS:
            return {
                "suspicious": False,
                "reason": "Normal account activity"
            }

        return {
            "suspicious": True,
            "reason": f"Security event detected: {activity}"
        }
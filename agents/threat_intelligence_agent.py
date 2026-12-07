import os
import re


BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

IOC_FILE = os.path.join(
    BASE_DIR, "data", "threat_intel_iocs.txt"
)


class ThreatIntelligenceAgent:

    def analyze(self, event):

        details = event.get("details", "")

        ips = re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            details
        )

        if not os.path.exists(IOC_FILE):
            return {
                "matches": [],
                "source": "Local IOC list not configured"
            }

        with open(IOC_FILE, "r", encoding="utf-8") as file:
            indicators = {
                line.strip()
                for line in file
                if line.strip() and not line.startswith("#")
            }

        matches = [
            ip for ip in ips
            if ip in indicators
        ]

        return {
            "matches": matches,
            "source": "Local IOC database"
        }

import pandas as pd

from sklearn.metrics import (
    classification_report,
    confusion_matrix
)

from core.detection_engine import DetectionEngine
from agents.investigation_agent import InvestigationAgent
from agents.risk_agent import RiskAssessmentAgent
from agents.explanation_agent import ExplanationAgent


class SentinelOrchestrator:

    def __init__(self):
        self.detector = DetectionEngine()
        self.investigator = InvestigationAgent()
        self.risk_agent = RiskAssessmentAgent()
        self.explanation_agent = ExplanationAgent()

    def run(self, data):

        self.detector.train(data)

        # Generate predictions for ALL events
        detected = self.detector.detect(data)

        # Evaluate before filtering alerts
        if "label" in data.columns:

            y_true = data["label"].to_numpy()
            y_pred = detected["anomaly"].to_numpy()

            print("\nDETECTION EVALUATION")
            print("--------------------")

            print(classification_report(
                y_true,
                y_pred,
                labels=[0, 1],
                target_names=["Normal", "Attack"],
                zero_division=0
            ))

            cm = confusion_matrix(
                y_true,
                y_pred,
                labels=[0, 1]
            )

            tn, fp, fn, tp = cm.ravel()

            false_positive_rate = (
                fp / (fp + tn) if (fp + tn) else 0
            )

            print("Confusion Matrix:")
            print(cm)

            print(
                f"\nFalse Positive Rate: "
                f"{false_positive_rate:.4f}"
            )

        # Keep only detected anomalies
        alerts = detected[detected["anomaly"] == 1].copy()

        results = []

        for _, event in alerts.iterrows():

            investigation = self.investigator.investigate(event)

            risk = self.risk_agent.assess(
                event,
                investigation
            )

            explanation = self.explanation_agent.explain(
                event,
                investigation,
                risk
            )

            results.append({
                "failed_logins": event["failed_logins"],
                "login_hour": event["login_hour"],
                "unique_ips": event["unique_ips"],
                "bytes_sent": round(event["bytes_sent"], 2),
                "connections": event["connections"],
                "findings": "; ".join(investigation["findings"]),
                "risk_score": risk["risk_score"],
                "severity": risk["severity"],
                "incident_summary": explanation["incident_summary"],
                "risk_assessment": explanation["risk_assessment"],
                "recommendations": " | ".join(
                    explanation["recommendations"]
                ),
                "status": explanation["status"]
            })

        return pd.DataFrame(results)


if __name__ == "__main__":

    data = pd.read_csv("data/security_events.csv")

    system = SentinelOrchestrator()

    results = system.run(data)

    results.to_csv(
        "reports/investigation_results.csv",
        index=False
    )

    print("\nSentinelAI Investigation Complete")
    print("---------------------------------")

    print("Total alerts:", len(results))

    print("\nSeverity distribution:")
    print(results["severity"].value_counts())

    print("\nTop 10 highest-risk incidents:")

    print(
        results.sort_values(
            "risk_score",
            ascending=False
        ).head(10).to_string(index=False)
    )

    print("\nReport saved to reports/investigation_results.csv")

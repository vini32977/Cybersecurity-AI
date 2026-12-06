
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix


FEATURES = [
    "failed_logins",
    "login_hour",
    "unique_ips",
    "bytes_sent",
    "connections",
    "duration"
]


class DetectionEngine:

    def __init__(self):
        self.scaler = StandardScaler()

        self.model = IsolationForest(
            n_estimators=150,
            contamination=0.15,
            random_state=42
        )

    def train(self, data):
        X = data[FEATURES]

        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)

    def detect(self, data):
        X = data[FEATURES]

        X_scaled = self.scaler.transform(X)

        predictions = self.model.predict(X_scaled)
        anomaly_scores = -self.model.decision_function(X_scaled)

        results = data.copy()

        results["anomaly"] = (predictions == -1).astype(int)
        results["anomaly_score"] = anomaly_scores

        return results

    def evaluate(self, data):

        if "label" not in data.columns:
            raise ValueError("Dataset must contain a label column for evaluation.")

        # Split data into training and testing sets
        train_data, test_data = train_test_split(
            data,
            test_size=0.20,
            random_state=42,
            stratify=data["label"]
        )

        # Train using features only. Labels are not passed to the model.
        self.train(train_data)

        # Predict unseen test events
        test_results = self.detect(test_data)

        y_true = test_data["label"].to_numpy()
        y_pred = test_results["anomaly"].to_numpy()

        print("\nUNSEEN TEST DATA EVALUATION")
        print("---------------------------")

        print("Training events:", len(train_data))
        print("Testing events:", len(test_data))

        print("\nClassification Report:")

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

        fpr = fp / (fp + tn) if (fp + tn) else 0

        print("Confusion Matrix:")
        print(cm)

        print(f"\nFalse Positive Rate: {fpr:.4f}")

        return test_results


if __name__ == "__main__":

    data = pd.read_csv("data/security_events.csv")

    engine = DetectionEngine()

    test_results = engine.evaluate(data)

    print("\nEvaluation complete!")

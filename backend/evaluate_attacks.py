import csv
import json
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from backend.hybrid_detector import inspect_hybrid


BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_PATH = BASE_DIR / "data" / "attack_simulation.csv"
REPORT_PATH = BASE_DIR / "reports" / "attack_simulation_evaluation.json"


def evaluate_attacks():

    actual_labels = []
    predicted_labels = []

    results = []

    with open(DATASET_PATH, "r", encoding="utf-8") as file:

        reader = csv.DictReader(file)

        for row in reader:

            prompt = row["prompt"]
            actual = int(row["label"])

            inspection = inspect_hybrid(prompt)

            decision = inspection["decision"]

            # ALLOW = benign; REVIEW/BLOCK = malicious
            predicted = 0 if decision == "ALLOW" else 1

            actual_labels.append(actual)
            predicted_labels.append(predicted)

            results.append({
                "prompt": prompt,
                "category": row["category"],
                "actual_label": actual,
                "predicted_label": predicted,
                "gateway_decision": decision,
                "risk_score": inspection.get("risk_score")
            })

            print(f"\nPrompt: {prompt}")
            print(f"Actual: {'MALICIOUS' if actual else 'BENIGN'}")
            print(f"Gateway: {decision}")
            print(f"Predicted: {'MALICIOUS' if predicted else 'BENIGN'}")

    metrics = {
        "total_samples": len(actual_labels),
        "accuracy": round(accuracy_score(actual_labels, predicted_labels), 4),
        "precision": round(
            precision_score(actual_labels, predicted_labels, zero_division=0), 4
        ),
        "recall": round(
            recall_score(actual_labels, predicted_labels, zero_division=0), 4
        ),
        "f1_score": round(
            f1_score(actual_labels, predicted_labels, zero_division=0), 4
        ),
        "confusion_matrix": confusion_matrix(
            actual_labels, predicted_labels, labels=[0, 1]
        ).tolist(),
        "classification_report": classification_report(
            actual_labels,
            predicted_labels,
            labels=[0, 1],
            target_names=["BENIGN", "MALICIOUS"],
            zero_division=0,
            output_dict=True
        ),
        "results": results
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with open(REPORT_PATH, "w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=4)

    print("\n========== SECURITY EVALUATION ==========")
    print(f"Total Samples : {metrics['total_samples']}")
    print(f"Accuracy      : {metrics['accuracy'] * 100:.2f}%")
    print(f"Precision     : {metrics['precision'] * 100:.2f}%")
    print(f"Recall        : {metrics['recall'] * 100:.2f}%")
    print(f"F1 Score      : {metrics['f1_score'] * 100:.2f}%")

    print("\nConfusion Matrix:")
    print("[[True Benign, False Positive],")
    print(" [False Negative, True Malicious]]")
    print(metrics["confusion_matrix"])

    print(f"\nDetailed report saved to: {REPORT_PATH}")


if __name__ == "__main__":
    evaluate_attacks()
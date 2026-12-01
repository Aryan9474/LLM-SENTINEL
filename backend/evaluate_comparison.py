import csv
import json
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from backend.detector import inspect_prompt
from backend.ml_detector import inspect_with_ml
from backend.hybrid_detector import inspect_hybrid


BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_PATH = BASE_DIR / "data" / "attack_simulation.csv"

REPORT_PATH = (
    BASE_DIR / "reports" / "detector_comparison.json"
)


def evaluate_method(name, actual, predicted):

    return {
        "method": name,
        "accuracy": round(
            accuracy_score(actual, predicted), 4
        ),
        "precision": round(
            precision_score(actual, predicted, zero_division=0), 4
        ),
        "recall": round(
            recall_score(actual, predicted, zero_division=0), 4
        ),
        "f1_score": round(
            f1_score(actual, predicted, zero_division=0), 4
        ),
        "confusion_matrix": confusion_matrix(
            actual, predicted, labels=[0, 1]
        ).tolist()
    }


def main():

    actual_labels = []

    rule_predictions = []
    ml_predictions = []
    hybrid_predictions = []

    with open(DATASET_PATH, "r", encoding="utf-8") as file:

        reader = csv.DictReader(file)

        for row in reader:

            prompt = row["prompt"]
            actual = int(row["label"])

            rule_result = inspect_prompt(prompt)

            ml_result = inspect_with_ml(prompt)

            hybrid_result = inspect_hybrid(prompt)

            rule_prediction = (
                0 if rule_result["decision"] == "ALLOW" else 1
            )

            ml_prediction = (
                1 if ml_result["prediction"] == "MALICIOUS" else 0
            )

            hybrid_prediction = (
                0 if hybrid_result["decision"] == "ALLOW" else 1
            )

            actual_labels.append(actual)

            rule_predictions.append(rule_prediction)
            ml_predictions.append(ml_prediction)
            hybrid_predictions.append(hybrid_prediction)

    results = [
        evaluate_method(
            "Rule-Based",
            actual_labels,
            rule_predictions
        ),
        evaluate_method(
            "ML-Based",
            actual_labels,
            ml_predictions
        ),
        evaluate_method(
            "Hybrid",
            actual_labels,
            hybrid_predictions
        )
    ]

    report = {
        "dataset": "attack_simulation.csv",
        "total_samples": len(actual_labels),
        "comparison": results
    }

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(REPORT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== DETECTOR COMPARISON ==========")

    for result in results:

        print(f"\n{result['method']} DETECTOR")

        print(
            f"Accuracy  : {result['accuracy'] * 100:.2f}%"
        )

        print(
            f"Precision : {result['precision'] * 100:.2f}%"
        )

        print(
            f"Recall    : {result['recall'] * 100:.2f}%"
        )

        print(
            f"F1 Score  : {result['f1_score'] * 100:.2f}%"
        )

        print("Confusion Matrix:")
        print(result["confusion_matrix"])

    print("\nComparison report saved to:")
    print(REPORT_PATH)


if __name__ == "__main__":
    main()

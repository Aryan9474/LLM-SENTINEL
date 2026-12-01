import json
import joblib

from pathlib import Path
from datetime import datetime, timezone

from datasets import load_dataset

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)


# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "prompt_classifier.joblib"

REPORT_DIR = BASE_DIR / "reports"


DATASET_NAME = "neuralchemy/prompt-injection-binary"


def clean_dataset(split):

    texts = []
    labels = []

    seen = set()

    for row in split:

        text = row["text"]

        label = row["label"]

        if not isinstance(text, str):
            continue

        text = text.strip()

        if not text:
            continue

        if label not in (0, 1):
            continue

        # Remove exact duplicates within this split.
        if text in seen:
            continue

        seen.add(text)

        texts.append(text)
        labels.append(int(label))

    return texts, labels


def evaluate_model(y_true, predictions, split_name):

    accuracy = accuracy_score(y_true, predictions)

    precision = precision_score(
        y_true, predictions, zero_division=0
    )

    recall = recall_score(
        y_true, predictions, zero_division=0
    )

    f1 = f1_score(
        y_true, predictions, zero_division=0
    )

    print(f"\n{split_name} Evaluation")
    print("=" * 50)

    print(f"Accuracy  : {accuracy:.4f}")
    print(f"Precision : {precision:.4f}")
    print(f"Recall    : {recall:.4f}")
    print(f"F1 Score  : {f1:.4f}")

    print("\nClassification Report:")

    print(
        classification_report(
            y_true,
            predictions,
            labels=[0, 1],
            target_names=["BENIGN", "MALICIOUS"],
            zero_division=0
        )
    )

    matrix = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    )

    print("Confusion Matrix:")
    print(matrix)

    return {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "confusion_matrix": matrix.tolist()
    }


def train_model():

    print("\nLLM SENTINEL - ML TRAINING")
    print("=" * 50)

    # 1. Download/load dataset.
    print("\nLoading dataset...")

    dataset = load_dataset(DATASET_NAME)

    print("\nDataset loaded successfully.")

    # 2. Clean individual splits.
    print("\nCleaning dataset...")

    X_train, y_train = clean_dataset(dataset["train"])

    X_val, y_val = clean_dataset(dataset["validation"])

    X_test, y_test = clean_dataset(dataset["test"])

    print("\nDataset statistics:")

    print("Training samples  :", len(X_train))
    print("Validation samples:", len(X_val))
    print("Testing samples   :", len(X_test))

    print("\nTraining distribution:")

    print("Benign   :", y_train.count(0))
    print("Malicious:", y_train.count(1))

    # 3. Build ML pipeline.
    model = Pipeline([

        (
            "tfidf",
            TfidfVectorizer(
                ngram_range=(1, 2),
                lowercase=True,
                strip_accents="unicode",
                sublinear_tf=True,
                min_df=2,
                max_features=200000
            )
        ),

        (
            "classifier",
            LogisticRegression(
                max_iter=1500,
                class_weight="balanced",
                C=1.0,
                solver="lbfgs",
                random_state=42
            )
        )

    ])

    # 4. Train model.
    print("\nTraining ML classifier...")

    model.fit(X_train, y_train)

    print("\nTraining completed.")

    # 5. Validation evaluation.
    print("\nEvaluating on validation data...")

    val_predictions = model.predict(X_val)

    validation_results = evaluate_model(
        y_val,
        val_predictions,
        "VALIDATION"
    )

    # 6. Final independent test evaluation.
    print("\nEvaluating on untouched test data...")

    test_predictions = model.predict(X_test)

    test_results = evaluate_model(
        y_test,
        test_predictions,
        "FINAL TEST"
    )

    # 7. Save trained model.
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, MODEL_PATH)

    print("\nModel saved successfully:")
    print(MODEL_PATH)

    # 8. Save evaluation report.
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report = {

        "project": "LLM Sentinel",

        "dataset": DATASET_NAME,

        "model": "TF-IDF + Logistic Regression",

        "training_samples": len(X_train),

        "validation_samples": len(X_val),

        "testing_samples": len(X_test),

        "validation_results": validation_results,

        "test_results": test_results,

        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat()

    }

    report_path = REPORT_DIR / "ml_evaluation.json"

    with open(report_path, "w", encoding="utf-8") as file:

        json.dump(
            report,
            file,
            indent=4
        )

    print("\nEvaluation report saved:")
    print(report_path)

    print("\n" + "=" * 50)
    print("LLM SENTINEL ML TRAINING FINISHED")
    print("=" * 50)


if __name__ == "__main__":

    train_model()
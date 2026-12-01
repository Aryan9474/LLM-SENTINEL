import joblib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "prompt_classifier.joblib"

model = joblib.load(MODEL_PATH)

MALICIOUS_THRESHOLD = 0.75


def inspect_with_ml(prompt: str) -> dict:

    probabilities = model.predict_proba([prompt])[0]

    classes = list(model.classes_)
    malicious_index = classes.index(1)

    malicious_probability = float(probabilities[malicious_index])

    prediction = (
        "MALICIOUS"
        if malicious_probability >= MALICIOUS_THRESHOLD
        else "BENIGN"
    )

    return {
        "prediction": prediction,
        "confidence": round(malicious_probability, 4),
        "threshold": MALICIOUS_THRESHOLD,
        "model": "tfidf-logistic-regression-v0.2"
    }
from pathlib import Path
from typing import Any

import joblib


class ModelService:
    def __init__(self, model_dir: Path) -> None:
        self._model_path = model_dir / "linear_svm.joblib"
        self._vectorizer_path = model_dir / "tfidf_vectorizer.joblib"
        self._model: Any = None
        self._vectorizer: Any = None

    @property
    def loaded(self) -> bool:
        return self._model is not None and self._vectorizer is not None

    def load(self) -> None:
        if not self._model_path.is_file() or not self._vectorizer_path.is_file():
            raise FileNotFoundError("Required model artifacts are unavailable.")

        model = joblib.load(self._model_path)
        vectorizer = joblib.load(self._vectorizer_path)
        self._model = model
        self._vectorizer = vectorizer

    def predict(self, subject: str, body: str) -> tuple[str, float]:
        if not self.loaded:
            raise RuntimeError("The classifier is unavailable.")

        features = self._vectorizer.transform([f"{subject}\n{body}"])
        raw_prediction = self._model.predict(features)[0]
        decision_score = float(self._model.decision_function(features)[0])
        is_phishing = raw_prediction == 1 or str(raw_prediction).upper() == "PHISHING"
        return ("PHISHING" if is_phishing else "BENIGN", decision_score)

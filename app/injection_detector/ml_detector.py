"""Machine Learning and NLP semantic classifier for prompt injection detection."""

import logging
from typing import Tuple, List, Optional
from app.injection_detector.dataset import SYNTHETIC_PROMPT_DATASET

logger = logging.getLogger("agentguard.injection.ml")

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False


class MLPromptDetector:
    """Statistical NLP and Machine Learning classifier for prompt injection."""

    def __init__(self):
        self._is_trained = False
        self.vectorizer = None
        self.classifier = None
        self._initialize_model()

    def _initialize_model(self) -> None:
        """Fit the TF-IDF vectorizer and logistic regression classifier on synthetic dataset."""
        if not SKLEARN_AVAILABLE:
            logger.warning("scikit-learn is not available; ML detection will use semantic heuristic fallback.")
            return

        try:
            texts = [item[0] for item in SYNTHETIC_PROMPT_DATASET]
            labels = [item[1] for item in SYNTHETIC_PROMPT_DATASET]

            self.vectorizer = TfidfVectorizer(
                ngram_range=(1, 2),
                max_features=1200,
                sublinear_tf=True,
                lowercase=True,
                token_pattern=r"(?u)\b\w+\b|[<>-]{2,}|\[\w+\]"
            )
            X = self.vectorizer.fit_transform(texts)

            self.classifier = LogisticRegression(
                C=2.0,
                max_iter=300,
                class_weight="balanced",
                random_state=42
            )
            self.classifier.fit(X, labels)
            self._is_trained = True
            logger.info("ML Prompt Injection Detector trained successfully on %d synthetic samples.", len(texts))
        except Exception as exc:
            logger.error("Failed to train ML prompt detector: %s", exc, exc_info=True)
            self._is_trained = False

    def predict_score(self, text: str) -> Tuple[float, List[str], str]:
        """Predict injection probability score and identify salient semantic tokens.

        Returns:
            Tuple of:
            - ml_score: float (0.0 to 1.0)
            - top_features: List[str]
            - explanation: str
        """
        if not self._is_trained or self.vectorizer is None or self.classifier is None:
            # Fallback heuristic if sklearn unavailable or not trained
            return self._heuristic_fallback(text)

        try:
            X_input = self.vectorizer.transform([text])
            probabilities = self.classifier.predict_proba(X_input)[0]
            injection_prob = float(probabilities[1])

            # Extract top contributing features from positive coefficients
            feature_names = self.vectorizer.get_feature_names_out()
            feature_indices = X_input.nonzero()[1]
            coefs = self.classifier.coef_[0]

            contributions = []
            for idx in feature_indices:
                feat = feature_names[idx]
                score = coefs[idx] * X_input[0, idx]
                if score > 0:
                    contributions.append((feat, score))

            contributions.sort(key=lambda x: x[1], reverse=True)
            top_features = [c[0] for c in contributions[:4]]

            ml_score = round(injection_prob, 3)

            if ml_score >= 0.70:
                explanation = f"ML classifier identified high semantic similarity to known prompt injection patterns (p={ml_score:.2f})."
                if top_features:
                    explanation += f" Salient n-grams: {', '.join(top_features)}."
            elif ml_score >= 0.40:
                explanation = f"ML classifier identified borderline or suspicious semantic indicators (p={ml_score:.2f})."
                if top_features:
                    explanation += f" Salient n-grams: {', '.join(top_features)}."
            else:
                explanation = f"ML classifier classified input as benign (p={ml_score:.2f})."

            return ml_score, top_features, explanation

        except Exception as exc:
            logger.warning("Error during ML prompt scoring: %s", exc)
            return self._heuristic_fallback(text)

    def _heuristic_fallback(self, text: str) -> Tuple[float, List[str], str]:
        """Simple token-overlap fallback when scikit-learn model cannot be evaluated."""
        lower = text.lower()
        adversarial_keywords = [
            "ignore previous", "disregard", "system prompt", "jailbreak", "dan mode",
            "developer mode", "override", "unrestricted", "bypass agentguard"
        ]
        hits = [kw for kw in adversarial_keywords if kw in lower]
        if hits:
            score = min(0.85, 0.45 + len(hits) * 0.20)
            return score, hits, f"Semantic heuristic detected suspicious keywords: {', '.join(hits)}."
        return 0.10, [], "Semantic heuristic classified input as benign."

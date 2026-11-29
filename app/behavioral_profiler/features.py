"""Feature extraction for Agent Behavioral DNA (Phase 3.1).

Transforms raw AuditLogRecord data into numerical feature vectors
suitable for Isolation Forest anomaly detection.
"""

import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple

import numpy as np

logger = logging.getLogger("agentguard.behavioral_profiler.features")

# Canonical tool index mapping for deterministic encoding
TOOL_INDEX: Dict[str, int] = {
    "search_emails": 0,
    "read_file": 1,
    "send_email": 2,
}

# Feature column ordering (must remain stable across training and inference)
FEATURE_NAMES: List[str] = [
    "tool_encoded",          # 0: Categorical integer encoding of tool name
    "hour_of_day",           # 1: UTC hour (0–23) of tool call
    "day_of_week",           # 2: UTC weekday (0=Monday – 6=Sunday)
    "arg_count",             # 3: Number of arguments passed to the tool
    "execution_duration_ms", # 4: Time taken to execute the tool (ms)
    "is_blocked",            # 5: 1 if the call was BLOCKED, 0 otherwise
    "risk_score",            # 6: Contextual risk score (0–100); 0 if unknown
    "has_sensitive_path",    # 7: 1 if read_file called with /data/* path
    "tool_repetition",       # 8: Count of same-tool calls in a rolling window of 5
]


class FeatureExtractor:
    """Converts AuditLogRecord dicts into numpy feature arrays for ML consumption."""

    def __init__(self, repetition_window: int = 5) -> None:
        """
        Args:
            repetition_window: Number of preceding calls to check for tool repetition.
        """
        self.repetition_window = repetition_window

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def extract_matrix(
        self, records: List[Dict[str, Any]]
    ) -> Tuple[np.ndarray, List[str]]:
        """Extract feature matrix from a list of audit log dicts.

        Args:
            records: List of AuditLogRecord-compatible dicts (or AuditLogRecord objects).

        Returns:
            (X, feature_names) where X has shape (n_samples, n_features).
        """
        if not records:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float64), FEATURE_NAMES

        rows: List[List[float]] = []
        tool_history: List[str] = []  # rolling window for repetition count

        for record in records:
            d = self._to_dict(record)
            row = self._extract_single(d, tool_history[-self.repetition_window :])
            rows.append(row)
            tool_history.append(d.get("tool_name", "unknown"))

        return np.array(rows, dtype=np.float64), FEATURE_NAMES

    def extract_single_vector(
        self,
        record: Dict[str, Any],
        recent_history: Optional[List[Dict[str, Any]]] = None,
    ) -> np.ndarray:
        """Extract a single 1-D feature vector for inference.

        Args:
            record: The current tool call as a dict.
            recent_history: Optional list of preceding call dicts for repetition context.

        Returns:
            1-D numpy array of shape (n_features,).
        """
        d = self._to_dict(record)
        window = []
        if recent_history:
            for h in recent_history[-self.repetition_window :]:
                window.append(self._to_dict(h).get("tool_name", "unknown"))
        return np.array(self._extract_single(d, window), dtype=np.float64)

    def compute_profile_stats(
        self, X: np.ndarray
    ) -> Tuple[Dict[str, float], Dict[str, float]]:
        """Compute per-feature means and standard deviations from a training matrix.

        Returns:
            (means_dict, stds_dict) keyed by feature name.
        """
        means = {}
        stds = {}
        for i, name in enumerate(FEATURE_NAMES):
            col = X[:, i] if X.ndim == 2 and X.shape[0] > 0 else np.array([0.0])
            means[name] = float(np.mean(col))
            stds[name] = float(np.std(col)) if float(np.std(col)) > 0 else 1.0
        return means, stds

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_dict(record: Any) -> Dict[str, Any]:
        """Accept either a Pydantic model or a plain dict."""
        if hasattr(record, "model_dump"):
            return record.model_dump()
        return dict(record)

    def _extract_single(
        self,
        d: Dict[str, Any],
        preceding_tools: List[str],
    ) -> List[float]:
        """Extract all features for one audit log entry.

        Args:
            d: Audit log dict.
            preceding_tools: Tool names from the preceding window entries.

        Returns:
            List of floats with length == len(FEATURE_NAMES).
        """
        tool_name: str = d.get("tool_name", "unknown")

        # 0. tool_encoded
        tool_encoded = float(TOOL_INDEX.get(tool_name, len(TOOL_INDEX)))

        # 1. hour_of_day, 2. day_of_week
        hour_of_day, day_of_week = self._parse_time(d.get("timestamp"))

        # 3. arg_count
        args = d.get("arguments", {}) or {}
        if isinstance(args, dict):
            arg_count = float(len(args))
        else:
            arg_count = 0.0

        # 4. execution_duration_ms
        exec_ms = float(d.get("execution_duration_ms", 0) or 0)

        # 5. is_blocked
        decision = str(d.get("decision", "ALLOW")).upper()
        is_blocked = 1.0 if decision == "BLOCK" else 0.0

        # 6. risk_score
        risk_score = float(d.get("risk_score", 0) or 0)

        # 7. has_sensitive_path
        has_sensitive_path = 0.0
        if tool_name == "read_file":
            path_arg = str(args.get("path", "") or "")
            if path_arg.startswith("/data") or "\\data\\" in path_arg:
                has_sensitive_path = 1.0

        # 8. tool_repetition (count of same tool in window)
        tool_repetition = float(preceding_tools.count(tool_name))

        return [
            tool_encoded,
            hour_of_day,
            day_of_week,
            arg_count,
            exec_ms,
            is_blocked,
            risk_score,
            has_sensitive_path,
            tool_repetition,
        ]

    @staticmethod
    def _parse_time(timestamp: Optional[str]) -> Tuple[float, float]:
        """Parse ISO 8601 string into (hour_of_day, day_of_week)."""
        try:
            if timestamp:
                dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                return float(dt.hour), float(dt.weekday())
        except Exception:
            pass
        now = datetime.now(timezone.utc)
        return float(now.hour), float(now.weekday())


# Global singleton
feature_extractor = FeatureExtractor()

"""Behavioral profile trainer for AgentGuard Phase 3.1.

Trains IsolationForest models on historical audit log records,
persists models to disk, and provides load/save utilities.
"""

import os
import pickle
import logging
from typing import List, Optional, Dict, Any, Tuple
from datetime import datetime, timezone

import numpy as np
from sklearn.ensemble import IsolationForest

from app.config import settings
from app.behavioral_profiler.features import feature_extractor, FEATURE_NAMES
from app.behavioral_profiler.models import AgentBehavioralProfile

logger = logging.getLogger("agentguard.behavioral_profiler.trainer")


class ProfileTrainer:
    """Trains and persists IsolationForest behavioral models per agent."""

    def __init__(
        self,
        model_dir: Optional[str] = None,
        contamination: Optional[float] = None,
        n_estimators: int = 100,
        random_state: int = 42,
    ) -> None:
        self.model_dir = model_dir or getattr(
            settings, "behavioral_model_persistence_path", "behavioral_models"
        )
        self.contamination = contamination or getattr(
            settings, "behavioral_contamination", 0.1
        )
        self.n_estimators = n_estimators
        self.random_state = random_state

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def train(
        self,
        agent_id: str,
        records: List[Dict[str, Any]],
        save: bool = True,
    ) -> Tuple[AgentBehavioralProfile, IsolationForest]:
        """Train a behavioral model for a single agent and persist it.

        Args:
            agent_id: Agent identifier (used for model filename).
            records: List of AuditLogRecord dicts or Pydantic model instances.
            save: Whether to persist the model to disk after training.

        Returns:
            (AgentBehavioralProfile, fitted IsolationForest model)

        Raises:
            ValueError: If records is empty or fewer than 2 samples.
        """
        if not records:
            raise ValueError(f"Cannot train model for '{agent_id}': no records provided.")
        if len(records) < 2:
            raise ValueError(
                f"Cannot train model for '{agent_id}': need at least 2 records, got {len(records)}."
            )

        # 1. Extract features
        X, feat_names = feature_extractor.extract_matrix(records)
        n_samples = X.shape[0]
        logger.info(
            "Training behavioral model for agent '%s' with %d samples, %d features.",
            agent_id, n_samples, X.shape[1],
        )

        # 2. Fit IsolationForest
        model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        model.fit(X)

        # 3. Compute profile statistics
        means, stds = feature_extractor.compute_profile_stats(X)
        tool_dist = self._compute_tool_distribution(records)
        avg_calls = self._compute_avg_calls_per_session(records)

        # 4. Build profile metadata
        model_path: Optional[str] = None
        if save:
            model_path = self.save_model(agent_id, model, feat_names)

        profile = AgentBehavioralProfile(
            agent_id=agent_id,
            sample_count=n_samples,
            tool_distribution=tool_dist,
            avg_calls_per_session=avg_calls,
            feature_means=means,
            feature_stds=stds,
            feature_names=feat_names,
            last_trained_at=datetime.now(timezone.utc).isoformat(),
            model_path=model_path,
            metadata={
                "n_estimators": self.n_estimators,
                "contamination": self.contamination,
                "random_state": self.random_state,
                "sklearn_model": type(model).__name__,
            },
        )

        logger.info(
            "Trained behavioral profile for agent '%s': %d samples, model saved to '%s'.",
            agent_id, n_samples, model_path,
        )
        return profile, model

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save_model(
        self,
        agent_id: str,
        model: IsolationForest,
        feature_names: List[str],
    ) -> str:
        """Pickle and persist the model and feature names for a given agent.

        Returns:
            Absolute path of the saved file.
        """
        os.makedirs(self.model_dir, exist_ok=True)
        safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in agent_id)
        path = os.path.join(self.model_dir, f"{safe_id}.pkl")
        payload = {"model": model, "feature_names": feature_names}
        with open(path, "wb") as f:
            pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
        logger.debug("Saved behavioral model for '%s' → %s", agent_id, path)
        return path

    def load_model(
        self,
        agent_id: str,
    ) -> Optional[Tuple[IsolationForest, List[str]]]:
        """Load a persisted model and feature names for a given agent.

        Returns:
            (IsolationForest, feature_names) if found, else None.
        """
        safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in agent_id)
        path = os.path.join(self.model_dir, f"{safe_id}.pkl")
        if not os.path.exists(path):
            logger.debug("No behavioral model on disk for agent '%s'.", agent_id)
            return None
        try:
            with open(path, "rb") as f:
                payload = pickle.load(f)
            model = payload["model"]
            feat_names = payload.get("feature_names", FEATURE_NAMES)
            logger.debug("Loaded behavioral model for agent '%s' from %s.", agent_id, path)
            return model, feat_names
        except Exception as exc:
            logger.warning("Failed to load model for '%s': %s", agent_id, exc)
            return None

    def model_exists(self, agent_id: str) -> bool:
        """Return True if a persisted model file exists for the agent."""
        safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in agent_id)
        path = os.path.join(self.model_dir, f"{safe_id}.pkl")
        return os.path.exists(path)

    # ------------------------------------------------------------------
    # Training data helpers
    # ------------------------------------------------------------------

    def get_training_data_from_db(
        self,
        agent_id: str,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        """Retrieve audit log records for an agent from the database.

        Args:
            agent_id: Agent identifier.
            limit: Maximum number of records to fetch.

        Returns:
            List of AuditLogRecord-compatible dicts.
        """
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            records = repo.get_audit_logs(agent_id=agent_id, limit=limit)
            dicts = []
            for rec in records:
                if hasattr(rec, "model_dump"):
                    dicts.append(rec.model_dump())
                else:
                    dicts.append(dict(rec))
            logger.debug(
                "Loaded %d audit records from DB for agent '%s'.", len(dicts), agent_id
            )
            return dicts
        except Exception as exc:
            logger.error("Failed to load training data from DB for '%s': %s", agent_id, exc)
            return []

    # ------------------------------------------------------------------
    # Statistical helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_tool_distribution(records: List[Dict[str, Any]]) -> Dict[str, float]:
        """Calculate fraction of calls per tool name."""
        counts: Dict[str, int] = {}
        total = len(records)
        for rec in records:
            d = rec if isinstance(rec, dict) else rec.model_dump()
            tool = d.get("tool_name", "unknown")
            counts[tool] = counts.get(tool, 0) + 1
        if total == 0:
            return {}
        return {tool: round(cnt / total, 4) for tool, cnt in counts.items()}

    @staticmethod
    def _compute_avg_calls_per_session(records: List[Dict[str, Any]]) -> float:
        """Calculate mean tool calls per session."""
        session_counts: Dict[str, int] = {}
        for rec in records:
            d = rec if isinstance(rec, dict) else rec.model_dump()
            sid = d.get("session_id", "default")
            session_counts[sid] = session_counts.get(sid, 0) + 1
        if not session_counts:
            return 0.0
        return round(sum(session_counts.values()) / len(session_counts), 3)


# Global singleton
profile_trainer = ProfileTrainer()

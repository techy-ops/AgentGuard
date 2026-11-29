"""High-level Agent Behavioral Profiler API for AgentGuard Phase 3.1.

Coordinates training, persistence, cold-start detection, and on-demand
anomaly analysis — the single entry point for the rest of the system.
"""

import logging
from typing import Optional, List, Dict, Any

from app.config import settings
from app.interceptor.models import ToolCallContext
from app.behavioral_profiler.models import AgentBehavioralProfile, BehavioralAnomalyResult
from app.behavioral_profiler.trainer import profile_trainer
from app.behavioral_profiler.detector import behavioral_detector

logger = logging.getLogger("agentguard.behavioral_profiler.profiler")


class AgentBehaviorProfiler:
    """High-level coordinator for agent behavioral profiling and anomaly analysis."""

    # ------------------------------------------------------------------
    # Profile Management
    # ------------------------------------------------------------------

    def update_profile(self, agent_id: str) -> Optional[AgentBehavioralProfile]:
        """Trigger profile (re)training from the agent's audit log history.

        Fetches records from DB, trains IsolationForest, persists model and
        profile metadata to the database.

        Returns:
            Trained AgentBehavioralProfile, or None if insufficient data.
        """
        min_samples = getattr(settings, "behavioral_min_training_samples", 10)
        records = profile_trainer.get_training_data_from_db(agent_id)

        if len(records) < min_samples:
            logger.info(
                "Agent '%s' has %d audit records — below cold-start threshold (%d). Skipping training.",
                agent_id, len(records), min_samples,
            )
            return None

        try:
            profile, _model = profile_trainer.train(agent_id, records, save=True)
            self._save_profile_to_db(profile)
            return profile
        except Exception as exc:
            logger.error("Failed to train profile for agent '%s': %s", agent_id, exc)
            return None

    def get_profile(self, agent_id: str) -> Optional[AgentBehavioralProfile]:
        """Load the persisted behavioral profile for an agent from the DB.

        Returns:
            AgentBehavioralProfile if one exists, else None.
        """
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            return repo.get_behavioral_profile(agent_id)
        except Exception as exc:
            logger.error("Failed to load profile for agent '%s': %s", agent_id, exc)
            return None

    def get_profile_status(self, agent_id: str) -> Dict[str, Any]:
        """Return profile status metadata without loading the full model.

        Returns:
            Dict with keys: agent_id, has_profile, sample_count, last_trained_at,
            model_on_disk, is_cold_start.
        """
        profile = self.get_profile(agent_id)
        min_samples = getattr(settings, "behavioral_min_training_samples", 10)
        model_on_disk = profile_trainer.model_exists(agent_id)

        if profile is None:
            return {
                "agent_id": agent_id,
                "has_profile": False,
                "sample_count": 0,
                "last_trained_at": None,
                "model_on_disk": model_on_disk,
                "is_cold_start": True,
            }
        return {
            "agent_id": agent_id,
            "has_profile": True,
            "sample_count": profile.sample_count,
            "last_trained_at": profile.last_trained_at,
            "model_on_disk": model_on_disk,
            "is_cold_start": profile.sample_count < min_samples,
        }

    def list_profiles(self) -> List[Dict[str, Any]]:
        """List all stored behavioral profiles.

        Returns:
            List of safe profile dicts.
        """
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            return repo.list_behavioral_profiles()
        except Exception as exc:
            logger.error("Failed to list behavioral profiles: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Analysis
    # ------------------------------------------------------------------

    def analyze(
        self,
        agent_id: str,
        context: ToolCallContext,
        recent_history: Optional[List[Dict[str, Any]]] = None,
    ) -> BehavioralAnomalyResult:
        """Perform real-time behavioral anomaly analysis on a tool call.

        Args:
            agent_id: Agent identity.
            context: Current intercepted tool call context.
            recent_history: Optional list of preceding audit log dicts for
                            repetition / sequence feature computation.

        Returns:
            BehavioralAnomalyResult (safe to use even on cold-start agents).
        """
        profile = self.get_profile(agent_id)
        return behavioral_detector.detect(
            agent_id=agent_id,
            context=context,
            profile=profile,
            recent_history=recent_history,
        )

    # ------------------------------------------------------------------
    # Persistence helper
    # ------------------------------------------------------------------

    @staticmethod
    def _save_profile_to_db(profile: AgentBehavioralProfile) -> None:
        """Persist profile metadata to the behavioral_profiles table."""
        try:
            from app.policy.repository import get_repository
            repo = get_repository()
            repo.save_behavioral_profile(profile)
        except Exception as exc:
            logger.error("Failed to persist behavioral profile for '%s': %s", profile.agent_id, exc)


# Global singleton
agent_profiler = AgentBehaviorProfiler()

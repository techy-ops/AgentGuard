"""AgentGuard Behavioral Profiler package (Phase 3.1)."""

from app.behavioral_profiler.models import (
    AnomalySeverity,
    AnomalyFinding,
    BehavioralAnomalyResult,
    AgentBehavioralProfile,
)
from app.behavioral_profiler.features import FeatureExtractor, feature_extractor, FEATURE_NAMES
from app.behavioral_profiler.dataset import generate_normal_activity, generate_anomalous_activity
from app.behavioral_profiler.trainer import ProfileTrainer, profile_trainer
from app.behavioral_profiler.detector import BehavioralAnomalyDetector, behavioral_detector
from app.behavioral_profiler.profiler import AgentBehaviorProfiler, agent_profiler

__all__ = [
    # Models
    "AnomalySeverity",
    "AnomalyFinding",
    "BehavioralAnomalyResult",
    "AgentBehavioralProfile",
    # Features
    "FeatureExtractor",
    "feature_extractor",
    "FEATURE_NAMES",
    # Dataset
    "generate_normal_activity",
    "generate_anomalous_activity",
    # Training
    "ProfileTrainer",
    "profile_trainer",
    # Detection
    "BehavioralAnomalyDetector",
    "behavioral_detector",
    # Profiler
    "AgentBehaviorProfiler",
    "agent_profiler",
]

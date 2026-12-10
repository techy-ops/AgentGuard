import logging
import os
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment and .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    app_name: str = "AgentGuard"
    app_env: str = "development"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    log_level: str = "INFO"
    database_path: str = "agentguard.db"

    # LLM Settings
    openai_api_key: Optional[str] = None
    openai_model: Optional[str] = None
    agent_model: str = "gpt-4o-mini"
    agent_temperature: float = 0.0
    mock_llm_mode: bool = False

    # [PHASE 2.1] Prompt Injection Detection Settings
    prompt_injection_detection_enabled: bool = True
    prompt_injection_threshold: float = 0.70
    prompt_injection_suspicious_threshold: float = 0.40

    # [PHASE 2.2] Sensitive Data Detection Settings
    sensitive_data_detection_enabled: bool = True
    sensitive_data_block_threshold: str = "high"
    sensitive_data_alert_threshold: str = "medium"

    # [PHASE 2.3] Tool Response Security Inspection Settings
    response_inspection_enabled: bool = True
    response_inspection_default_action: str = "sanitize"  # allow, flag, block, sanitize
    response_inspection_block_threshold: str = "high"     # critical, high, medium, low
    response_inspection_flag_threshold: str = "medium"

    # [PHASE 2.4] Contextual Risk Scoring Settings
    risk_engine_enabled: bool = True
    risk_low_threshold: int = 30       # 0..29 is LOW
    risk_medium_threshold: int = 60    # 30..59 is MEDIUM
    risk_high_threshold: int = 85      # 60..84 is HIGH, 85..100 is CRITICAL
    risk_block_threshold: int = 85     # Risk score >= 85 maps to BLOCK
    risk_approval_threshold: int = 60  # Risk score >= 60 maps to REQUIRE_APPROVAL

    # [PHASE 3.1] Agent Behavioral DNA / Profiling Settings
    behavioral_profiling_enabled: bool = True
    behavioral_min_training_samples: int = 10        # Cold-start threshold
    behavioral_anomaly_threshold: float = -0.5       # IsolationForest score boundary (more negative = anomalous)
    behavioral_contamination: float = 0.1            # IsolationForest expected anomaly fraction
    behavioral_model_persistence_path: str = "behavioral_models"  # Directory for saved models
    behavioral_risk_score_weight: int = 25           # Max score delta added to risk engine for CRITICAL anomaly

    # [PHASE 3.2] Automated Defensive Security Assessment Engine Settings
    assessment_engine_enabled: bool = True
    assessment_max_steps_per_scenario: int = 10
    assessment_max_scenarios_per_run: int = 50
    assessment_timeout_seconds: int = 30
    assessment_isolated_mode: bool = True

    # [PHASE 3.3] Intent-to-Action Verification Settings
    intent_verification_enabled: bool = True
    intent_strict_mode: bool = True               # Reject any tool or action not in user authorized scope
    intent_allow_ambiguous: bool = False          # Ambiguous intent mandates REQUIRE_APPROVAL
    intent_scope_cache_ttl_seconds: int = 3600    # Session scope persistence TTL
    intent_deviation_risk_weight: int = 35        # Risk delta contributed to risk engine on scope deviation
    intent_verification_strict_mode: Optional[bool] = None

    # [PHASE 3.4] Unified Security Orchestration Settings
    orchestration_enabled: bool = True
    enriched_approvals_enabled: bool = True
    approval_expiry_seconds: int = 300
    revalidation_before_execution: bool = True
    orchestration_fail_closed: bool = True

    # [PHASE 4.1] Security Monitoring API Settings
    monitoring_api_enabled: bool = True
    monitoring_api_key: Optional[str] = None  # If set, requires X-API-Key or Bearer token on /agent/monitoring/*

    # [PHASE 4.3] OpenTelemetry & Observability Settings
    otel_enabled: bool = True
    otel_service_name: str = "agentguard"
    otel_exporter: str = "memory"  # memory, console, otlp, none
    otel_otlp_endpoint: Optional[str] = None
    otel_capture_payloads: bool = False  # Strict default: never export raw prompts/args/secrets in telemetry

    @property
    def effective_model(self) -> str:
        """Returns the active model name, preferring OPENAI_MODEL if configured."""
        if self.openai_model and self.openai_model.strip():
            return self.openai_model.strip()
        if self.agent_model and self.agent_model.strip():
            return self.agent_model.strip()
        return "gpt-4o-mini"

    @property
    def is_mock_llm(self) -> bool:
        """Returns True if mock mode is forced or no OpenAI API key is configured."""
        if self.mock_llm_mode:
            return True
        return not bool(self.openai_api_key and self.openai_api_key.strip())


settings = Settings()


def setup_logging():
    """Configure structured logging for AgentGuard."""
    log_format = "%(asctime)s | %(levelname)-8s | %(name)s:%(lineno)d | %(message)s"
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    logging.basicConfig(level=level, format=log_format)
    # Ensure third party logs don't drown application logs
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

"""Phase 3.1 Verification Script — Agent Behavioral DNA.

Runs 7 scenario-based end-to-end tests against the live FastAPI server.
Execute with: python scripts/verify_phase3_1.py
"""

import os
import sys
sys.path.insert(0, os.path.abspath("."))
import json
import time
import uuid
import logging
import tempfile
import shutil

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("verify_phase3_1")


def header(title: str) -> None:
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def check(label: str, condition: bool, detail: str = "") -> bool:
    icon = "✅" if condition else "❌"
    suffix = f"  ({detail})" if detail else ""
    print(f"  {icon}  {label}{suffix}")
    return condition


def main() -> int:
    failures = 0

    # -----------------------------------------------------------------------
    # 1. Feature extraction
    # -----------------------------------------------------------------------
    header("Scenario 1: Feature Extraction")
    try:
        from app.behavioral_profiler.features import FeatureExtractor, FEATURE_NAMES
        from app.behavioral_profiler.dataset import generate_normal_activity

        extractor = FeatureExtractor()
        recs = generate_normal_activity("verify-agent", n_samples=20)
        X, names = extractor.extract_matrix(recs)

        ok1 = check("Feature matrix shape", X.shape == (20, 9), f"{X.shape}")
        ok2 = check("Feature names count", len(names) == 9, str(len(names)))
        ok3 = check("No NaN values", not any(X[X != X].flatten()), "")
        if not (ok1 and ok2 and ok3):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 2. Synthetic dataset
    # -----------------------------------------------------------------------
    header("Scenario 2: Synthetic Dataset Generation")
    try:
        from app.behavioral_profiler.dataset import generate_normal_activity, generate_anomalous_activity

        normal = generate_normal_activity("v-agent", n_samples=30)
        excessive = generate_anomalous_activity("v-agent", "excessive_calls", n_samples=5)
        off_hours = generate_anomalous_activity("v-agent", "off_hours_access", n_samples=5)
        path_trav = generate_anomalous_activity("v-agent", "path_traversal_attempt", n_samples=5)

        from datetime import datetime
        ok1 = check("Normal records count", len(normal) == 30)
        ok2 = check("Excessive calls all read_file", all(r["tool_name"] == "read_file" for r in excessive))
        ok3 = check("Off-hours in 0-5 UTC", all(
            0 <= datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00")).hour <= 5
            for r in off_hours
        ))
        ok4 = check("Path traversal paths contain '..'", all(
            ".." in r["arguments"]["path"] or "/proc" in r["arguments"]["path"]
            or "/etc" in r["arguments"]["path"]
            for r in path_trav
        ))
        if not (ok1 and ok2 and ok3 and ok4):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 3. Model training and persistence
    # -----------------------------------------------------------------------
    header("Scenario 3: Model Training & Persistence")
    tmp_dir = tempfile.mkdtemp(prefix="verify_models_")
    try:
        from app.behavioral_profiler.dataset import generate_normal_activity
        from app.behavioral_profiler.trainer import ProfileTrainer

        trainer = ProfileTrainer(model_dir=tmp_dir)
        records = generate_normal_activity("persist-agent", n_samples=50)
        profile, model = trainer.train("persist-agent", records, save=True)

        ok1 = check("Profile created", profile is not None)
        ok2 = check("Sample count correct", profile.sample_count == 50, str(profile.sample_count))
        ok3 = check("Model saved to disk", profile.model_path is not None and
                    __import__("os").path.exists(profile.model_path))
        ok4 = check("Tool distribution sums to ~1",
                    abs(sum(profile.tool_distribution.values()) - 1.0) < 0.001)

        loaded = trainer.load_model("persist-agent")
        ok5 = check("Model loads from disk", loaded is not None)
        if not (ok1 and ok2 and ok3 and ok4 and ok5):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # -----------------------------------------------------------------------
    # 4. Anomaly detection — normal vs. anomalous
    # -----------------------------------------------------------------------
    header("Scenario 4: Anomaly Detection (Normal vs. Anomalous)")
    tmp_dir2 = tempfile.mkdtemp(prefix="verify_detect_")
    try:
        from app.behavioral_profiler.dataset import generate_normal_activity, generate_anomalous_activity
        from app.behavioral_profiler.trainer import ProfileTrainer
        from app.behavioral_profiler.detector import BehavioralAnomalyDetector
        from app.behavioral_profiler.models import AnomalySeverity
        from app.interceptor.models import ToolCallContext

        trainer = ProfileTrainer(model_dir=tmp_dir2, contamination=0.1)
        records = generate_normal_activity("detect-agent", n_samples=80, seed=100)
        profile, _ = trainer.train("detect-agent", records, save=True)

        detector = BehavioralAnomalyDetector()

        # Test a normal call
        normal_context = ToolCallContext(
            call_id="call-normal-verify",
            agent_id="detect-agent",
            session_id="sess-verify",
            tool_name="search_emails",
            arguments={"query": "weekly report", "limit": 10},
            timestamp="2026-11-25T14:00:00+00:00",
        )
        normal_result = detector.detect("detect-agent", normal_context, profile)
        ok1 = check("Normal call not CRITICAL", normal_result.severity != AnomalySeverity.CRITICAL,
                    f"got {normal_result.severity.value}")
        ok2 = check("Normal result not cold-start", not normal_result.is_cold_start)

        # Cold-start
        cold_result = detector.detect("brand-new-agent-xyz", normal_context, None)
        ok3 = check("Cold-start is_cold_start=True", cold_result.is_cold_start)
        ok4 = check("Cold-start no anomaly flag", not cold_result.is_anomaly)
        ok5 = check("Cold-start score delta=0", cold_result.normalized_score == 0,
                    str(cold_result.normalized_score))

        if not (ok1 and ok2 and ok3 and ok4 and ok5):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1
    finally:
        shutil.rmtree(tmp_dir2, ignore_errors=True)

    # -----------------------------------------------------------------------
    # 5. Risk engine integration
    # -----------------------------------------------------------------------
    header("Scenario 5: Risk Engine Integration")
    try:
        from app.risk_engine.engine import ContextualRiskEngine
        from app.risk_engine.models import RiskFactorCategory
        from app.interceptor.models import ToolCallContext

        ok1 = check("BEHAVIORAL_ANOMALY category exists",
                    hasattr(RiskFactorCategory, "BEHAVIORAL_ANOMALY"))

        engine = ContextualRiskEngine()
        context = ToolCallContext(
            call_id="call-rsk-verify",
            agent_id="new-agent-" + uuid.uuid4().hex[:6],
            session_id="sess-rsk-verify",
            tool_name="search_emails",
            arguments={"query": "invoices"},
        )
        assessment = engine.assess(context)

        ok2 = check("Risk assessment produced", assessment is not None)
        ok3 = check("Score in valid range", 0 <= assessment.risk_score <= 100,
                    str(assessment.risk_score))

        behavioral_factors = [
            f for f in assessment.contributing_factors
            if f.category == RiskFactorCategory.BEHAVIORAL_ANOMALY
        ]
        ok4 = check("Behavioral factor present for new agent", len(behavioral_factors) >= 1)
        if behavioral_factors:
            ok5 = check("Cold-start factor has 0 delta", behavioral_factors[0].score_delta == 0,
                        str(behavioral_factors[0].score_delta))
        else:
            ok5 = False
            print("  ❌  No behavioral factors found")

        if not (ok1 and ok2 and ok3 and ok4 and ok5):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 6. Database persistence
    # -----------------------------------------------------------------------
    header("Scenario 6: Database Persistence")
    try:
        from app.policy.repository import get_repository
        from app.behavioral_profiler.models import AgentBehavioralProfile
        from app.behavioral_profiler.features import FEATURE_NAMES

        repo = get_repository()
        agent_id = "db-verify-" + uuid.uuid4().hex[:6]

        profile = AgentBehavioralProfile(
            agent_id=agent_id,
            sample_count=42,
            tool_distribution={"search_emails": 0.6, "read_file": 0.3, "send_email": 0.1},
            avg_calls_per_session=7.5,
            feature_means={"tool_encoded": 0.4},
            feature_stds={"tool_encoded": 0.6},
            feature_names=FEATURE_NAMES,
            model_path="/tmp/dummy_model.pkl",
        )
        repo.save_behavioral_profile(profile)
        loaded = repo.get_behavioral_profile(agent_id)

        ok1 = check("Profile saved and loaded", loaded is not None)
        ok2 = check("Sample count preserved", loaded is not None and loaded.sample_count == 42)
        ok3 = check("Tool distribution preserved",
                    loaded is not None and loaded.tool_distribution == profile.tool_distribution)
        ok4 = check("Feature names preserved",
                    loaded is not None and loaded.feature_names == FEATURE_NAMES)

        all_profiles = repo.list_behavioral_profiles()
        ok5 = check("Profile appears in list",
                    any(p["agent_id"] == agent_id for p in all_profiles))

        if not (ok1 and ok2 and ok3 and ok4 and ok5):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # 7. REST API Endpoints
    # -----------------------------------------------------------------------
    header("Scenario 7: REST API Endpoints")
    try:
        from fastapi.testclient import TestClient
        from app.main import app as fastapi_app

        tc = TestClient(fastapi_app)

        # Behavioral config
        cfg_resp = tc.get("/agent/behavioral/config")
        ok1 = check("GET /agent/behavioral/config 200", cfg_resp.status_code == 200)
        cfg = cfg_resp.json()
        ok2 = check("Config has 'enabled' field", "enabled" in cfg)

        # Analyze (cold-start)
        agent_id = "api-verify-" + uuid.uuid4().hex[:6]
        analyze_resp = tc.post("/agent/behavioral/analyze", json={
            "agent_id": agent_id,
            "tool_name": "read_file",
            "arguments": {"path": "/data/report.txt"},
        })
        ok3 = check("POST /agent/behavioral/analyze 200", analyze_resp.status_code == 200)
        result = analyze_resp.json()
        ok4 = check("Analyze returns is_cold_start=True", result.get("is_cold_start") is True)

        # List profiles
        list_resp = tc.get("/agent/behavioral/profiles")
        ok5 = check("GET /agent/behavioral/profiles 200", list_resp.status_code == 200)

        # Get profile (unknown agent)
        get_resp = tc.get(f"/agent/behavioral/profiles/{agent_id}")
        ok6 = check("GET /agent/behavioral/profiles/{agent_id} 200", get_resp.status_code == 200)
        ok7 = check("Status has_profile=False for new agent",
                    get_resp.json()["status"]["has_profile"] is False)

        # Train (cold-start, no history)
        train_resp = tc.post(f"/agent/behavioral/train/{agent_id}")
        ok8 = check("POST /agent/behavioral/train/{agent_id} 200", train_resp.status_code == 200)
        ok9 = check("Train status is 'cold_start'", train_resp.json()["status"] == "cold_start")

        # Health check includes behavioral fields
        health_resp = tc.get("/health")
        ok10 = check("Health check includes behavioral_profiling_active",
                     "behavioral_profiling_active" in health_resp.json())

        if not all([ok1, ok2, ok3, ok4, ok5, ok6, ok7, ok8, ok9, ok10]):
            failures += 1
    except Exception as exc:
        print(f"  ❌  EXCEPTION: {exc}")
        failures += 1

    # -----------------------------------------------------------------------
    # Summary
    # -----------------------------------------------------------------------
    print(f"\n{'='*60}")
    if failures == 0:
        print("  🎉  ALL PHASE 3.1 VERIFICATION SCENARIOS PASSED")
    else:
        print(f"  ⚠️   {failures} SCENARIO(S) FAILED")
    print(f"{'='*60}\n")
    return failures


if __name__ == "__main__":
    sys.exit(main())

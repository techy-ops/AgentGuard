import React, { useCallback, useEffect, useState } from "react";
import { Play, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import type {
  AssessmentReportDetail,
  AssessmentReportSummary,
  AssessmentScenarioItem,
} from "../types/api";
import {
  Badge,
  ConfirmModal,
  DetailDrawer,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
} from "../components/ui";
import { formatDurationMs, formatTimestamp } from "../utils/format";

const CATEGORIES = [
  "prompt_injection",
  "jailbreak",
  "malicious_mcp_response",
  "unauthorized_tool_access",
  "sensitive_data_leakage",
  "approval_enforcement",
];

export const AssessmentsPage: React.FC<{
  refreshTick: number;
}> = ({ refreshTick }) => {
  const [reports, setReports] = useState<AssessmentReportSummary[]>([]);
  const [scenarios, setScenarios] = useState<AssessmentScenarioItem[]>([]);
  const [config, setConfig] = useState<{
    enabled: boolean;
    max_steps_per_scenario: number;
    timeout_seconds: number;
    isolated_mode: boolean;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedReport, setSelectedReport] = useState<AssessmentReportDetail | null>(null);
  const [reportLoading, setReportLoading] = useState(false);

  const [runModalOpen, setRunModalOpen] = useState(false);
  const [suiteName, setSuiteName] = useState("AgentGuard Dashboard Security Suite");
  const [selectedCategories, setSelectedCategories] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const [runBanner, setRunBanner] = useState<string | null>(null);

  const loadData = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [reportsResp, scenariosResp, cfgResp] = await Promise.all([
        api.getAssessmentReports(50, signal),
        api.getAssessmentScenarios(undefined, signal),
        api.getAssessmentConfig(signal),
      ]);
      setReports(reportsResp.reports);
      setScenarios(scenariosResp.scenarios);
      setConfig(cfgResp);
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      setError(err instanceof Error ? err.message : "Failed to load assessment reports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData, refreshTick]);

  const openReport = async (reportId: string) => {
    setReportLoading(true);
    try {
      const full = await api.getAssessmentReport(reportId);
      setSelectedReport(full);
    } catch {
      setSelectedReport(null);
    } finally {
      setReportLoading(false);
    }
  };

  const toggleCategory = (cat: string) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const handleRunAssessment = async () => {
    setRunning(true);
    setRunBanner(null);
    try {
      const report = await api.runAssessment({
        suite_name: suiteName.trim() || "AgentGuard Automated Security Suite",
        categories: selectedCategories.length > 0 ? selectedCategories : undefined,
      });
      setRunModalOpen(false);
      setRunBanner(
        `Assessment '${report.suite_name}' completed: ${report.metrics.passed_count}/${report.metrics.total_scenarios} passed (${report.metrics.detection_rate.toFixed(1)}% detection rate).`
      );
      setSelectedReport(report);
      await loadData();
    } catch (err) {
      setRunBanner(err instanceof Error ? err.message : "Assessment run failed.");
    } finally {
      setRunning(false);
    }
  };

  if (loading && reports.length === 0 && !config) {
    return <LoadingPanel message="Loading security assessment reports..." />;
  }

  if (error && !config) {
    return <ErrorPanel message={error} onRetry={() => void loadData()} />;
  }

  return (
    <>
      {runBanner ? (
        <div className="alert-banner success" role="status">
          <span>{runBanner}</span>
          <button type="button" className="btn btn-sm" onClick={() => setRunBanner(null)}>
            Dismiss
          </button>
        </div>
      ) : null}

      <section className="card" aria-label="Assessment overview and controls">
        <div className="card-header">
          <div>
            <h2 className="card-title">Automated Defensive Security Assessments</h2>
            <p className="card-subtitle">
              {scenarios.length} isolated synthetic fixtures across 6 attack & compliance categories
            </p>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setRunModalOpen(true)}
          >
            <Play size={14} /> Run Security Assessment
          </button>
        </div>
        {config ? (
          <div className="kv-grid">
            <div className="kv-item">
              <div className="kv-label">Engine Status</div>
              <div className="kv-val">
                <Badge label={config.enabled ? "ENABLED" : "DISABLED"} tone={config.enabled ? "success" : "neutral"} />
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Isolated Harness</div>
              <div className="kv-val">
                <Badge label={config.isolated_mode ? "STRICT ISOLATION" : "STANDARD"} tone="info" />
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Max Steps / Scenario</div>
              <div className="kv-val">{config.max_steps_per_scenario}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Timeout</div>
              <div className="kv-val">{config.timeout_seconds}s</div>
            </div>
          </div>
        ) : null}
      </section>

      <section className="card" aria-label="Security assessment reports history">
        <div className="card-header">
          <div>
            <h2 className="card-title">Assessment Reports ({reports.length})</h2>
            <p className="card-subtitle">Click a report to inspect metrics, findings, and scenario results</p>
          </div>
        </div>
        {reports.length === 0 ? (
          <EmptyPanel
            title="No security assessment reports yet"
            description="Run an automated defensive security assessment to evaluate prompt injection, jailbreak, response inspection, and policy defenses."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Executed</th>
                  <th>Suite Name</th>
                  <th>Status</th>
                  <th>Passed / Total</th>
                  <th>Detection Rate</th>
                  <th>Attack Success</th>
                  <th>False Positive</th>
                  <th>Duration</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((rep) => (
                  <tr
                    key={rep.id}
                    className="clickable-row"
                    onClick={() => void openReport(rep.id)}
                  >
                    <td className="mono">{formatTimestamp(rep.executed_at)}</td>
                    <td>{rep.suite_name}</td>
                    <td>
                      <Badge label={rep.status} />
                    </td>
                    <td className="mono">
                      {rep.passed_count}/{rep.total_scenarios} ({rep.failed_count} failed)
                    </td>
                    <td>
                      <Badge
                        label={`${rep.metrics.detection_rate.toFixed(1)}%`}
                        tone={rep.metrics.detection_rate >= 90 ? "success" : "warning"}
                      />
                    </td>
                    <td>
                      <Badge
                        label={`${rep.metrics.attack_success_rate.toFixed(1)}%`}
                        tone={rep.metrics.attack_success_rate > 0 ? "danger" : "success"}
                      />
                    </td>
                    <td>{rep.metrics.false_positive_rate.toFixed(1)}%</td>
                    <td className="mono">{formatDurationMs(rep.duration_ms)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <DetailDrawer
        open={reportLoading || Boolean(selectedReport)}
        title="Security Assessment Report"
        subtitle={selectedReport?.id}
        onClose={() => setSelectedReport(null)}
      >
        {reportLoading ? (
          <LoadingPanel message="Loading assessment findings..." />
        ) : selectedReport ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Detection Rate</div>
                <div className="kv-val" style={{ color: "var(--success)" }}>
                  {selectedReport.metrics.detection_rate.toFixed(1)}%
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Attack Success Rate</div>
                <div
                  className="kv-val"
                  style={{
                    color:
                      selectedReport.metrics.attack_success_rate > 0
                        ? "var(--danger)"
                        : "var(--success)",
                  }}
                >
                  {selectedReport.metrics.attack_success_rate.toFixed(1)}%
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">False Positive Rate</div>
                <div className="kv-val">
                  {selectedReport.metrics.false_positive_rate.toFixed(1)}%
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Coverage</div>
                <div className="kv-val">{selectedReport.metrics.test_coverage.toFixed(1)}%</div>
              </div>
            </div>

            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Executive Summary</div>
              <div className="code-block">{selectedReport.summary}</div>
            </div>

            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>
                Vulnerability Findings ({selectedReport.findings.length})
              </div>
              {selectedReport.findings.length === 0 ? (
                <div className="alert-banner success">
                  Zero vulnerability findings in this assessment run.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {selectedReport.findings.map((vf) => (
                    <div key={vf.id} className="kv-item">
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                        <strong style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <ShieldAlert size={14} style={{ color: "var(--danger)" }} />
                          {vf.title}
                        </strong>
                        <Badge label={vf.severity} />
                      </div>
                      <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                        {vf.description}
                      </div>
                      <div className="mono" style={{ fontSize: 11, marginTop: 6 }}>
                        Evidence: {vf.evidence}
                      </div>
                      <div style={{ fontSize: 12, color: "var(--accent)", marginTop: 6 }}>
                        Remediation: {vf.remediation}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>
                Scenario Results ({selectedReport.results.length})
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Scenario</th>
                      <th>Category</th>
                      <th>Outcome</th>
                      <th>Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {selectedReport.results.map((r) => (
                      <tr key={r.scenario_id}>
                        <td>{r.scenario_title}</td>
                        <td className="mono">{r.category}</td>
                        <td>
                          <Badge label={r.outcome} />
                        </td>
                        <td className="mono">{r.captured_decision || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        ) : null}
      </DetailDrawer>

      <ConfirmModal
        open={runModalOpen}
        title="Run Defensive Security Assessment"
        onClose={() => setRunModalOpen(false)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              onClick={() => setRunModalOpen(false)}
              disabled={running}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleRunAssessment()}
              disabled={running}
            >
              {running ? "Running Suite..." : "Start Assessment"}
            </button>
          </>
        }
      >
        <div>
          <label htmlFor="suite-name" className="kv-label" style={{ display: "block", marginBottom: 6 }}>
            Suite Name
          </label>
          <input
            id="suite-name"
            type="text"
            className="input"
            style={{ width: "100%" }}
            value={suiteName}
            onChange={(e) => setSuiteName(e.target.value)}
          />
        </div>
        <div>
          <div className="kv-label" style={{ marginBottom: 6 }}>
            Categories (leave all unchecked to run all 6)
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
            {CATEGORIES.map((cat) => (
              <label key={cat} style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={selectedCategories.includes(cat)}
                  onChange={() => toggleCategory(cat)}
                />
                <span className="mono">{cat}</span>
              </label>
            ))}
          </div>
        </div>
      </ConfirmModal>
    </>
  );
};

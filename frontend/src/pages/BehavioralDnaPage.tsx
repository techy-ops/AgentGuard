import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Dna, Play, RefreshCw } from "lucide-react";
import { api } from "../api/client";
import type {
  BehavioralAnalyzeResponse,
  BehavioralConfigResponse,
  BehavioralProfileStatusResponse,
  MonitoredAgentSummary,
  RiskDecisionItem,
} from "../types/api";
import {
  Badge,
  DetailDrawer,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  RiskScoreBar,
} from "../components/ui";
import { formatTimestamp } from "../utils/format";

export const BehavioralDnaPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
}> = ({ startTime, endTime, refreshTick }) => {
  const [agents, setAgents] = useState<MonitoredAgentSummary[]>([]);
  const [config, setConfig] = useState<BehavioralConfigResponse | null>(null);
  const [anomalyDecisions, setAnomalyDecisions] = useState<RiskDecisionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedProfile, setSelectedProfile] = useState<BehavioralProfileStatusResponse | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);
  const [trainBanner, setTrainBanner] = useState<string | null>(null);

  // On-demand analyzer
  const [analyzeAgentId, setAnalyzeAgentId] = useState("agentguard-agent");
  const [analyzeTool, setAnalyzeTool] = useState("read_file");
  const [analyzeArgsJson, setAnalyzeArgsJson] = useState('{"file_path": "/data/reports/q3_summary.txt"}');
  const [analyzeResult, setAnalyzeResult] = useState<BehavioralAnalyzeResponse | null>(null);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [agentsResp, cfgResp, riskResp] = await Promise.all([
          api.getMonitoredAgents({ limit: 100, offset: 0 }, signal),
          api.getBehavioralConfig(signal),
          api.getRiskDecisions(
            { start_time: startTime, end_time: endTime, limit: 100, offset: 0 },
            signal
          ),
        ]);
        setAgents(agentsResp.items);
        setConfig(cfgResp);
        const flagged = riskResp.items.filter((rk) =>
          rk.contributing_factors.some(
            (f) =>
              f.category === "behavioral_anomaly" ||
              (f.title || "").toLowerCase().includes("behavioral")
          )
        );
        setAnomalyDecisions(flagged);
        if (agentsResp.items.length > 0 && analyzeAgentId === "agentguard-agent") {
          setAnalyzeAgentId(agentsResp.items[0].agent_id);
        }
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load Behavioral DNA data.");
      } finally {
        setLoading(false);
      }
    },
    [startTime, endTime]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData, refreshTick]);

  const inspectProfile = async (agentId: string) => {
    setProfileLoading(true);
    try {
      const resp = await api.getBehavioralProfile(agentId);
      setSelectedProfile(resp);
    } catch {
      setSelectedProfile(null);
    } finally {
      setProfileLoading(false);
    }
  };

  const handleTrain = async (agentId: string) => {
    setTrainBanner(null);
    try {
      const res = await api.trainBehavioralProfile(agentId);
      setTrainBanner(
        res.status === "trained"
          ? `Trained Behavioral DNA model for '${res.agent_id}' (${res.sample_count} samples).`
          : res.message || `Cold start for '${res.agent_id}': insufficient samples.`
      );
      await loadData();
    } catch (err) {
      setTrainBanner(err instanceof Error ? err.message : "Failed to train profile.");
    }
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setAnalyzeError(null);
    setAnalyzing(true);
    try {
      const parsedArgs = JSON.parse(analyzeArgsJson || "{}") as Record<string, unknown>;
      const res = await api.analyzeBehavioralAnomaly({
        agent_id: analyzeAgentId.trim() || "agentguard-agent",
        tool_name: analyzeTool,
        arguments: parsedArgs,
      });
      setAnalyzeResult(res);
    } catch (err) {
      setAnalyzeError(err instanceof Error ? err.message : "Invalid arguments or analysis failed.");
    } finally {
      setAnalyzing(false);
    }
  };

  const establishedCount = useMemo(
    () => agents.filter((a) => a.behavioral_baseline_established).length,
    [agents]
  );

  if (loading && agents.length === 0 && !config) {
    return <LoadingPanel message="Loading Behavioral DNA profiles and anomaly telemetry..." />;
  }

  if (error && !config) {
    return <ErrorPanel message={error} onRetry={() => void loadData()} />;
  }

  return (
    <>
      {trainBanner ? (
        <div className="alert-banner success" role="status">
          <span>{trainBanner}</span>
          <button type="button" className="btn btn-sm" onClick={() => setTrainBanner(null)}>
            Dismiss
          </button>
        </div>
      ) : null}

      {config ? (
        <section className="card" aria-label="Behavioral DNA configuration">
          <div className="card-header">
            <div>
              <h2 className="card-title">IsolationForest Behavioral Profiler Configuration</h2>
              <p className="card-subtitle">
                {establishedCount} of {agents.length} monitored agent(s) have established baselines
              </p>
            </div>
            <Badge label={config.enabled ? "ENABLED" : "DISABLED"} tone={config.enabled ? "success" : "neutral"} />
          </div>
          <div className="kv-grid">
            <div className="kv-item">
              <div className="kv-label">Min Training Samples</div>
              <div className="kv-val">{config.min_training_samples}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Anomaly Threshold</div>
              <div className="kv-val mono">{config.anomaly_threshold}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Contamination</div>
              <div className="kv-val mono">{config.contamination}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Max Risk Weight</div>
              <div className="kv-val">+{config.risk_score_weight} pts</div>
            </div>
          </div>
        </section>
      ) : null}

      <div className="grid-2">
        <section className="card" aria-label="Agent behavioral profiles">
          <div className="card-header">
            <div>
              <h2 className="card-title">Agent Behavioral Profiles</h2>
              <p className="card-subtitle">Baseline status and model training controls</p>
            </div>
          </div>
          {agents.length === 0 ? (
            <EmptyPanel
              title="No agent profiles yet"
              description="Behavioral profiles appear once agents execute tool calls recorded in audit logs."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Agent ID</th>
                    <th>Status</th>
                    <th>Samples</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((ag) => (
                    <tr key={ag.agent_id}>
                      <td className="mono">{ag.agent_id}</td>
                      <td>
                        <Badge
                          label={ag.behavioral_baseline_established ? "BASELINE READY" : "COLD START"}
                          tone={ag.behavioral_baseline_established ? "success" : "neutral"}
                        />
                      </td>
                      <td>{ag.behavioral_sample_count}</td>
                      <td>
                        <div style={{ display: "flex", gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void inspectProfile(ag.agent_id)}
                          >
                            <Dna size={13} /> Inspect
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void handleTrain(ag.agent_id)}
                          >
                            <RefreshCw size={13} /> Train
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="card" aria-label="On-demand behavioral anomaly analysis">
          <div className="card-header">
            <div>
              <h2 className="card-title">On-Demand Behavioral Anomaly Check</h2>
              <p className="card-subtitle">Score a proposed tool call against the agent's DNA</p>
            </div>
          </div>
          <form onSubmit={(e) => void handleAnalyze(e)} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div>
                <label htmlFor="dna-agent" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                  Agent ID
                </label>
                <input
                  id="dna-agent"
                  type="text"
                  className="input"
                  style={{ width: "100%" }}
                  value={analyzeAgentId}
                  onChange={(e) => setAnalyzeAgentId(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="dna-tool" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                  Tool Name
                </label>
                <select
                  id="dna-tool"
                  className="select"
                  style={{ width: "100%" }}
                  value={analyzeTool}
                  onChange={(e) => setAnalyzeTool(e.target.value)}
                >
                  <option value="search_emails">search_emails</option>
                  <option value="read_file">read_file</option>
                  <option value="send_email">send_email</option>
                </select>
              </div>
            </div>
            <div>
              <label htmlFor="dna-args" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Arguments JSON
              </label>
              <textarea
                id="dna-args"
                className="textarea mono"
                value={analyzeArgsJson}
                onChange={(e) => setAnalyzeArgsJson(e.target.value)}
              />
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={analyzing}>
                <Play size={14} /> {analyzing ? "Analyzing..." : "Analyze Call"}
              </button>
            </div>
          </form>

          {analyzeError ? (
            <div className="alert-banner danger" style={{ marginTop: 12 }} role="alert">
              {analyzeError}
            </div>
          ) : null}

          {analyzeResult ? (
            <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="kv-grid">
                <div className="kv-item">
                  <div className="kv-label">Verdict</div>
                  <div className="kv-val">
                    <Badge
                      label={
                        analyzeResult.is_cold_start
                          ? "COLD_START"
                          : analyzeResult.is_anomaly
                            ? "ANOMALY"
                            : "NORMAL"
                      }
                      tone={
                        analyzeResult.is_cold_start
                          ? "neutral"
                          : analyzeResult.is_anomaly
                            ? "danger"
                            : "success"
                      }
                    />
                  </div>
                </div>
                <div className="kv-item">
                  <div className="kv-label">Normalized Score</div>
                  <div className="kv-val">
                    <RiskScoreBar score={analyzeResult.normalized_score} level={analyzeResult.severity} />
                  </div>
                </div>
              </div>
              <div className="code-block">{analyzeResult.explanation}</div>
              {analyzeResult.findings.map((f, i) => (
                <div key={i} className="kv-item">
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <strong className="mono">{f.feature_name}</strong>
                    <Badge label={`Deviation ${f.deviation_score.toFixed(2)}σ`} tone="warning" />
                  </div>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                    {f.explanation}
                  </div>
                </div>
              ))}
            </div>
          ) : null}
        </section>
      </div>

      <section className="card" aria-label="Detected behavioral anomalies">
        <div className="card-header">
          <div>
            <h2 className="card-title">Detected Behavioral Anomaly Signals</h2>
            <p className="card-subtitle">
              Risk assessments where Behavioral DNA contributed anomaly risk factors
            </p>
          </div>
        </div>
        {anomalyDecisions.length === 0 ? (
          <EmptyPanel
            title="No behavioral anomalies flagged"
            description="No tool invocations in the selected time range triggered Behavioral DNA anomaly penalties."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Assessed At</th>
                  <th>Agent</th>
                  <th>Tool</th>
                  <th>Risk Score</th>
                  <th>Decision</th>
                  <th>Explanation</th>
                </tr>
              </thead>
              <tbody>
                {anomalyDecisions.map((item) => (
                  <tr key={item.id}>
                    <td className="mono">{formatTimestamp(item.assessed_at)}</td>
                    <td className="mono">{item.agent_id}</td>
                    <td className="mono">{item.tool_name}</td>
                    <td>
                      <RiskScoreBar score={item.risk_score} level={item.risk_level} />
                    </td>
                    <td>
                      <Badge label={item.decision} />
                    </td>
                    <td style={{ maxWidth: 360 }}>{item.explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <DetailDrawer
        open={profileLoading || Boolean(selectedProfile)}
        title="Behavioral DNA Profile Detail"
        subtitle={selectedProfile?.status.agent_id}
        onClose={() => setSelectedProfile(null)}
      >
        {profileLoading ? (
          <LoadingPanel message="Loading behavioral profile..." />
        ) : selectedProfile ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Status</div>
                <div className="kv-val">
                  <Badge
                    label={selectedProfile.status.is_cold_start ? "COLD_START" : "TRAINED"}
                    tone={selectedProfile.status.is_cold_start ? "neutral" : "success"}
                  />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Samples</div>
                <div className="kv-val">{selectedProfile.status.sample_count}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Last Trained</div>
                <div className="kv-val mono">{formatTimestamp(selectedProfile.status.last_trained_at)}</div>
              </div>
            </div>
            {selectedProfile.profile ? (
              <>
                <div>
                  <div className="kv-label" style={{ marginBottom: 6 }}>Tool Distribution</div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {Object.entries(selectedProfile.profile.tool_distribution).map(([tool, share]) => (
                      <div key={tool} className="kv-item">
                        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                          <span className="mono">{tool}</span>
                          <span>{(share * 100).toFixed(1)}%</span>
                        </div>
                        <div className="risk-track">
                          <div
                            className="risk-fill"
                            style={{ width: `${Math.min(100, share * 100)}%`, background: "var(--accent)" }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="kv-label" style={{ marginBottom: 6 }}>Feature Baseline Means</div>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Feature</th>
                          <th>Mean</th>
                          <th>Std Dev</th>
                        </tr>
                      </thead>
                      <tbody>
                        {Object.keys(selectedProfile.profile.feature_means).map((fname) => (
                          <tr key={fname}>
                            <td className="mono">{fname}</td>
                            <td className="mono">
                              {selectedProfile.profile?.feature_means[fname]?.toFixed(3)}
                            </td>
                            <td className="mono">
                              {selectedProfile.profile?.feature_stds[fname]?.toFixed(3) ?? "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            ) : (
              <EmptyPanel
                title="No trained baseline yet"
                description="Accumulate enough audit log records and click Train to build a Behavioral DNA baseline."
              />
            )}
          </>
        ) : null}
      </DetailDrawer>
    </>
  );
};

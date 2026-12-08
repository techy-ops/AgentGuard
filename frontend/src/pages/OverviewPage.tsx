import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  CheckCircle2,
  Clock,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api/client";
import type { DashboardSummaryResponse, HealthResponse } from "../types/api";
import type { NavPageId } from "../components/Layout";
import {
  Badge,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  RiskDistributionChart,
  StatCard,
} from "../components/ui";

export const OverviewPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
  health: HealthResponse | null;
  onNavigate: (page: NavPageId) => void;
}> = ({ startTime, endTime, refreshTick, health, onNavigate }) => {
  const [summary, setSummary] = useState<DashboardSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [agentFilter, setAgentFilter] = useState("");

  const loadSummary = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const data = await api.getSummary(
          {
            agent_id: agentFilter.trim() || undefined,
            start_time: startTime,
            end_time: endTime,
          },
          signal
        );
        setSummary(data);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load dashboard summary.");
      } finally {
        setLoading(false);
      }
    },
    [agentFilter, startTime, endTime]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadSummary(controller.signal);
    return () => controller.abort();
  }, [loadSummary, refreshTick]);

  if (loading && !summary) {
    return <LoadingPanel message="Loading executive security summary..." />;
  }

  if (error && !summary) {
    return <ErrorPanel message={error} onRetry={() => void loadSummary()} />;
  }

  if (!summary) {
    return (
      <EmptyPanel
        title="No summary telemetry available"
        description="Execute an agent prompt or assessment to start generating security metrics."
      />
    );
  }

  const subsystems = health
    ? [
        { name: "Interceptor", active: health.interceptor_active },
        { name: "Policy Engine", active: health.policy_engine_active },
        { name: "Prompt Injection", active: health.prompt_injection_detector_active },
        { name: "Sensitive Data", active: health.sensitive_data_detector_active },
        { name: "Response Inspector", active: health.response_inspector_active },
        { name: "Risk Engine", active: health.risk_engine_active },
        { name: "Behavioral DNA", active: health.behavioral_profiling_active },
        { name: "Assessment Engine", active: health.security_assessment_active },
        { name: "Intent Verifier", active: health.intent_verification_active },
        { name: "Orchestration", active: health.orchestration_active },
      ]
    : [];

  return (
    <>
      {error ? (
        <div className="alert-banner danger" role="alert">
          <span>Refresh failed: {error}</span>
          <button type="button" className="btn btn-sm" onClick={() => void loadSummary()}>
            Retry
          </button>
        </div>
      ) : null}

      <div className="filter-bar">
        <label htmlFor="overview-agent-filter" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
          Scope by Agent ID:
        </label>
        <input
          id="overview-agent-filter"
          type="text"
          className="input"
          placeholder="All agents (or enter agent_id)"
          value={agentFilter}
          onChange={(e) => setAgentFilter(e.target.value)}
          style={{ minWidth: 220 }}
        />
        {agentFilter ? (
          <button type="button" className="btn btn-sm" onClick={() => setAgentFilter("")}>
            Clear Filter
          </button>
        ) : null}
        {summary.active_agents.length > 0 ? (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginLeft: "auto" }}>
            {summary.active_agents.slice(0, 6).map((aid) => (
              <button
                key={aid}
                type="button"
                className="btn btn-sm"
                onClick={() => setAgentFilter(aid)}
              >
                {aid}
              </button>
            ))}
          </div>
        ) : null}
      </div>

      <section aria-label="Execution KPIs" className="kpi-grid">
        <StatCard
          label="Total Executions"
          value={summary.total_executions}
          subtext={`${summary.error_calls} error(s)`}
          icon={<Activity size={16} style={{ color: "var(--accent)" }} />}
          onClick={() => onNavigate("activity")}
        />
        <StatCard
          label="Allowed Calls"
          value={summary.allowed_calls}
          subtext="Cleared policy & risk"
          icon={<CheckCircle2 size={16} style={{ color: "var(--success)" }} />}
          accentColor="var(--success)"
          onClick={() => onNavigate("tool-calls")}
        />
        <StatCard
          label="Blocked Calls"
          value={summary.blocked_calls}
          subtext="Halted by perimeter"
          icon={<ShieldBan size={16} style={{ color: "var(--danger)" }} />}
          accentColor="var(--danger)"
          onClick={() => onNavigate("tool-calls")}
        />
        <StatCard
          label="Pending Approvals"
          value={summary.approvals.pending}
          subtext={`${summary.approval_required_calls} total gated`}
          icon={<Clock size={16} style={{ color: "var(--orange)" }} />}
          accentColor="var(--orange)"
          onClick={() => onNavigate("approvals")}
        />
        <StatCard
          label="Detected Threats"
          value={summary.threats.total_threats}
          subtext={`${summary.threats.suspicious_prompts} suspicious prompts`}
          icon={<ShieldAlert size={16} style={{ color: "var(--danger)" }} />}
          accentColor={summary.threats.total_threats > 0 ? "var(--danger)" : undefined}
          onClick={() => onNavigate("events")}
        />
        <StatCard
          label="Active Agents"
          value={summary.active_agents_count}
          subtext={health ? `${health.policies_count} active policies` : "Monitored identities"}
          icon={<Bot size={16} style={{ color: "var(--accent)" }} />}
          onClick={() => onNavigate("activity")}
        />
      </section>

      <div className="grid-2">
        <section className="card" aria-label="Risk distribution">
          <div className="card-header">
            <div>
              <h2 className="card-title">Risk Distribution</h2>
              <p className="card-subtitle">Contextual risk assessments across tool calls</p>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <Badge
                label={`Avg: ${
                  summary.risk_distribution.average_score !== null
                    ? summary.risk_distribution.average_score
                    : "—"
                }`}
                tone="info"
              />
              <Badge
                label={`Max: ${
                  summary.risk_distribution.max_score !== null
                    ? summary.risk_distribution.max_score
                    : "—"
                }`}
                tone={
                  (summary.risk_distribution.max_score ?? 0) >= 85
                    ? "danger"
                    : (summary.risk_distribution.max_score ?? 0) >= 60
                      ? "orange"
                      : "neutral"
                }
              />
            </div>
          </div>
          <RiskDistributionChart
            low={summary.risk_distribution.LOW}
            medium={summary.risk_distribution.MEDIUM}
            high={summary.risk_distribution.HIGH}
            critical={summary.risk_distribution.CRITICAL}
          />
        </section>

        <section className="card" aria-label="Threat breakdown">
          <div className="card-header">
            <div>
              <h2 className="card-title">Threat Breakdown by Layer</h2>
              <p className="card-subtitle">Detections across Phase 2 & 3 security engines</p>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onNavigate("events")}
            >
              Inspect Events
            </button>
          </div>
          <div className="kv-grid">
            <div className="kv-item">
              <div className="kv-label">Prompt Injections</div>
              <div className="kv-val">{summary.threats.prompt_injections}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Suspicious Prompts</div>
              <div className="kv-val">{summary.threats.suspicious_prompts}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Sensitive Data</div>
              <div className="kv-val">{summary.threats.sensitive_data_incidents}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Malicious Responses</div>
              <div className="kv-val">{summary.threats.malicious_responses}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Intent Violations</div>
              <div className="kv-val">{summary.threats.intent_violations}</div>
            </div>
          </div>
        </section>
      </div>

      <div className="grid-2">
        <section className="card" aria-label="Top tools usage">
          <div className="card-header">
            <div>
              <h2 className="card-title">Top Tools Usage</h2>
              <p className="card-subtitle">Most frequently intercepted MCP tools</p>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onNavigate("tool-calls")}
            >
              View Tool Calls
            </button>
          </div>
          {summary.top_tools.length === 0 ? (
            <EmptyPanel
              title="No tool calls recorded"
              description="Tool usage statistics will appear once agents invoke tools through AgentGuard."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Tool Name</th>
                    <th>Total</th>
                    <th>Blocked</th>
                    <th>Approval Required</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.top_tools.map((tool) => (
                    <tr key={tool.tool_name}>
                      <td className="mono">{tool.tool_name}</td>
                      <td>{tool.total_calls}</td>
                      <td>
                        <Badge
                          label={String(tool.blocked_calls)}
                          tone={tool.blocked_calls > 0 ? "danger" : "neutral"}
                        />
                      </td>
                      <td>
                        <Badge
                          label={String(tool.approval_required_calls)}
                          tone={tool.approval_required_calls > 0 ? "orange" : "neutral"}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="card" aria-label="Approval lifecycle and gateway subsystems">
          <div className="card-header">
            <div>
              <h2 className="card-title">Approval Queue Lifecycle</h2>
              <p className="card-subtitle">Human operator review summary</p>
            </div>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => onNavigate("approvals")}
            >
              Open Queue
            </button>
          </div>
          <div className="kv-grid" style={{ marginBottom: 16 }}>
            <div className="kv-item">
              <div className="kv-label">Pending</div>
              <div className="kv-val" style={{ color: "var(--orange)" }}>
                {summary.approvals.pending}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Approved</div>
              <div className="kv-val" style={{ color: "var(--success)" }}>
                {summary.approvals.approved}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Executed</div>
              <div className="kv-val" style={{ color: "var(--accent)" }}>
                {summary.approvals.executed}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Rejected</div>
              <div className="kv-val" style={{ color: "var(--danger)" }}>
                {summary.approvals.rejected}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Timed Out</div>
              <div className="kv-val" style={{ color: "var(--text-secondary)" }}>
                {summary.approvals.timed_out}
              </div>
            </div>
          </div>

          {subsystems.length > 0 ? (
            <>
              <div
                style={{
                  fontSize: 12,
                  fontWeight: 600,
                  color: "var(--text-secondary)",
                  marginBottom: 8,
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                }}
              >
                <ShieldCheck size={14} style={{ color: "var(--success)" }} />
                Active Security Subsystems
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                {subsystems.map((sub) => (
                  <Badge
                    key={sub.name}
                    label={`${sub.name}: ${sub.active ? "ON" : "OFF"}`}
                    tone={sub.active ? "success" : "neutral"}
                  />
                ))}
              </div>
            </>
          ) : null}
        </section>
      </div>
    </>
  );
};

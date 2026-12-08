import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Bot } from "lucide-react";
import { api } from "../api/client";
import type {
  AgentActivityItem,
  AgentSecurityProfile,
  MonitoredAgentSummary,
  PaginationMetadata,
  SortOrder,
} from "../types/api";
import {
  Badge,
  DetailDrawer,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  PaginationBar,
  RiskScoreBar,
  SearchInput,
} from "../components/ui";
import { formatDurationMs, formatRelativeTime, formatTimestamp, prettyJson } from "../utils/format";

export const AgentActivityPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
}> = ({ startTime, endTime, refreshTick }) => {
  const [agents, setAgents] = useState<MonitoredAgentSummary[]>([]);
  const [items, setItems] = useState<AgentActivityItem[]>([]);
  const [pagination, setPagination] = useState<PaginationMetadata>({
    total: 0,
    limit: 25,
    offset: 0,
    has_more: false,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [searchText, setSearchText] = useState("");
  const [agentId, setAgentId] = useState("");
  const [decision, setDecision] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [sortBy, setSortBy] = useState("timestamp");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);

  const [selectedActivity, setSelectedActivity] = useState<AgentActivityItem | null>(null);
  const [selectedProfile, setSelectedProfile] = useState<AgentSecurityProfile | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [agentsResp, activityResp] = await Promise.all([
          api.getMonitoredAgents({ limit: 50, offset: 0 }, signal),
          api.getActivity(
            {
              agent_id: agentId.trim() || undefined,
              decision: decision || undefined,
              risk_level: riskLevel || undefined,
              start_time: startTime,
              end_time: endTime,
              sort_by: sortBy,
              sort_order: sortOrder,
              limit,
              offset,
            },
            signal
          ),
        ]);
        setAgents(agentsResp.items);
        setItems(activityResp.items);
        setPagination(activityResp.pagination);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load agent activity.");
      } finally {
        setLoading(false);
      }
    },
    [agentId, decision, riskLevel, startTime, endTime, sortBy, sortOrder, limit, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData, refreshTick]);

  const openAgentProfile = async (id: string) => {
    setProfileLoading(true);
    try {
      const profile = await api.getAgentSecurityProfile(id);
      setSelectedProfile(profile);
    } catch {
      setSelectedProfile(null);
    } finally {
      setProfileLoading(false);
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.agent_id.toLowerCase().includes(q) ||
        item.tool_name.toLowerCase().includes(q) ||
        item.session_id.toLowerCase().includes(q) ||
        item.call_id.toLowerCase().includes(q) ||
        (item.decision_reason || "").toLowerCase().includes(q)
    );
  }, [items, searchText]);

  return (
    <>
      {agents.length > 0 ? (
        <section className="card" aria-label="Monitored agents posture">
          <div className="card-header">
            <div>
              <h2 className="card-title">Monitored Agents ({agents.length})</h2>
              <p className="card-subtitle">
                Click an agent to filter history or inspect unified security profile
              </p>
            </div>
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
              gap: 12,
            }}
          >
            {agents.map((ag) => (
              <div
                key={ag.agent_id}
                className="kv-item"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                  borderColor:
                    agentId === ag.agent_id ? "var(--accent)" : "var(--border-subtle)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                    <Bot size={15} style={{ color: "var(--accent)" }} />
                    <span className="mono">{ag.agent_id}</span>
                  </span>
                  <Badge
                    label={ag.behavioral_baseline_established ? "DNA Ready" : "Cold Start"}
                    tone={ag.behavioral_baseline_established ? "success" : "neutral"}
                  />
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, fontSize: 12, color: "var(--text-secondary)" }}>
                  <span>Calls: <strong>{ag.total_tool_calls}</strong></span>
                  <span>Blocked: <strong style={{ color: "var(--danger)" }}>{ag.blocked_calls}</strong></span>
                  <span>Pending: <strong style={{ color: "var(--orange)" }}>{ag.pending_approvals}</strong></span>
                  <span>Last: {formatRelativeTime(ag.last_activity_at)}</span>
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setAgentId(agentId === ag.agent_id ? "" : ag.agent_id);
                      setOffset(0);
                    }}
                  >
                    {agentId === ag.agent_id ? "Show All" : "Filter"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void openAgentProfile(ag.agent_id)}
                  >
                    Security Profile
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      <div className="filter-bar" role="region" aria-label="Activity filters">
        <SearchInput
          value={searchText}
          onChange={setSearchText}
          placeholder="Search agent, tool, session, call ID, or reason..."
          ariaLabel="Search agent activity"
        />
        <input
          type="text"
          className="input"
          placeholder="Agent ID"
          aria-label="Filter by agent ID"
          value={agentId}
          onChange={(e) => {
            setAgentId(e.target.value);
            setOffset(0);
          }}
        />
        <select
          className="select"
          aria-label="Filter by decision"
          value={decision}
          onChange={(e) => {
            setDecision(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="BLOCK">BLOCK</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          <option value="ERROR">ERROR</option>
        </select>
        <select
          className="select"
          aria-label="Filter by risk level"
          value={riskLevel}
          onChange={(e) => {
            setRiskLevel(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All Risk Levels</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
        <select
          className="select"
          aria-label="Sort field"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
        >
          <option value="timestamp">Sort: Timestamp</option>
          <option value="risk_score">Sort: Risk Score</option>
          <option value="execution_duration_ms">Sort: Duration</option>
          <option value="tool_name">Sort: Tool</option>
        </select>
        <select
          className="select"
          aria-label="Sort direction"
          value={sortOrder}
          onChange={(e) => setSortOrder(e.target.value as SortOrder)}
        >
          <option value="desc">Newest / Highest</option>
          <option value="asc">Oldest / Lowest</option>
        </select>
      </div>

      <section className="card" aria-label="Execution history">
        {loading && items.length === 0 ? (
          <LoadingPanel message="Loading execution history..." />
        ) : error ? (
          <ErrorPanel message={error} onRetry={() => void loadData()} />
        ) : filteredItems.length === 0 ? (
          <EmptyPanel
            title="No matching execution records"
            description="Adjust filters or expand the time window to view agent tool activity."
          />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Agent</th>
                    <th>Tool</th>
                    <th>Decision</th>
                    <th>Status</th>
                    <th>Risk</th>
                    <th>Duration</th>
                    <th>Session</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredItems.map((row) => (
                    <tr
                      key={row.call_id}
                      className="clickable-row"
                      onClick={() => setSelectedActivity(row)}
                    >
                      <td className="mono">{formatTimestamp(row.timestamp)}</td>
                      <td className="mono">{row.agent_id}</td>
                      <td className="mono">{row.tool_name}</td>
                      <td>
                        <Badge label={row.decision} />
                      </td>
                      <td>
                        <Badge label={row.execution_status} />
                      </td>
                      <td>
                        <RiskScoreBar score={row.risk_score} level={row.risk_level} />
                      </td>
                      <td className="mono">{formatDurationMs(row.execution_duration_ms)}</td>
                      <td className="mono">{row.session_id}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <PaginationBar
              total={pagination.total}
              limit={pagination.limit}
              offset={pagination.offset}
              hasMore={pagination.has_more}
              onOffsetChange={setOffset}
              onLimitChange={(next) => {
                setLimit(next);
                setOffset(0);
              }}
            />
          </>
        )}
      </section>

      <DetailDrawer
        open={Boolean(selectedActivity)}
        title="Execution Record Details"
        subtitle={selectedActivity?.call_id}
        onClose={() => setSelectedActivity(null)}
      >
        {selectedActivity ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Agent ID</div>
                <div className="kv-val mono">{selectedActivity.agent_id}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Tool</div>
                <div className="kv-val mono">{selectedActivity.tool_name}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Decision</div>
                <div className="kv-val">
                  <Badge label={selectedActivity.decision} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Risk Score</div>
                <div className="kv-val">
                  <RiskScoreBar
                    score={selectedActivity.risk_score}
                    level={selectedActivity.risk_level}
                  />
                </div>
              </div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Decision Reason</div>
              <div className="code-block">{selectedActivity.decision_reason || "—"}</div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Sanitized Arguments</div>
              <pre className="code-block">{prettyJson(selectedActivity.arguments)}</pre>
            </div>
            {selectedActivity.output_summary ? (
              <div>
                <div className="kv-label" style={{ marginBottom: 6 }}>Output Summary</div>
                <div className="code-block">{selectedActivity.output_summary}</div>
              </div>
            ) : null}
            {selectedActivity.error_message ? (
              <div>
                <div className="kv-label" style={{ marginBottom: 6 }}>Error Message</div>
                <div className="code-block">{selectedActivity.error_message}</div>
              </div>
            ) : null}
            {selectedActivity.risk_explanation ? (
              <div>
                <div className="kv-label" style={{ marginBottom: 6 }}>Risk Explanation</div>
                <div className="code-block">{selectedActivity.risk_explanation}</div>
              </div>
            ) : null}
          </>
        ) : null}
      </DetailDrawer>

      <DetailDrawer
        open={profileLoading || Boolean(selectedProfile)}
        title="Unified Agent Security Profile"
        subtitle={selectedProfile?.agent_id}
        onClose={() => setSelectedProfile(null)}
      >
        {profileLoading ? (
          <LoadingPanel message="Loading unified agent security profile..." />
        ) : selectedProfile ? (
          <div className="kv-grid">
            <div className="kv-item">
              <div className="kv-label">Behavioral Baseline</div>
              <div className="kv-val">
                <Badge
                  label={selectedProfile.behavioral_baseline_established ? "Established" : "Cold Start"}
                  tone={selectedProfile.behavioral_baseline_established ? "success" : "neutral"}
                />
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Samples</div>
              <div className="kv-val">{selectedProfile.sample_count}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Total Calls</div>
              <div className="kv-val">{selectedProfile.total_tool_calls}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Blocked Calls</div>
              <div className="kv-val">{selectedProfile.blocked_calls}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Pending Approvals</div>
              <div className="kv-val">{selectedProfile.approval_pending}</div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Red-Team Vulnerabilities</div>
              <div className="kv-val">
                {selectedProfile.vulnerability_count} ({selectedProfile.critical_vulnerabilities} high/crit)
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Detection Rate</div>
              <div className="kv-val">
                {selectedProfile.detection_rate !== null
                  ? `${(selectedProfile.detection_rate * 100).toFixed(1)}%`
                  : "—"}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">Top Tools</div>
              <div className="kv-val mono">
                {selectedProfile.top_tools_used.join(", ") || "—"}
              </div>
            </div>
          </div>
        ) : null}
      </DetailDrawer>
    </>
  );
};

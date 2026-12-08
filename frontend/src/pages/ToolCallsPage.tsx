import React, { useCallback, useEffect, useMemo, useState } from "react";
import { CheckCircle2, Clock, ShieldBan, AlertOctagon } from "lucide-react";
import { api } from "../api/client";
import type {
  AgentActivityItem,
  PaginationMetadata,
  RiskDecisionItem,
  SortOrder,
  ToolCallDecisionCounts,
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
  StatCard,
} from "../components/ui";
import { formatDurationMs, formatTimestamp, prettyJson } from "../utils/format";

export const ToolCallsPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
}> = ({ startTime, endTime, refreshTick }) => {
  const [activeTab, setActiveTab] = useState<"calls" | "risk">("calls");

  // Tool Calls State
  const [calls, setCalls] = useState<AgentActivityItem[]>([]);
  const [decisionCounts, setDecisionCounts] = useState<ToolCallDecisionCounts>({
    ALLOW: 0,
    BLOCK: 0,
    REQUIRE_APPROVAL: 0,
    ERROR: 0,
  });
  const [callsPage, setCallsPage] = useState<PaginationMetadata>({
    total: 0,
    limit: 25,
    offset: 0,
    has_more: false,
  });
  const [decisionFilter, setDecisionFilter] = useState("");
  const [agentFilter, setAgentFilter] = useState("");
  const [toolFilter, setToolFilter] = useState("");
  const [searchText, setSearchText] = useState("");
  const [sortBy, setSortBy] = useState("timestamp");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);
  const [callsLoading, setCallsLoading] = useState(true);
  const [callsError, setCallsError] = useState<string | null>(null);
  const [selectedCall, setSelectedCall] = useState<AgentActivityItem | null>(null);

  // Risk Decisions State
  const [riskItems, setRiskItems] = useState<RiskDecisionItem[]>([]);
  const [riskPage, setRiskPage] = useState<PaginationMetadata>({
    total: 0,
    limit: 25,
    offset: 0,
    has_more: false,
  });
  const [riskLevelFilter, setRiskLevelFilter] = useState("");
  const [minScore, setMinScore] = useState("");
  const [riskOffset, setRiskOffset] = useState(0);
  const [riskLoading, setRiskLoading] = useState(false);
  const [riskError, setRiskError] = useState<string | null>(null);
  const [selectedRisk, setSelectedRisk] = useState<RiskDecisionItem | null>(null);

  const loadToolCalls = useCallback(
    async (signal?: AbortSignal) => {
      setCallsLoading(true);
      setCallsError(null);
      try {
        const resp = await api.getToolCalls(
          {
            decision: decisionFilter || undefined,
            agent_id: agentFilter.trim() || undefined,
            tool_name: toolFilter.trim() || undefined,
            start_time: startTime,
            end_time: endTime,
            sort_by: sortBy,
            sort_order: sortOrder,
            limit,
            offset,
          },
          signal
        );
        setCalls(resp.items);
        setDecisionCounts(resp.decision_counts);
        setCallsPage(resp.pagination);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setCallsError(err instanceof Error ? err.message : "Failed to load tool calls.");
      } finally {
        setCallsLoading(false);
      }
    },
    [decisionFilter, agentFilter, toolFilter, startTime, endTime, sortBy, sortOrder, limit, offset]
  );

  const loadRiskDecisions = useCallback(
    async (signal?: AbortSignal) => {
      setRiskLoading(true);
      setRiskError(null);
      try {
        const parsedMin = minScore !== "" ? Number(minScore) : undefined;
        const resp = await api.getRiskDecisions(
          {
            agent_id: agentFilter.trim() || undefined,
            tool_name: toolFilter.trim() || undefined,
            decision: decisionFilter || undefined,
            risk_level: riskLevelFilter || undefined,
            min_score: parsedMin !== undefined && !Number.isNaN(parsedMin) ? parsedMin : undefined,
            start_time: startTime,
            end_time: endTime,
            sort_by: "assessed_at",
            sort_order: sortOrder,
            limit,
            offset: riskOffset,
          },
          signal
        );
        setRiskItems(resp.items);
        setRiskPage(resp.pagination);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setRiskError(err instanceof Error ? err.message : "Failed to load risk decisions.");
      } finally {
        setRiskLoading(false);
      }
    },
    [agentFilter, toolFilter, decisionFilter, riskLevelFilter, minScore, startTime, endTime, sortOrder, limit, riskOffset]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadToolCalls(controller.signal);
    return () => controller.abort();
  }, [loadToolCalls, refreshTick]);

  useEffect(() => {
    if (activeTab !== "risk") return;
    const controller = new AbortController();
    void loadRiskDecisions(controller.signal);
    return () => controller.abort();
  }, [activeTab, loadRiskDecisions, refreshTick]);

  const filteredCalls = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return calls;
    return calls.filter(
      (c) =>
        c.tool_name.toLowerCase().includes(q) ||
        c.agent_id.toLowerCase().includes(q) ||
        (c.decision_reason || "").toLowerCase().includes(q)
    );
  }, [calls, searchText]);

  return (
    <>
      <section className="kpi-grid" aria-label="Tool call decision summary">
        <StatCard
          label="ALLOW"
          value={decisionCounts.ALLOW}
          subtext="Click to filter ALLOW"
          icon={<CheckCircle2 size={16} style={{ color: "var(--success)" }} />}
          accentColor="var(--success)"
          onClick={() => {
            setDecisionFilter(decisionFilter === "ALLOW" ? "" : "ALLOW");
            setOffset(0);
          }}
        />
        <StatCard
          label="BLOCK"
          value={decisionCounts.BLOCK}
          subtext="Click to filter BLOCK"
          icon={<ShieldBan size={16} style={{ color: "var(--danger)" }} />}
          accentColor="var(--danger)"
          onClick={() => {
            setDecisionFilter(decisionFilter === "BLOCK" ? "" : "BLOCK");
            setOffset(0);
          }}
        />
        <StatCard
          label="REQUIRE_APPROVAL"
          value={decisionCounts.REQUIRE_APPROVAL}
          subtext="Click to filter gated calls"
          icon={<Clock size={16} style={{ color: "var(--orange)" }} />}
          accentColor="var(--orange)"
          onClick={() => {
            setDecisionFilter(decisionFilter === "REQUIRE_APPROVAL" ? "" : "REQUIRE_APPROVAL");
            setOffset(0);
          }}
        />
        <StatCard
          label="ERROR"
          value={decisionCounts.ERROR}
          subtext="Execution errors"
          icon={<AlertOctagon size={16} style={{ color: "var(--text-secondary)" }} />}
          onClick={() => {
            setDecisionFilter(decisionFilter === "ERROR" ? "" : "ERROR");
            setOffset(0);
          }}
        />
      </section>

      <div className="tabs" role="tablist" aria-label="Tool decision views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "calls"}
          className={`tab-btn ${activeTab === "calls" ? "active" : ""}`}
          onClick={() => setActiveTab("calls")}
        >
          Intercepted Tool Calls
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "risk"}
          className={`tab-btn ${activeTab === "risk" ? "active" : ""}`}
          onClick={() => setActiveTab("risk")}
        >
          Contextual Risk Factors
        </button>
      </div>

      <div className="filter-bar">
        <SearchInput
          value={searchText}
          onChange={setSearchText}
          placeholder="Search tool, agent, or reason..."
          ariaLabel="Search tool decisions"
        />
        <select
          className="select"
          aria-label="Filter by enforcement decision"
          value={decisionFilter}
          onChange={(e) => {
            setDecisionFilter(e.target.value);
            setOffset(0);
            setRiskOffset(0);
          }}
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="BLOCK">BLOCK</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          <option value="ERROR">ERROR</option>
        </select>
        <input
          type="text"
          className="input"
          placeholder="Agent ID"
          aria-label="Agent ID filter"
          value={agentFilter}
          onChange={(e) => {
            setAgentFilter(e.target.value);
            setOffset(0);
          }}
        />
        <input
          type="text"
          className="input"
          placeholder="Tool Name"
          aria-label="Tool name filter"
          value={toolFilter}
          onChange={(e) => {
            setToolFilter(e.target.value);
            setOffset(0);
          }}
        />
        {activeTab === "risk" ? (
          <>
            <select
              className="select"
              aria-label="Filter by risk level"
              value={riskLevelFilter}
              onChange={(e) => {
                setRiskLevelFilter(e.target.value);
                setRiskOffset(0);
              }}
            >
              <option value="">All Levels</option>
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
            <input
              type="number"
              min={0}
              max={100}
              className="input"
              placeholder="Min Score"
              aria-label="Minimum risk score"
              value={minScore}
              onChange={(e) => {
                setMinScore(e.target.value);
                setRiskOffset(0);
              }}
              style={{ width: 110 }}
            />
          </>
        ) : (
          <select
            className="select"
            aria-label="Sort tool calls"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
          >
            <option value="timestamp">Sort: Timestamp</option>
            <option value="risk_score">Sort: Risk Score</option>
            <option value="decision">Sort: Decision</option>
            <option value="tool_name">Sort: Tool</option>
          </select>
        )}
        <select
          className="select"
          aria-label="Sort order"
          value={sortOrder}
          onChange={(e) => setSortOrder(e.target.value as SortOrder)}
        >
          <option value="desc">Descending</option>
          <option value="asc">Ascending</option>
        </select>
      </div>

      {activeTab === "calls" ? (
        <section className="card" aria-label="Tool call decisions table">
          {callsLoading && calls.length === 0 ? (
            <LoadingPanel message="Loading intercepted tool calls..." />
          ) : callsError ? (
            <ErrorPanel message={callsError} onRetry={() => void loadToolCalls()} />
          ) : filteredCalls.length === 0 ? (
            <EmptyPanel
              title="No matching tool calls"
              description="No intercepted tool calls matched your current decision or filter criteria."
            />
          ) : (
            <>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Decision</th>
                      <th>Tool</th>
                      <th>Agent</th>
                      <th>Risk</th>
                      <th>Reason</th>
                      <th>Duration</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCalls.map((call) => (
                      <tr
                        key={call.call_id}
                        className="clickable-row"
                        onClick={() => setSelectedCall(call)}
                      >
                        <td className="mono">{formatTimestamp(call.timestamp)}</td>
                        <td>
                          <Badge label={call.decision} />
                        </td>
                        <td className="mono">{call.tool_name}</td>
                        <td className="mono">{call.agent_id}</td>
                        <td>
                          <RiskScoreBar score={call.risk_score} level={call.risk_level} />
                        </td>
                        <td style={{ maxWidth: 320 }}>{call.decision_reason || "—"}</td>
                        <td className="mono">{formatDurationMs(call.execution_duration_ms)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                total={callsPage.total}
                limit={callsPage.limit}
                offset={callsPage.offset}
                hasMore={callsPage.has_more}
                onOffsetChange={setOffset}
                onLimitChange={(next) => {
                  setLimit(next);
                  setOffset(0);
                }}
              />
            </>
          )}
        </section>
      ) : (
        <section className="card" aria-label="Risk decisions table">
          {riskLoading && riskItems.length === 0 ? (
            <LoadingPanel message="Loading contextual risk assessments..." />
          ) : riskError ? (
            <ErrorPanel message={riskError} onRetry={() => void loadRiskDecisions()} />
          ) : riskItems.length === 0 ? (
            <EmptyPanel
              title="No risk assessments found"
              description="No contextual risk evaluations matched the selected criteria."
            />
          ) : (
            <>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Assessed At</th>
                      <th>Tool</th>
                      <th>Agent</th>
                      <th>Score</th>
                      <th>Level</th>
                      <th>Decision</th>
                      <th>Factors</th>
                    </tr>
                  </thead>
                  <tbody>
                    {riskItems.map((rk) => (
                      <tr
                        key={rk.id}
                        className="clickable-row"
                        onClick={() => setSelectedRisk(rk)}
                      >
                        <td className="mono">{formatTimestamp(rk.assessed_at)}</td>
                        <td className="mono">{rk.tool_name}</td>
                        <td className="mono">{rk.agent_id}</td>
                        <td>
                          <RiskScoreBar score={rk.risk_score} level={rk.risk_level} />
                        </td>
                        <td>
                          <Badge label={rk.risk_level} />
                        </td>
                        <td>
                          <Badge label={rk.decision} />
                        </td>
                        <td>{rk.contributing_factors.length} factor(s)</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                total={riskPage.total}
                limit={riskPage.limit}
                offset={riskPage.offset}
                hasMore={riskPage.has_more}
                onOffsetChange={setRiskOffset}
              />
            </>
          )}
        </section>
      )}

      <DetailDrawer
        open={Boolean(selectedCall)}
        title="Tool Call Decision Detail"
        subtitle={selectedCall?.call_id}
        onClose={() => setSelectedCall(null)}
      >
        {selectedCall ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Decision</div>
                <div className="kv-val">
                  <Badge label={selectedCall.decision} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Execution Status</div>
                <div className="kv-val">
                  <Badge label={selectedCall.execution_status} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Tool</div>
                <div className="kv-val mono">{selectedCall.tool_name}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Risk Score</div>
                <div className="kv-val">
                  <RiskScoreBar score={selectedCall.risk_score} level={selectedCall.risk_level} />
                </div>
              </div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Decision Reason</div>
              <div className="code-block">{selectedCall.decision_reason || "—"}</div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Sanitized Arguments</div>
              <pre className="code-block">{prettyJson(selectedCall.arguments)}</pre>
            </div>
          </>
        ) : null}
      </DetailDrawer>

      <DetailDrawer
        open={Boolean(selectedRisk)}
        title="Contextual Risk Assessment"
        subtitle={selectedRisk?.call_id}
        onClose={() => setSelectedRisk(null)}
      >
        {selectedRisk ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Score</div>
                <div className="kv-val">
                  <RiskScoreBar score={selectedRisk.risk_score} level={selectedRisk.risk_level} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Decision</div>
                <div className="kv-val">
                  <Badge label={selectedRisk.decision} />
                </div>
              </div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Explanation</div>
              <div className="code-block">{selectedRisk.explanation}</div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 8 }}>Contributing Factors</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {selectedRisk.contributing_factors.map((f, idx) => (
                  <div key={idx} className="kv-item">
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong>{f.title || f.name || f.category || "Factor"}</strong>
                      {f.score_delta !== undefined ? (
                        <Badge label={`+${f.score_delta}`} tone="orange" />
                      ) : null}
                    </div>
                    {f.description ? (
                      <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                        {f.description}
                      </div>
                    ) : null}
                    {f.evidence ? (
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
                        Evidence: {f.evidence}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>
          </>
        ) : null}
      </DetailDrawer>
    </>
  );
};

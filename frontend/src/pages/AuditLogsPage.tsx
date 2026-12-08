import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type {
  AgentActivityItem,
  IntentVerificationLogItem,
  PaginationMetadata,
  ResponseSecurityLogItem,
  SensitiveDataLogItem,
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
import { formatTimestamp, prettyJson } from "../utils/format";

type AuditTab = "interceptor" | "intent" | "sensitive" | "response";

export const AuditLogsPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
}> = ({ startTime, endTime, refreshTick }) => {
  const [tab, setTab] = useState<AuditTab>("interceptor");
  const [searchText, setSearchText] = useState("");
  const [agentId, setAgentId] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [toolName, setToolName] = useState("");
  const [decision, setDecision] = useState("");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);

  const [interceptorLogs, setInterceptorLogs] = useState<AgentActivityItem[]>([]);
  const [pagination, setPagination] = useState<PaginationMetadata>({
    total: 0,
    limit: 25,
    offset: 0,
    has_more: false,
  });
  const [intentLogs, setIntentLogs] = useState<IntentVerificationLogItem[]>([]);
  const [sensitiveLogs, setSensitiveLogs] = useState<SensitiveDataLogItem[]>([]);
  const [responseLogs, setResponseLogs] = useState<ResponseSecurityLogItem[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedRecord, setSelectedRecord] = useState<unknown>(null);

  const loadLogs = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        if (tab === "interceptor") {
          const resp = await api.getActivity(
            {
              agent_id: agentId.trim() || undefined,
              session_id: sessionId.trim() || undefined,
              tool_name: toolName.trim() || undefined,
              decision: decision || undefined,
              start_time: startTime,
              end_time: endTime,
              sort_by: "timestamp",
              sort_order: sortOrder,
              limit,
              offset,
            },
            signal
          );
          setInterceptorLogs(resp.items);
          setPagination(resp.pagination);
        } else if (tab === "intent") {
          const resp = await api.getIntentLogs(
            { session_id: sessionId.trim() || undefined, limit: 100 },
            signal
          );
          setIntentLogs(resp.logs);
        } else if (tab === "sensitive") {
          const resp = await api.getSensitiveLogs(
            {
              session_id: sessionId.trim() || undefined,
              tool_name: toolName.trim() || undefined,
              limit: 100,
            },
            signal
          );
          setSensitiveLogs(resp);
        } else {
          const resp = await api.getResponseLogs(
            {
              session_id: sessionId.trim() || undefined,
              tool_name: toolName.trim() || undefined,
              limit: 100,
            },
            signal
          );
          setResponseLogs(resp);
        }
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load audit logs.");
      } finally {
        setLoading(false);
      }
    },
    [tab, agentId, sessionId, toolName, decision, startTime, endTime, sortOrder, limit, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadLogs(controller.signal);
    return () => controller.abort();
  }, [loadLogs, refreshTick]);

  const filteredInterceptor = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return interceptorLogs;
    return interceptorLogs.filter(
      (r) =>
        r.call_id.toLowerCase().includes(q) ||
        r.agent_id.toLowerCase().includes(q) ||
        r.tool_name.toLowerCase().includes(q) ||
        r.session_id.toLowerCase().includes(q) ||
        (r.decision_reason || "").toLowerCase().includes(q)
    );
  }, [interceptorLogs, searchText]);

  const filteredIntent = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return intentLogs;
    return intentLogs.filter(
      (r) =>
        r.agent_id.toLowerCase().includes(q) ||
        r.tool_name.toLowerCase().includes(q) ||
        r.reason.toLowerCase().includes(q)
    );
  }, [intentLogs, searchText]);

  const filteredSensitive = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return sensitiveLogs;
    return sensitiveLogs.filter(
      (r) =>
        r.agent_id.toLowerCase().includes(q) ||
        r.tool_name.toLowerCase().includes(q) ||
        r.data_type.toLowerCase().includes(q) ||
        r.masked_value.toLowerCase().includes(q)
    );
  }, [sensitiveLogs, searchText]);

  const filteredResponse = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return responseLogs;
    return responseLogs.filter(
      (r) =>
        r.agent_id.toLowerCase().includes(q) ||
        r.tool_name.toLowerCase().includes(q) ||
        r.explanation.toLowerCase().includes(q)
    );
  }, [responseLogs, searchText]);

  return (
    <>
      <div className="tabs" role="tablist" aria-label="Audit log categories">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "interceptor"}
          className={`tab-btn ${tab === "interceptor" ? "active" : ""}`}
          onClick={() => setTab("interceptor")}
        >
          Interceptor Audit Trail
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "intent"}
          className={`tab-btn ${tab === "intent" ? "active" : ""}`}
          onClick={() => setTab("intent")}
        >
          Intent Verification Logs
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "sensitive"}
          className={`tab-btn ${tab === "sensitive" ? "active" : ""}`}
          onClick={() => setTab("sensitive")}
        >
          Sensitive Data Logs (Masked)
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "response"}
          className={`tab-btn ${tab === "response" ? "active" : ""}`}
          onClick={() => setTab("response")}
        >
          Tool Response Logs
        </button>
      </div>

      <div className="filter-bar">
        <SearchInput
          value={searchText}
          onChange={setSearchText}
          placeholder="Search call ID, agent, tool, or explanation..."
          ariaLabel="Search audit logs"
        />
        {tab === "interceptor" ? (
          <input
            type="text"
            className="input"
            placeholder="Agent ID"
            aria-label="Agent ID"
            value={agentId}
            onChange={(e) => {
              setAgentId(e.target.value);
              setOffset(0);
            }}
          />
        ) : null}
        <input
          type="text"
          className="input"
          placeholder="Session ID"
          aria-label="Session ID"
          value={sessionId}
          onChange={(e) => {
            setSessionId(e.target.value);
            setOffset(0);
          }}
        />
        {tab !== "intent" ? (
          <input
            type="text"
            className="input"
            placeholder="Tool Name"
            aria-label="Tool Name"
            value={toolName}
            onChange={(e) => {
              setToolName(e.target.value);
              setOffset(0);
            }}
          />
        ) : null}
        {tab === "interceptor" ? (
          <>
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
              aria-label="Sort direction"
              value={sortOrder}
              onChange={(e) => setSortOrder(e.target.value as SortOrder)}
            >
              <option value="desc">Newest First</option>
              <option value="asc">Oldest First</option>
            </select>
          </>
        ) : null}
      </div>

      <section className="card" aria-label="Audit records table">
        {loading ? (
          <LoadingPanel message="Loading sanitized audit records..." />
        ) : error ? (
          <ErrorPanel message={error} onRetry={() => void loadLogs()} />
        ) : tab === "interceptor" ? (
          filteredInterceptor.length === 0 ? (
            <EmptyPanel
              title="No interceptor audit logs"
              description="No tool interception audit entries matched your search and filters."
            />
          ) : (
            <>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Call ID</th>
                      <th>Agent</th>
                      <th>Tool</th>
                      <th>Decision</th>
                      <th>Execution</th>
                      <th>Risk</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredInterceptor.map((row) => (
                      <tr
                        key={row.call_id}
                        className="clickable-row"
                        onClick={() => setSelectedRecord(row)}
                      >
                        <td className="mono">{formatTimestamp(row.timestamp)}</td>
                        <td className="mono">{row.call_id}</td>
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
                        <td style={{ maxWidth: 260 }}>{row.decision_reason || "—"}</td>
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
          )
        ) : tab === "intent" ? (
          filteredIntent.length === 0 ? (
            <EmptyPanel
              title="No intent verification logs"
              description="No intent-to-action verification logs matched your filters."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Agent</th>
                    <th>Tool</th>
                    <th>Decision</th>
                    <th>Violation</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredIntent.map((row) => (
                    <tr
                      key={row.id}
                      className="clickable-row"
                      onClick={() => setSelectedRecord(row)}
                    >
                      <td className="mono">{formatTimestamp(row.timestamp)}</td>
                      <td className="mono">{row.agent_id}</td>
                      <td className="mono">{row.tool_name}</td>
                      <td>
                        <Badge label={row.decision} />
                      </td>
                      <td className="mono">{row.violation_type || "—"}</td>
                      <td style={{ maxWidth: 320 }}>{row.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : tab === "sensitive" ? (
          filteredSensitive.length === 0 ? (
            <EmptyPanel
              title="No sensitive data exposure logs"
              description="No masked sensitive data detections matched your filters."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Severity</th>
                    <th>Data Type</th>
                    <th>Masked Value</th>
                    <th>Location</th>
                    <th>Tool</th>
                    <th>Agent</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSensitive.map((row) => (
                    <tr
                      key={row.id}
                      className="clickable-row"
                      onClick={() => setSelectedRecord(row)}
                    >
                      <td className="mono">{formatTimestamp(row.timestamp)}</td>
                      <td>
                        <Badge label={row.severity.toUpperCase()} />
                      </td>
                      <td className="mono">{row.data_type}</td>
                      <td className="mono">{row.masked_value}</td>
                      <td className="mono">{row.location}</td>
                      <td className="mono">{row.tool_name}</td>
                      <td className="mono">{row.agent_id}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : filteredResponse.length === 0 ? (
          <EmptyPanel
            title="No tool response inspection logs"
            description="No indirect injection or response sanitization logs matched your filters."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Action</th>
                  <th>Severity</th>
                  <th>Findings</th>
                  <th>Tool</th>
                  <th>Agent</th>
                  <th>Explanation</th>
                </tr>
              </thead>
              <tbody>
                {filteredResponse.map((row) => (
                  <tr
                    key={row.id}
                    className="clickable-row"
                    onClick={() => setSelectedRecord(row)}
                  >
                    <td className="mono">{formatTimestamp(row.timestamp)}</td>
                    <td>
                      <Badge label={row.action.toUpperCase()} />
                    </td>
                    <td>
                      <Badge label={row.overall_severity.toUpperCase()} />
                    </td>
                    <td>{row.findings_count}</td>
                    <td className="mono">{row.tool_name}</td>
                    <td className="mono">{row.agent_id}</td>
                    <td style={{ maxWidth: 320 }}>{row.explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <DetailDrawer
        open={Boolean(selectedRecord)}
        title="Audit Log Record"
        onClose={() => setSelectedRecord(null)}
      >
        {selectedRecord ? (
          <pre className="code-block">{prettyJson(selectedRecord)}</pre>
        ) : null}
      </DetailDrawer>
    </>
  );
};

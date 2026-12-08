import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type { PaginationMetadata, SecurityEventItem, SortOrder } from "../types/api";
import {
  Badge,
  DetailDrawer,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  PaginationBar,
  SearchInput,
} from "../components/ui";
import { formatTimestamp, prettyJson } from "../utils/format";

export const SecurityEventsPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
}> = ({ startTime, endTime, refreshTick }) => {
  const [items, setItems] = useState<SecurityEventItem[]>([]);
  const [pagination, setPagination] = useState<PaginationMetadata>({
    total: 0,
    limit: 25,
    offset: 0,
    has_more: false,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [searchText, setSearchText] = useState("");
  const [source, setSource] = useState("");
  const [severity, setSeverity] = useState("");
  const [threatOnly, setThreatOnly] = useState(false);
  const [sortBy, setSortBy] = useState("timestamp");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);

  const [selectedEvent, setSelectedEvent] = useState<SecurityEventItem | null>(null);

  const loadEvents = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const resp = await api.getSecurityEvents(
          {
            source: source || undefined,
            severity: severity || undefined,
            threat_only: threatOnly,
            start_time: startTime,
            end_time: endTime,
            sort_by: sortBy,
            sort_order: sortOrder,
            limit,
            offset,
          },
          signal
        );
        setItems(resp.items);
        setPagination(resp.pagination);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load security events.");
      } finally {
        setLoading(false);
      }
    },
    [source, severity, threatOnly, startTime, endTime, sortBy, sortOrder, limit, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadEvents(controller.signal);
    return () => controller.abort();
  }, [loadEvents, refreshTick]);

  const filteredItems = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (ev) =>
        ev.summary.toLowerCase().includes(q) ||
        ev.event_type.toLowerCase().includes(q) ||
        ev.agent_id.toLowerCase().includes(q) ||
        (ev.tool_name || "").toLowerCase().includes(q) ||
        ev.source.toLowerCase().includes(q)
    );
  }, [items, searchText]);

  return (
    <>
      <div className="filter-bar" role="region" aria-label="Security event filters">
        <SearchInput
          value={searchText}
          onChange={setSearchText}
          placeholder="Search event summary, type, agent, or tool..."
          ariaLabel="Search security events"
        />
        <select
          className="select"
          aria-label="Filter by source"
          value={source}
          onChange={(e) => {
            setSource(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All Sources</option>
          <option value="prompt_injection">Prompt Injection</option>
          <option value="sensitive_data">Sensitive Data</option>
          <option value="response_inspection">Response Inspection</option>
          <option value="intent_verification">Intent Verification</option>
          <option value="revalidation">Revalidation</option>
        </select>
        <select
          className="select"
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13 }}>
          <input
            type="checkbox"
            checked={threatOnly}
            onChange={(e) => {
              setThreatOnly(e.target.checked);
              setOffset(0);
            }}
          />
          Confirmed Threats Only
        </label>
        <select
          className="select"
          aria-label="Sort events by"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
        >
          <option value="timestamp">Sort: Timestamp</option>
          <option value="severity">Sort: Severity</option>
          <option value="source">Sort: Source</option>
        </select>
        <select
          className="select"
          aria-label="Sort direction"
          value={sortOrder}
          onChange={(e) => setSortOrder(e.target.value as SortOrder)}
        >
          <option value="desc">Descending</option>
          <option value="asc">Ascending</option>
        </select>
      </div>

      <section className="card" aria-label="Security events list">
        {loading && items.length === 0 ? (
          <LoadingPanel message="Loading security events and threat feed..." />
        ) : error ? (
          <ErrorPanel message={error} onRetry={() => void loadEvents()} />
        ) : filteredItems.length === 0 ? (
          <EmptyPanel
            title="No security events found"
            description="No alerts or threat findings match the selected filters and time range."
          />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Severity</th>
                    <th>Source</th>
                    <th>Event Type</th>
                    <th>Agent</th>
                    <th>Tool</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredItems.map((ev) => (
                    <tr
                      key={ev.id}
                      className="clickable-row"
                      onClick={() => setSelectedEvent(ev)}
                    >
                      <td className="mono">{formatTimestamp(ev.timestamp)}</td>
                      <td>
                        <Badge label={ev.severity} />
                      </td>
                      <td className="mono">{ev.source}</td>
                      <td>
                        <Badge
                          label={ev.event_type}
                          tone={ev.is_threat ? "danger" : "warning"}
                        />
                      </td>
                      <td className="mono">{ev.agent_id}</td>
                      <td className="mono">{ev.tool_name || "—"}</td>
                      <td style={{ maxWidth: 340 }}>{ev.summary}</td>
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
        open={Boolean(selectedEvent)}
        title="Security Event Inspection"
        subtitle={selectedEvent?.id}
        onClose={() => setSelectedEvent(null)}
      >
        {selectedEvent ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Severity</div>
                <div className="kv-val">
                  <Badge label={selectedEvent.severity} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Source</div>
                <div className="kv-val mono">{selectedEvent.source}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Event Type</div>
                <div className="kv-val mono">{selectedEvent.event_type}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Confirmed Threat</div>
                <div className="kv-val">
                  <Badge
                    label={selectedEvent.is_threat ? "YES" : "ADVISORY"}
                    tone={selectedEvent.is_threat ? "danger" : "warning"}
                  />
                </div>
              </div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Sanitized Summary</div>
              <div className="code-block">{selectedEvent.summary}</div>
            </div>
            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>Sanitized Details</div>
              <pre className="code-block">{prettyJson(selectedEvent.details)}</pre>
            </div>
          </>
        ) : null}
      </DetailDrawer>
    </>
  );
};

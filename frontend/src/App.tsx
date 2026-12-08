import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api, getStoredApiKey, setStoredApiKey } from "./api/client";
import { Layout, NAV_ITEMS, type NavPageId } from "./components/Layout";
import { OverviewPage } from "./pages/OverviewPage";
import { AgentActivityPage } from "./pages/AgentActivityPage";
import { SecurityEventsPage } from "./pages/SecurityEventsPage";
import { ToolCallsPage } from "./pages/ToolCallsPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { BehavioralDnaPage } from "./pages/BehavioralDnaPage";
import { AssessmentsPage } from "./pages/AssessmentsPage";
import { AuditLogsPage } from "./pages/AuditLogsPage";
import type { HealthResponse } from "./types/api";
import { resolveTimeWindow, type TimeRangeState } from "./utils/format";

function getInitialPage(): NavPageId {
  const raw = window.location.hash.replace(/^#\/?/, "").trim();
  if (NAV_ITEMS.some((n) => n.id === raw)) {
    return raw as NavPageId;
  }
  return "overview";
}

export const App: React.FC<{ initialPage?: NavPageId }> = ({ initialPage }) => {
  const [activePage, setActivePage] = useState<NavPageId>(initialPage || getInitialPage);
  const [timeRange, setTimeRange] = useState<TimeRangeState>({
    preset: "all",
    customStart: "",
    customEnd: "",
  });
  const [refreshTick, setRefreshTick] = useState(0);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState(0);
  const [apiKeySet, setApiKeySet] = useState(() => Boolean(getStoredApiKey()));

  const resolvedWindow = useMemo(() => resolveTimeWindow(timeRange), [timeRange]);

  const loadShellTelemetry = useCallback(async (signal?: AbortSignal) => {
    setIsRefreshing(true);
    try {
      const [h, sum] = await Promise.all([
        api.getHealth(signal),
        api.getSummary({}, signal).catch(() => null),
      ]);
      setHealth(h);
      setHealthError(null);
      setPendingApprovalsCount(
        sum ? sum.approvals.pending : h.pending_approvals_count
      );
      setLastUpdated(new Date());
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      setHealthError(err instanceof Error ? err.message : "Gateway unreachable");
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadShellTelemetry(controller.signal);
    return () => controller.abort();
  }, [loadShellTelemetry, refreshTick]);

  useEffect(() => {
    const onHashChange = () => {
      setActivePage(getInitialPage());
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const handleSelectPage = (page: NavPageId) => {
    setActivePage(page);
    if (window.location.hash !== `#${page}`) {
      window.history.replaceState(null, "", `#${page}`);
    }
  };

  const triggerRefresh = useCallback(() => {
    setRefreshTick((t) => t + 1);
  }, []);

  const handleSaveApiKey = (key: string) => {
    setStoredApiKey(key);
    setApiKeySet(Boolean(key.trim()));
    triggerRefresh();
  };

  const startTime = resolvedWindow.validationError ? undefined : resolvedWindow.start_time;
  const endTime = resolvedWindow.validationError ? undefined : resolvedWindow.end_time;

  return (
    <Layout
      activePage={activePage}
      onSelectPage={handleSelectPage}
      pendingApprovalsCount={pendingApprovalsCount}
      health={health}
      healthError={healthError}
      timeRange={timeRange}
      onTimeRangeChange={setTimeRange}
      timeRangeError={resolvedWindow.validationError}
      onRefresh={triggerRefresh}
      isRefreshing={isRefreshing}
      lastUpdated={lastUpdated}
      apiKeySet={apiKeySet}
      onSaveApiKey={handleSaveApiKey}
    >
      {activePage === "overview" ? (
        <OverviewPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
          health={health}
          onNavigate={handleSelectPage}
        />
      ) : null}
      {activePage === "activity" ? (
        <AgentActivityPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
        />
      ) : null}
      {activePage === "events" ? (
        <SecurityEventsPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
        />
      ) : null}
      {activePage === "tool-calls" ? (
        <ToolCallsPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
        />
      ) : null}
      {activePage === "approvals" ? (
        <ApprovalsPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
          onQueueChanged={triggerRefresh}
        />
      ) : null}
      {activePage === "behavioral" ? (
        <BehavioralDnaPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
        />
      ) : null}
      {activePage === "assessments" ? (
        <AssessmentsPage refreshTick={refreshTick} />
      ) : null}
      {activePage === "audit-logs" ? (
        <AuditLogsPage
          startTime={startTime}
          endTime={endTime}
          refreshTick={refreshTick}
        />
      ) : null}
    </Layout>
  );
};

export default App;

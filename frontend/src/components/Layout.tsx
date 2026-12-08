import React, { useState } from "react";
import {
  Activity,
  AlertOctagon,
  CheckSquare,
  Dna,
  FileSearch,
  KeyRound,
  LayoutDashboard,
  Menu,
  RefreshCw,
  ScrollText,
  Shield,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type { HealthResponse } from "../types/api";
import type { TimeRangePreset, TimeRangeState } from "../utils/format";
import { ConfirmModal } from "./ui";

export type NavPageId =
  | "overview"
  | "activity"
  | "events"
  | "tool-calls"
  | "approvals"
  | "behavioral"
  | "assessments"
  | "audit-logs";

export interface NavItemConfig {
  id: NavPageId;
  label: string;
  subtitle: string;
  icon: React.ReactNode;
}

export const NAV_ITEMS: NavItemConfig[] = [
  {
    id: "overview",
    label: "Overview",
    subtitle: "Execution metrics, threat counts, and risk posture",
    icon: <LayoutDashboard size={17} />,
  },
  {
    id: "activity",
    label: "Agent Activity",
    subtitle: "Monitored agents and sanitized execution history",
    icon: <Activity size={17} />,
  },
  {
    id: "events",
    label: "Security Events",
    subtitle: "Unified threat alerts across all detection layers",
    icon: <ShieldAlert size={17} />,
  },
  {
    id: "tool-calls",
    label: "Tool Decisions",
    subtitle: "ALLOW, BLOCK, and REQUIRE_APPROVAL enforcement & risk factors",
    icon: <Wrench size={17} />,
  },
  {
    id: "approvals",
    label: "Approval Queue",
    subtitle: "Human-in-the-loop review, revalidation, and execution",
    icon: <CheckSquare size={17} />,
  },
  {
    id: "behavioral",
    label: "Behavioral DNA",
    subtitle: "IsolationForest profiles, baselines, and anomaly inspection",
    icon: <Dna size={17} />,
  },
  {
    id: "assessments",
    label: "Assessments",
    subtitle: "Automated defensive security suite reports and findings",
    icon: <FileSearch size={17} />,
  },
  {
    id: "audit-logs",
    label: "Audit Logs",
    subtitle: "Immutable sanitized interceptor and subsystem audit trails",
    icon: <ScrollText size={17} />,
  },
];

export const Layout: React.FC<{
  activePage: NavPageId;
  onSelectPage: (id: NavPageId) => void;
  pendingApprovalsCount: number;
  health: HealthResponse | null;
  healthError: string | null;
  timeRange: TimeRangeState;
  onTimeRangeChange: (next: TimeRangeState) => void;
  timeRangeError?: string;
  onRefresh: () => void;
  isRefreshing: boolean;
  lastUpdated: Date | null;
  apiKeySet: boolean;
  onSaveApiKey: (key: string) => void;
  children: React.ReactNode;
}> = ({
  activePage,
  onSelectPage,
  pendingApprovalsCount,
  health,
  healthError,
  timeRange,
  onTimeRangeChange,
  timeRangeError,
  onRefresh,
  isRefreshing,
  lastUpdated,
  apiKeySet,
  onSaveApiKey,
  children,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [keyDraft, setKeyDraft] = useState("");

  const currentNav = NAV_ITEMS.find((n) => n.id === activePage) || NAV_ITEMS[0];

  const handleNavClick = (id: NavPageId) => {
    onSelectPage(id);
    setMobileOpen(false);
  };

  return (
    <div className="app-shell">
      <div
        className={`mobile-backdrop ${mobileOpen ? "open" : ""}`}
        onClick={() => setMobileOpen(false)}
        aria-hidden="true"
      />

      <aside className={`sidebar ${mobileOpen ? "open" : ""}`} aria-label="Dashboard navigation">
        <div className="sidebar-brand">
          <div className="brand-icon" aria-hidden="true">
            <Shield size={19} />
          </div>
          <div>
            <div className="brand-title">AgentGuard</div>
            <div className="brand-subtitle">Security Operations Console</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Primary">
          {NAV_ITEMS.map((item) => {
            const isActive = item.id === activePage;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${isActive ? "active" : ""}`}
                aria-current={isActive ? "page" : undefined}
                onClick={() => handleNavClick(item.id)}
              >
                <span className="nav-item-left">
                  {item.icon}
                  <span>{item.label}</span>
                </span>
                {item.id === "approvals" && pendingApprovalsCount > 0 ? (
                  <span className="nav-count" aria-label={`${pendingApprovalsCount} pending approvals`}>
                    {pendingApprovalsCount}
                  </span>
                ) : null}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="health-pill">
            <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span
                className={`dot ${health && !healthError ? "dot-success" : "dot-danger"}`}
                aria-hidden="true"
              />
              <span>{health && !healthError ? "Gateway Healthy" : "Gateway Unreachable"}</span>
            </span>
            <span className="mono" style={{ color: "var(--text-secondary)" }}>
              {health ? health.llm_mode.toUpperCase() : "ERR"}
            </span>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            style={{ width: "100%", justifyContent: "space-between" }}
            onClick={() => {
              setKeyDraft("");
              setKeyModalOpen(true);
            }}
          >
            <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <KeyRound size={14} />
              Monitoring API Key
            </span>
            <span className="mono" style={{ color: apiKeySet ? "var(--success)" : "var(--text-muted)" }}>
              {apiKeySet ? "SET" : "NONE"}
            </span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setMobileOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              aria-expanded={mobileOpen}
            >
              <Menu size={18} />
            </button>
            <div>
              <h1 className="page-title">{currentNav.label}</h1>
              <p className="page-subtitle">{currentNav.subtitle}</p>
            </div>
          </div>

          <div className="topbar-controls">
            <label htmlFor="global-time-range" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Window:
            </label>
            <select
              id="global-time-range"
              aria-label="Time range"
              className="select"
              value={timeRange.preset}
              onChange={(e) =>
                onTimeRangeChange({
                  ...timeRange,
                  preset: e.target.value as TimeRangePreset,
                })
              }
            >
              <option value="all">All Time</option>
              <option value="1h">Last 1 Hour</option>
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="custom">Custom UTC/Local</option>
            </select>

            {timeRange.preset === "custom" ? (
              <>
                <input
                  type="datetime-local"
                  className="input"
                  aria-label="Custom start time"
                  value={timeRange.customStart}
                  onChange={(e) =>
                    onTimeRangeChange({ ...timeRange, customStart: e.target.value })
                  }
                />
                <input
                  type="datetime-local"
                  className="input"
                  aria-label="Custom end time"
                  value={timeRange.customEnd}
                  onChange={(e) =>
                    onTimeRangeChange({ ...timeRange, customEnd: e.target.value })
                  }
                />
              </>
            ) : null}

            <button
              type="button"
              className="btn"
              onClick={onRefresh}
              disabled={isRefreshing}
              aria-label="Refresh dashboard data"
            >
              <RefreshCw size={14} className={isRefreshing ? "spin" : ""} />
              <span>{isRefreshing ? "Refreshing..." : "Refresh"}</span>
            </button>

            {lastUpdated ? (
              <span className="mono" style={{ color: "var(--text-muted)" }}>
                Synced {lastUpdated.toLocaleTimeString()}
              </span>
            ) : null}
          </div>
        </header>

        <main className="content-body">
          {timeRangeError ? (
            <div className="alert-banner danger" role="alert">
              <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <AlertOctagon size={16} />
                <span>{timeRangeError}</span>
              </span>
            </div>
          ) : null}
          {children}
        </main>
      </div>

      <ConfirmModal
        open={keyModalOpen}
        title="Configure Monitoring API Key"
        onClose={() => setKeyModalOpen(false)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              onClick={() => {
                onSaveApiKey("");
                setKeyModalOpen(false);
              }}
            >
              Clear Key
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                onSaveApiKey(keyDraft);
                setKeyModalOpen(false);
              }}
            >
              Save to Session
            </button>
          </>
        }
      >
        <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 13 }}>
          If <code>MONITORING_API_KEY</code> is enabled on the AgentGuard backend, enter it here.
          It is stored only in browser <code>sessionStorage</code> for <code>X-API-Key</code> headers
          and never persisted to disk.
        </p>
        <input
          type="password"
          className="input"
          aria-label="Monitoring API Key"
          placeholder="Enter monitoring API key..."
          value={keyDraft}
          onChange={(e) => setKeyDraft(e.target.value)}
        />
      </ConfirmModal>
    </div>
  );
};

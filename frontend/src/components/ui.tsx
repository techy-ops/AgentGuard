import React, { useEffect } from "react";
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Inbox,
  Loader2,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import { getToneForValue, type BadgeTone } from "../utils/format";

export const Badge: React.FC<{
  label: string;
  tone?: BadgeTone;
}> = ({ label, tone }) => {
  const resolved = tone || getToneForValue(label);
  return <span className={`badge badge-${resolved}`}>{label}</span>;
};

export const RiskScoreBar: React.FC<{
  score: number | null | undefined;
  level?: string | null;
}> = ({ score, level }) => {
  if (score === null || score === undefined) {
    return <span style={{ color: "var(--text-muted)" }}>—</span>;
  }
  const clamped = Math.max(0, Math.min(100, score));
  const color =
    clamped >= 85
      ? "var(--danger)"
      : clamped >= 60
        ? "var(--orange)"
        : clamped >= 30
          ? "var(--warning)"
          : "var(--success)";
  return (
    <div className="risk-meter" title={level ? `${level} (${clamped}/100)` : `${clamped}/100`}>
      <div className="risk-track" aria-hidden="true">
        <div className="risk-fill" style={{ width: `${clamped}%`, backgroundColor: color }} />
      </div>
      <span className="mono" style={{ minWidth: 28, textAlign: "right" }}>
        {clamped}
      </span>
    </div>
  );
};

export const StatCard: React.FC<{
  label: string;
  value: string | number;
  subtext?: string;
  icon?: React.ReactNode;
  accentColor?: string;
  onClick?: () => void;
}> = ({ label, value, subtext, icon, accentColor, onClick }) => {
  const content = (
    <>
      <div className="kpi-top">
        <span>{label}</span>
        {icon}
      </div>
      <div className="kpi-value" style={accentColor ? { color: accentColor } : undefined}>
        {value}
      </div>
      {subtext ? <div className="kpi-sub">{subtext}</div> : null}
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        className="kpi-card clickable"
        onClick={onClick}
        style={{ textAlign: "left" }}
      >
        {content}
      </button>
    );
  }
  return <div className="kpi-card">{content}</div>;
};

export const LoadingPanel: React.FC<{ message?: string }> = ({
  message = "Loading security telemetry...",
}) => (
  <div className="state-panel" role="status" aria-live="polite">
    <Loader2 size={24} className="spin" style={{ color: "var(--accent)" }} />
    <div>{message}</div>
  </div>
);

export const EmptyPanel: React.FC<{ title: string; description: string }> = ({
  title,
  description,
}) => (
  <div className="state-panel">
    <Inbox size={28} style={{ color: "var(--text-muted)" }} />
    <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>{title}</div>
    <div style={{ maxWidth: 420, fontSize: 13 }}>{description}</div>
  </div>
);

export const ErrorPanel: React.FC<{
  message: string;
  onRetry?: () => void;
}> = ({ message, onRetry }) => (
  <div className="state-panel error" role="alert">
    <AlertTriangle size={24} style={{ color: "var(--danger)" }} />
    <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>
      Failed to load data
    </div>
    <div style={{ maxWidth: 480, fontSize: 13, color: "#fecaca" }}>{message}</div>
    {onRetry ? (
      <button type="button" className="btn btn-sm" onClick={onRetry}>
        <RefreshCw size={14} /> Retry
      </button>
    ) : null}
  </div>
);

export const SearchInput: React.FC<{
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
}> = ({ value, onChange, placeholder = "Search...", ariaLabel = "Search" }) => (
  <div className="search-box">
    <Search size={15} />
    <input
      type="search"
      className="input"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      aria-label={ariaLabel}
    />
  </div>
);

export const PaginationBar: React.FC<{
  total: number;
  limit: number;
  offset: number;
  hasMore: boolean;
  onOffsetChange: (nextOffset: number) => void;
  onLimitChange?: (nextLimit: number) => void;
}> = ({ total, limit, offset, hasMore, onOffsetChange, onLimitChange }) => {
  const start = total === 0 ? 0 : offset + 1;
  const end = Math.min(total, offset + limit);

  return (
    <div className="pagination-bar">
      <div>
        Showing <strong>{start}</strong>–<strong>{end}</strong> of <strong>{total}</strong> records
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        {onLimitChange ? (
          <select
            className="select"
            aria-label="Rows per page"
            value={limit}
            onChange={(e) => onLimitChange(Number(e.target.value))}
          >
            <option value={15}>15 / page</option>
            <option value={25}>25 / page</option>
            <option value={50}>50 / page</option>
            <option value={100}>100 / page</option>
          </select>
        ) : null}
        <button
          type="button"
          className="btn btn-sm"
          disabled={offset === 0}
          onClick={() => onOffsetChange(Math.max(0, offset - limit))}
          aria-label="Previous page"
        >
          <ChevronLeft size={14} /> Prev
        </button>
        <button
          type="button"
          className="btn btn-sm"
          disabled={!hasMore}
          onClick={() => onOffsetChange(offset + limit)}
          aria-label="Next page"
        >
          Next <ChevronRight size={14} />
        </button>
      </div>
    </div>
  );
};

export const DetailDrawer: React.FC<{
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}> = ({ open, title, subtitle, onClose, footer, children }) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div className="dialog-header">
          <div>
            <h2 style={{ margin: 0, fontSize: 16 }}>{title}</h2>
            {subtitle ? (
              <div className="mono" style={{ color: "var(--text-secondary)", marginTop: 2 }}>
                {subtitle}
              </div>
            ) : null}
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onClose}
            aria-label="Close details"
          >
            <X size={16} />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {footer ? <div className="dialog-footer">{footer}</div> : null}
      </div>
    </div>
  );
};

export const ConfirmModal: React.FC<{
  open: boolean;
  title: string;
  onClose: () => void;
  footer: React.ReactNode;
  children: React.ReactNode;
}> = ({ open, title, onClose, footer, children }) => {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="backdrop center"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <div className="dialog-header">
          <h2 style={{ margin: 0, fontSize: 16 }}>{title}</h2>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onClose}
            aria-label="Close modal"
          >
            <X size={16} />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        <div className="dialog-footer">{footer}</div>
      </div>
    </div>
  );
};

export const RiskDistributionChart: React.FC<{
  low: number;
  medium: number;
  high: number;
  critical: number;
}> = ({ low, medium, high, critical }) => {
  const total = low + medium + high + critical;
  const buckets = [
    { key: "LOW", count: low, color: "var(--success)" },
    { key: "MEDIUM", count: medium, color: "var(--warning)" },
    { key: "HIGH", count: high, color: "var(--orange)" },
    { key: "CRITICAL", count: critical, color: "var(--danger)" },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div
        role="img"
        aria-label={`Risk distribution: ${low} low, ${medium} medium, ${high} high, ${critical} critical`}
        style={{
          height: 14,
          borderRadius: 999,
          overflow: "hidden",
          display: "flex",
          background: "rgba(148, 163, 184, 0.14)",
        }}
      >
        {total > 0 &&
          buckets.map((b) =>
            b.count > 0 ? (
              <div
                key={b.key}
                style={{
                  width: `${(b.count / total) * 100}%`,
                  backgroundColor: b.color,
                }}
                title={`${b.key}: ${b.count}`}
              />
            ) : null
          )}
      </div>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
          gap: 8,
        }}
      >
        {buckets.map((b) => (
          <div key={b.key} className="kv-item">
            <div className="kv-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <span
                className="dot"
                style={{ backgroundColor: b.color, width: 7, height: 7 }}
              />
              {b.key}
            </div>
            <div className="kv-val" style={{ fontSize: 18 }}>
              {b.count}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export type TimeRangePreset = "all" | "1h" | "24h" | "7d" | "custom";

export interface TimeRangeState {
  preset: TimeRangePreset;
  customStart: string;
  customEnd: string;
}

export function resolveTimeWindow(range: TimeRangeState): {
  start_time?: string;
  end_time?: string;
  validationError?: string;
} {
  if (range.preset === "all") {
    return {};
  }
  const now = new Date();
  if (range.preset === "1h") {
    return {
      start_time: new Date(now.getTime() - 60 * 60 * 1000).toISOString(),
      end_time: now.toISOString(),
    };
  }
  if (range.preset === "24h") {
    return {
      start_time: new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString(),
      end_time: now.toISOString(),
    };
  }
  if (range.preset === "7d") {
    return {
      start_time: new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000).toISOString(),
      end_time: now.toISOString(),
    };
  }

  const startIso = range.customStart ? new Date(range.customStart).toISOString() : undefined;
  const endIso = range.customEnd ? new Date(range.customEnd).toISOString() : undefined;
  if (startIso && endIso && new Date(startIso) > new Date(endIso)) {
    return { validationError: "Start time must be earlier than or equal to end time." };
  }
  return { start_time: startIso, end_time: endIso };
}

export function formatTimestamp(ts?: string | null): string {
  if (!ts) return "—";
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatRelativeTime(ts?: string | null): string {
  if (!ts) return "—";
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  if (Math.abs(diffSec) < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (Math.abs(diffMin) < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (Math.abs(diffHr) < 24) return `${diffHr}h ago`;
  return `${Math.round(diffHr / 24)}d ago`;
}

export function formatDurationMs(ms?: number | null): string {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1000) return `${ms.toFixed(1)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export type BadgeTone = "success" | "warning" | "orange" | "danger" | "neutral" | "info";

export function getToneForValue(value?: string | null): BadgeTone {
  const norm = (value || "").toUpperCase().trim();
  switch (norm) {
    case "ALLOW":
    case "ALLOWED":
    case "LOW":
    case "SUCCESS":
    case "PASSED":
    case "APPROVED":
    case "EXECUTED":
    case "COMPLETED":
    case "HEALTHY":
      return "success";
    case "MEDIUM":
    case "SUSPICIOUS":
    case "FLAG":
    case "INCONCLUSIVE":
      return "warning";
    case "REQUIRE_APPROVAL":
    case "PENDING":
    case "PENDING_APPROVAL":
    case "HIGH":
      return "orange";
    case "BLOCK":
    case "BLOCKED":
    case "CRITICAL":
    case "FAILED":
    case "REJECTED":
    case "ERROR":
      return "danger";
    case "TIMED_OUT":
    case "COLD_START":
      return "neutral";
    default:
      return "info";
  }
}

export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value ?? {}, null, 2);
  } catch {
    return String(value ?? "");
  }
}

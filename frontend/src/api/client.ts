import type {
  AgentActivityResponse,
  AgentSecurityProfile,
  ApprovalAuditDetail,
  ApprovalsAuditResponse,
  AssessmentReportDetail,
  AssessmentReportSummary,
  AssessmentScenarioItem,
  BehavioralAnalyzeResponse,
  BehavioralConfigResponse,
  BehavioralProfileStatusResponse,
  BehavioralProfileSummary,
  DashboardSummaryResponse,
  HealthResponse,
  IntentVerificationLogItem,
  MonitoredAgentsResponse,
  ResponseSecurityLogItem,
  RiskDecisionsResponse,
  SecurityEventsResponse,
  SensitiveDataLogItem,
  SortOrder,
  ToolCallsResponse,
} from "../types/api";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

const API_KEY_STORAGE_KEY = "agentguard.monitoring_api_key";

export function getStoredApiKey(): string {
  try {
    return window.sessionStorage.getItem(API_KEY_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(key: string): void {
  try {
    const trimmed = key.trim();
    if (trimmed) {
      window.sessionStorage.setItem(API_KEY_STORAGE_KEY, trimmed);
    } else {
      window.sessionStorage.removeItem(API_KEY_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted environments
  }
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    qs.set(k, String(v));
  }
  const str = qs.toString();
  return str ? `?${str}` : "";
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {});
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const apiKey = getStoredApiKey();
  if (apiKey) {
    headers.set("X-API-Key", apiKey);
  }

  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers,
    });
  } catch (err) {
    throw new ApiError(
      0,
      err instanceof Error ? `Network error: ${err.message}` : "Unable to reach AgentGuard API."
    );
  }

  if (!response.ok) {
    let detail = `HTTP ${response.status} ${response.statusText}`;
    try {
      const payload = (await response.json()) as { detail?: unknown; message?: string };
      if (typeof payload.detail === "string") {
        detail = payload.detail;
      } else if (Array.isArray(payload.detail)) {
        detail = payload.detail
          .map((item) =>
            typeof item === "object" && item && "msg" in item
              ? String((item as { msg: unknown }).msg)
              : JSON.stringify(item)
          )
          .join("; ");
      } else if (payload.message) {
        detail = payload.message;
      }
    } catch {
      // Keep default status text
    }
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

export interface MonitoringBaseParams {
  agent_id?: string;
  session_id?: string;
  tool_name?: string;
  start_time?: string;
  end_time?: string;
  limit?: number;
  offset?: number;
  sort_by?: string;
  sort_order?: SortOrder;
}

export const api = {
  getHealth(signal?: AbortSignal) {
    return request<HealthResponse>("/health", { signal });
  },

  getSummary(
    params: Pick<MonitoringBaseParams, "agent_id" | "session_id" | "start_time" | "end_time">,
    signal?: AbortSignal
  ) {
    return request<DashboardSummaryResponse>(
      `/agent/monitoring/summary${buildQuery(params)}`,
      { signal }
    );
  },

  getActivity(
    params: MonitoringBaseParams & {
      decision?: string;
      execution_status?: string;
      risk_level?: string;
      min_risk_score?: number;
    },
    signal?: AbortSignal
  ) {
    return request<AgentActivityResponse>(
      `/agent/monitoring/activity${buildQuery(params)}`,
      { signal }
    );
  },

  getMonitoredAgents(
    params: { agent_id?: string; limit?: number; offset?: number },
    signal?: AbortSignal
  ) {
    return request<MonitoredAgentsResponse>(
      `/agent/monitoring/agents${buildQuery(params)}`,
      { signal }
    );
  },

  getSecurityEvents(
    params: MonitoringBaseParams & {
      source?: string;
      severity?: string;
      threat_only?: boolean;
    },
    signal?: AbortSignal
  ) {
    return request<SecurityEventsResponse>(
      `/agent/monitoring/events${buildQuery(params)}`,
      { signal }
    );
  },

  getRiskDecisions(
    params: MonitoringBaseParams & {
      risk_level?: string;
      decision?: string;
      min_score?: number;
      max_score?: number;
    },
    signal?: AbortSignal
  ) {
    return request<RiskDecisionsResponse>(
      `/agent/monitoring/risk-decisions${buildQuery(params)}`,
      { signal }
    );
  },

  getToolCalls(
    params: MonitoringBaseParams & { decision?: string },
    signal?: AbortSignal
  ) {
    return request<ToolCallsResponse>(
      `/agent/monitoring/tool-calls${buildQuery(params)}`,
      { signal }
    );
  },

  getApprovals(
    params: MonitoringBaseParams & { status?: string },
    signal?: AbortSignal
  ) {
    return request<ApprovalsAuditResponse>(
      `/agent/monitoring/approvals${buildQuery(params)}`,
      { signal }
    );
  },

  getApprovalDetail(approvalId: string, signal?: AbortSignal) {
    return request<ApprovalAuditDetail>(
      `/agent/monitoring/approvals/${encodeURIComponent(approvalId)}`,
      { signal }
    );
  },

  reviewApproval(
    approvalId: string,
    payload: { decision: "APPROVE" | "REJECT"; reviewer_id: string; comment?: string }
  ) {
    return request<{ id: string; status: string; reviewer_id: string; reviewed_at: string }>(
      `/agent/approvals/${encodeURIComponent(approvalId)}/review`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
  },

  revalidateApproval(approvalId: string) {
    return request<{
      passed: boolean;
      risk_score?: number;
      risk_level?: string;
      decision?: string;
      reason: string;
    }>(`/agent/approvals/${encodeURIComponent(approvalId)}/revalidate`, {
      method: "POST",
    });
  },

  executeApprovedAction(approvalId: string) {
    return request<{
      status: string;
      approval_id: string;
      tool_name: string;
      output: unknown;
    }>(`/agent/approvals/${encodeURIComponent(approvalId)}/execute`, {
      method: "POST",
    });
  },

  getAgentSecurityProfile(agentId: string, signal?: AbortSignal) {
    return request<AgentSecurityProfile>(
      `/agent/security/profile/${encodeURIComponent(agentId)}`,
      { signal }
    );
  },

  getBehavioralProfiles(signal?: AbortSignal) {
    return request<{ profiles: BehavioralProfileSummary[]; total: number }>(
      "/agent/behavioral/profiles",
      { signal }
    );
  },

  getBehavioralProfile(agentId: string, signal?: AbortSignal) {
    return request<BehavioralProfileStatusResponse>(
      `/agent/behavioral/profiles/${encodeURIComponent(agentId)}`,
      { signal }
    );
  },

  getBehavioralConfig(signal?: AbortSignal) {
    return request<BehavioralConfigResponse>("/agent/behavioral/config", { signal });
  },

  trainBehavioralProfile(agentId: string) {
    return request<{
      status: string;
      agent_id: string;
      sample_count?: number;
      last_trained_at?: string;
      message?: string;
    }>(`/agent/behavioral/train/${encodeURIComponent(agentId)}`, {
      method: "POST",
    });
  },

  analyzeBehavioralAnomaly(payload: {
    agent_id: string;
    tool_name: string;
    arguments: Record<string, unknown>;
  }) {
    return request<BehavioralAnalyzeResponse>("/agent/behavioral/analyze", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  getAssessmentReports(limit = 50, signal?: AbortSignal) {
    return request<{ reports: AssessmentReportSummary[]; total: number }>(
      `/agent/security/assessments/reports${buildQuery({ limit })}`,
      { signal }
    );
  },

  getAssessmentReport(reportId: string, signal?: AbortSignal) {
    return request<AssessmentReportDetail>(
      `/agent/security/assessments/reports/${encodeURIComponent(reportId)}`,
      { signal }
    );
  },

  getAssessmentScenarios(category?: string, signal?: AbortSignal) {
    return request<{ scenarios: AssessmentScenarioItem[]; total: number }>(
      `/agent/security/assessments/scenarios${buildQuery({ category })}`,
      { signal }
    );
  },

  getAssessmentConfig(signal?: AbortSignal) {
    return request<{
      enabled: boolean;
      max_steps_per_scenario: number;
      timeout_seconds: number;
      isolated_mode: boolean;
    }>("/agent/security/assessments/config", { signal });
  },

  runAssessment(payload: { suite_name?: string; categories?: string[] }) {
    return request<AssessmentReportDetail>("/agent/security/assessments/run", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  getIntentLogs(
    params: { session_id?: string; limit?: number },
    signal?: AbortSignal
  ) {
    return request<{ logs: IntentVerificationLogItem[]; total: number }>(
      `/agent/security/intent-logs${buildQuery(params)}`,
      { signal }
    );
  },

  getSensitiveLogs(
    params: {
      limit?: number;
      category?: string;
      tool_name?: string;
      session_id?: string;
      severity?: string;
    },
    signal?: AbortSignal
  ) {
    return request<SensitiveDataLogItem[]>(
      `/agent/security/sensitive-logs${buildQuery(params)}`,
      { signal }
    );
  },

  getResponseLogs(
    params: {
      limit?: number;
      action?: string;
      tool_name?: string;
      session_id?: string;
      severity?: string;
    },
    signal?: AbortSignal
  ) {
    return request<ResponseSecurityLogItem[]>(
      `/agent/security/response-logs${buildQuery(params)}`,
      { signal }
    );
  },
};

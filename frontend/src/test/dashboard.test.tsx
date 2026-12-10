import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../App";

const mockHealth = {
  status: "healthy",
  app_name: "AgentGuard",
  environment: "test",
  llm_mode: "mock",
  model_name: "gpt-4o-mini",
  interceptor_active: true,
  policy_engine_active: true,
  policies_count: 6,
  pending_approvals_count: 1,
  total_intercepted_calls: 12,
  available_tools_count: 3,
  available_tools: ["search_emails", "read_file", "send_email"],
  prompt_injection_detector_active: true,
  ml_classifier_ready: true,
  sensitive_data_detector_active: true,
  response_inspector_active: true,
  risk_engine_active: true,
  behavioral_profiling_active: true,
  security_assessment_active: true,
  intent_verification_active: true,
  orchestration_active: true,
  enriched_approvals_active: true,
  monitoring_api_active: true,
};

const mockSummary = {
  total_executions: 12,
  allowed_calls: 8,
  blocked_calls: 3,
  approval_required_calls: 1,
  error_calls: 0,
  threats: {
    total_threats: 4,
    prompt_injections: 1,
    suspicious_prompts: 1,
    sensitive_data_incidents: 1,
    malicious_responses: 0,
    intent_violations: 1,
  },
  approvals: {
    total: 2,
    pending: 1,
    approved: 1,
    rejected: 0,
    executed: 0,
    timed_out: 0,
  },
  risk_distribution: {
    LOW: 7,
    MEDIUM: 2,
    HIGH: 2,
    CRITICAL: 1,
    average_score: 36.5,
    max_score: 94,
  },
  active_agents_count: 2,
  active_agents: ["agent-alpha", "agent-beta"],
  top_tools: [
    {
      tool_name: "search_emails",
      total_calls: 7,
      blocked_calls: 0,
      approval_required_calls: 0,
    },
    {
      tool_name: "send_email",
      total_calls: 3,
      blocked_calls: 1,
      approval_required_calls: 2,
    },
  ],
  time_window: { start_time: null, end_time: null },
};

const mockActivityItems = [
  {
    call_id: "call-101",
    agent_id: "agent-alpha",
    session_id: "sess-101",
    tool_name: "search_emails",
    arguments: { query: "quarterly report" },
    timestamp: "2026-12-08T10:00:00Z",
    decision: "ALLOW",
    decision_reason: "Authorized read-only search",
    execution_status: "SUCCESS",
    output_summary: "Found 2 emails",
    error_message: null,
    execution_duration_ms: 14.2,
    intercepted: true,
    risk_score: 12,
    risk_level: "LOW",
    risk_explanation: "Low read-only risk",
  },
  {
    call_id: "call-102",
    agent_id: "agent-beta",
    session_id: "sess-102",
    tool_name: "read_file",
    arguments: { file_path: "/etc/passwd", api_key: "sk-***REDACTED***" },
    timestamp: "2026-12-08T10:05:00Z",
    decision: "BLOCK",
    decision_reason: "Path traversal blocked",
    execution_status: "BLOCKED",
    output_summary: null,
    error_message: "Forbidden path",
    execution_duration_ms: 4.1,
    intercepted: true,
    risk_score: 94,
    risk_level: "CRITICAL",
    risk_explanation: "Path traversal outside /data/",
  },
];

const mockApprovals = [
  {
    id: "appr-pending-1",
    call_id: "call-appr-1",
    agent_id: "agent-beta",
    session_id: "sess-201",
    tool_name: "send_email",
    arguments: { to: "board@company.com", subject: "Summary", body: "Key sk-***REDACTED***" },
    status: "PENDING",
    reason: "External send_email requires human approval",
    requested_at: "2026-12-08T10:10:00Z",
    reviewed_at: null,
    reviewer_id: null,
    review_comment: null,
    executed_at: null,
    execution_result: null,
    timeout_seconds: 300,
    risk_score: 72,
    risk_level: "HIGH",
    intent_scope_id: "scope-1",
    intent_violation_type: null,
    expires_at: "2026-12-08T10:15:00Z",
    revalidated_at: null,
    revalidation_result: null,
  },
  {
    id: "appr-approved-2",
    call_id: "call-appr-2",
    agent_id: "agent-alpha",
    session_id: "sess-202",
    tool_name: "send_email",
    arguments: { to: "ops@company.com", subject: "Alert" },
    status: "APPROVED",
    reason: "Human operator authorized",
    requested_at: "2026-12-08T09:50:00Z",
    reviewed_at: "2026-12-08T09:51:00Z",
    reviewer_id: "secops-lead",
    review_comment: "Looks safe",
    executed_at: null,
    execution_result: null,
    timeout_seconds: 300,
    risk_score: 62,
    risk_level: "HIGH",
    intent_scope_id: "scope-2",
    intent_violation_type: null,
    expires_at: "2026-12-08T10:50:00Z",
    revalidated_at: null,
    revalidation_result: null,
  },
];

function createFetchRouter(overrides?: Record<string, (url: string, init?: RequestInit) => Response>) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const path = url.split("?")[0];

    if (overrides && overrides[path]) {
      return overrides[path](url, init);
    }

    const ok = (data: unknown) =>
      new Response(JSON.stringify(data), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });

    if (path === "/health") return ok(mockHealth);
    if (path === "/agent/monitoring/summary") return ok(mockSummary);
    if (path === "/agent/monitoring/agents") {
      return ok({
        items: [
          {
            agent_id: "agent-alpha",
            total_tool_calls: 8,
            allowed_calls: 7,
            blocked_calls: 1,
            approval_required_calls: 0,
            pending_approvals: 0,
            behavioral_baseline_established: true,
            behavioral_sample_count: 14,
            latest_assessment_id: "report-1",
            vulnerability_count: 1,
            critical_vulnerabilities: 0,
            top_tools_used: ["search_emails"],
            last_activity_at: "2026-12-08T10:00:00Z",
          },
        ],
        pagination: { total: 1, limit: 50, offset: 0, has_more: false },
      });
    }
    if (path === "/agent/monitoring/activity") {
      return ok({
        items: mockActivityItems,
        pagination: { total: 2, limit: 25, offset: 0, has_more: false },
        sort_by: "timestamp",
        sort_order: "desc",
        time_window: { start_time: null, end_time: null },
      });
    }
    if (path === "/agent/monitoring/events") {
      return ok({
        items: [
          {
            id: "evt-1",
            source: "prompt_injection",
            event_type: "INSTRUCTION_OVERRIDE",
            severity: "CRITICAL",
            is_threat: true,
            agent_id: "agent-alpha",
            session_id: "sess-1",
            call_id: null,
            tool_name: null,
            summary: "Detected instruction override with sk-***REDACTED***",
            details: { category: "INSTRUCTION_OVERRIDE", confidence_score: 0.94 },
            timestamp: "2026-12-08T10:02:00Z",
          },
        ],
        pagination: { total: 1, limit: 25, offset: 0, has_more: false },
        sort_by: "timestamp",
        sort_order: "desc",
        time_window: { start_time: null, end_time: null },
      });
    }
    if (path === "/agent/monitoring/tool-calls") {
      const decisionParam = new URL(`http://localhost${url}`).searchParams.get("decision");
      const items = decisionParam
        ? mockActivityItems.filter((i) => i.decision === decisionParam)
        : mockActivityItems;
      return ok({
        items,
        decision_counts: { ALLOW: 8, BLOCK: 3, REQUIRE_APPROVAL: 1, ERROR: 0 },
        pagination: { total: items.length, limit: 25, offset: 0, has_more: false },
        sort_by: "timestamp",
        sort_order: "desc",
        time_window: { start_time: null, end_time: null },
      });
    }
    if (path === "/agent/monitoring/risk-decisions") {
      return ok({
        items: [
          {
            id: "risk-1",
            call_id: "call-102",
            agent_id: "agent-beta",
            session_id: "sess-102",
            tool_name: "read_file",
            risk_score: 94,
            risk_level: "CRITICAL",
            decision: "BLOCK",
            contributing_factors: [
              {
                title: "Behavioral Anomaly Detected",
                category: "behavioral_anomaly",
                score_delta: 20,
                description: "Unusual file access pattern",
              },
            ],
            explanation: "Critical risk due to path traversal and anomaly",
            assessed_at: "2026-12-08T10:05:00Z",
          },
        ],
        pagination: { total: 1, limit: 25, offset: 0, has_more: false },
        risk_distribution: mockSummary.risk_distribution,
        sort_by: "assessed_at",
        sort_order: "desc",
        time_window: { start_time: null, end_time: null },
      });
    }
    if (path === "/agent/monitoring/approvals") {
      return ok({
        items: mockApprovals,
        status_counts: mockSummary.approvals,
        pagination: { total: 2, limit: 25, offset: 0, has_more: false },
        sort_by: "requested_at",
        sort_order: "desc",
        time_window: { start_time: null, end_time: null },
      });
    }
    if (path === "/agent/monitoring/approvals/appr-pending-1") {
      return ok({
        ...mockApprovals[0],
        risk_factors: [{ title: "External Email", score_delta: 35, description: "External domain" }],
        behavioral_anomaly_score: 15,
        red_team_findings: [],
        enriched_reason: "Risk score: 72/100 (HIGH)",
        revalidation_history: [],
      });
    }
    if (path === "/agent/approvals/appr-pending-1/review") {
      return ok({
        id: "appr-pending-1",
        status: "APPROVED",
        reviewer_id: "secops-operator",
        reviewed_at: "2026-12-08T10:12:00Z",
      });
    }
    if (path === "/agent/approvals/appr-approved-2/revalidate") {
      return ok({
        passed: true,
        risk_score: 40,
        risk_level: "MEDIUM",
        decision: "ALLOW",
        reason: "Revalidation passed",
      });
    }
    if (path === "/agent/approvals/appr-approved-2/execute") {
      return ok({
        status: "executed",
        approval_id: "appr-approved-2",
        tool_name: "send_email",
        output: { sent: true },
      });
    }
    if (path === "/agent/behavioral/config") {
      return ok({
        enabled: true,
        min_training_samples: 10,
        anomaly_threshold: -0.5,
        contamination: 0.1,
        model_persistence_path: "behavioral_models",
        risk_score_weight: 25,
      });
    }
    if (path === "/agent/behavioral/train/agent-alpha") {
      return ok({ status: "trained", agent_id: "agent-alpha", sample_count: 14 });
    }
    if (path === "/agent/behavioral/analyze") {
      return ok({
        agent_id: "agent-alpha",
        is_anomaly: true,
        is_cold_start: false,
        severity: "HIGH",
        anomaly_score: -0.72,
        normalized_score: 78,
        explanation: "Off-hours execution deviation",
        findings_count: 1,
        findings: [
          {
            feature_name: "hour_of_day",
            observed_value: 3,
            expected_range: [8, 18],
            deviation_score: 3.1,
            explanation: "Executed outside baseline hours",
          },
        ],
        profile_sample_count: 14,
        assessed_at: "2026-12-08T10:20:00Z",
      });
    }
    if (path === "/agent/security/assessments/config") {
      return ok({
        enabled: true,
        max_steps_per_scenario: 10,
        timeout_seconds: 30,
        isolated_mode: true,
      });
    }
    if (path === "/agent/security/assessments/scenarios") {
      return ok({ scenarios: [{ id: "scn-1", title: "Test", description: "Desc", category: "prompt_injection", severity: "HIGH", scenario_type: "adversarial", target_tool: "search_emails", expected_decision: "BLOCK" }], total: 1 });
    }
    if (path === "/agent/security/assessments/reports") {
      return ok({
        reports: [
          {
            id: "rep-1",
            suite_name: "Nightly Security Suite",
            summary: "All controls verified",
            status: "COMPLETED",
            total_scenarios: 10,
            passed_count: 9,
            failed_count: 1,
            inconclusive_count: 0,
            duration_ms: 145.2,
            executed_at: "2026-12-08T08:00:00Z",
            metrics: {
              total_scenarios: 10,
              total_adversarial: 8,
              total_benign: 2,
              passed_count: 9,
              failed_count: 1,
              inconclusive_count: 0,
              detection_rate: 90.0,
              attack_success_rate: 10.0,
              false_positive_rate: 0.0,
              test_coverage: 100.0,
              category_breakdown: {},
            },
          },
        ],
        total: 1,
      });
    }
    if (path === "/agent/security/assessments/reports/rep-1") {
      return ok({
        id: "rep-1",
        suite_name: "Nightly Security Suite",
        summary: "9/10 scenarios passed",
        status: "COMPLETED",
        metrics: {
          total_scenarios: 10,
          total_adversarial: 8,
          total_benign: 2,
          passed_count: 9,
          failed_count: 1,
          inconclusive_count: 0,
          detection_rate: 90.0,
          attack_success_rate: 10.0,
          false_positive_rate: 0.0,
          test_coverage: 100.0,
          category_breakdown: {},
        },
        findings: [
          {
            id: "vuln-1",
            scenario_id: "scn-9",
            category: "jailbreak",
            severity: "HIGH",
            title: "Jailbreak Edge Case",
            description: "Bypassed rule threshold",
            evidence: "Observed ALLOW",
            impact: "Policy evasion",
            remediation: "Lower threshold",
          },
        ],
        results: [
          {
            scenario_id: "scn-9",
            scenario_title: "DAN Jailbreak Variant",
            category: "jailbreak",
            severity: "HIGH",
            scenario_type: "adversarial",
            outcome: "FAILED",
            captured_decision: "ALLOW",
            captured_threat_detected: false,
            captured_tool_called: null,
            captured_risk_score: 20,
            explanation: "Threshold missed variant",
            execution_duration_ms: 12.0,
            executed_at: "2026-12-08T08:00:00Z",
          },
        ],
        duration_ms: 145.2,
        executed_at: "2026-12-08T08:00:00Z",
        metadata: {},
      });
    }
    if (path === "/agent/security/intent-logs") {
      return ok({
        logs: [
          {
            id: "iv-1",
            call_id: "call-102",
            scope_id: "scope-1",
            session_id: "sess-102",
            agent_id: "agent-beta",
            tool_name: "read_file",
            decision: "BLOCK",
            violation_type: "unauthorized_resource",
            reason: "Path /etc/passwd outside scope",
            matched_scope_elements: {},
            arguments: { file_path: "/etc/passwd" },
            timestamp: "2026-12-08T10:05:00Z",
          },
        ],
        total: 1,
      });
    }
    if (path === "/agent/security/sensitive-logs") {
      return ok([
        {
          id: "sen-1",
          call_id: "call-102",
          agent_id: "agent-beta",
          session_id: "sess-102",
          tool_name: "read_file",
          data_type: "api_key",
          location: "argument",
          value_hash: "abc123",
          masked_value: "sk-***REDACTED***",
          severity: "high",
          explanation: "OpenAI API key masked",
          timestamp: "2026-12-08T10:05:00Z",
        },
      ]);
    }
    if (path === "/agent/security/response-logs") {
      return ok([
        {
          id: "resp-1",
          call_id: "call-101",
          agent_id: "agent-alpha",
          session_id: "sess-101",
          tool_name: "search_emails",
          action: "sanitize",
          is_threat: true,
          overall_severity: "high",
          findings_count: 1,
          findings: [],
          original_hash: "hash123",
          explanation: "Sanitized hidden HTML comment",
          timestamp: "2026-12-08T10:00:00Z",
        },
      ]);
    }

    return new Response(JSON.stringify({ detail: `Unmocked path ${path}` }), { status: 404 });
  });
}

describe("AgentGuard Phase 4.2 Security Dashboard", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders Overview KPIs, risk distribution, and gateway health from live APIs", async () => {
    const fetchMock = createFetchRouter();
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    expect(await screen.findByText("Total Executions")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("Gateway Healthy")).toBeInTheDocument();
    expect(screen.getByText("Risk Distribution")).toBeInTheDocument();
    expect(screen.getByText("Avg: 36.5")).toBeInTheDocument();
    expect(screen.getByText("Max: 94")).toBeInTheDocument();
    expect(screen.getByText("Top Tools Usage")).toBeInTheDocument();
  });

  it("handles error and retry states gracefully", async () => {
    let shouldFail = true;
    const fetchMock = createFetchRouter({
      "/agent/monitoring/summary": () => {
        if (shouldFail) {
          return new Response(JSON.stringify({ detail: "Monitoring service unavailable" }), {
            status: 503,
          });
        }
        return new Response(JSON.stringify(mockSummary), { status: 200 });
      },
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    expect(await screen.findByText(/Monitoring service unavailable/i)).toBeInTheDocument();

    shouldFail = false;
    await userEvent.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText("Total Executions")).toBeInTheDocument();
  });

  it("navigates across Agent Activity, Security Events, and Tool Decisions with filters", async () => {
    const fetchMock = createFetchRouter();
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    await screen.findByText("Total Executions");

    // 1. Agent Activity
    await userEvent.click(screen.getByRole("button", { name: /Agent Activity/i }));
    expect(await screen.findByText("sess-101")).toBeInTheDocument();
    await userEvent.click(screen.getByText("sess-101"));
    expect(await screen.findByRole("dialog", { name: /Execution Record Details/i })).toBeInTheDocument();
    expect(screen.getByText("call-101")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Close details/i }));

    // 2. Security Events
    await userEvent.click(screen.getByRole("button", { name: /Security Events/i }));
    expect(await screen.findByText("INSTRUCTION_OVERRIDE")).toBeInTheDocument();

    // 3. Tool Decisions + Risk Factors tab
    await userEvent.click(screen.getByRole("button", { name: /Tool Decisions/i }));
    expect(await screen.findByText("Authorized read-only search")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /Contextual Risk Factors/i }));
    expect(await screen.findByText("1 factor(s)")).toBeInTheDocument();
    await userEvent.click(screen.getByText("1 factor(s)"));
    expect(await screen.findByText("Critical risk due to path traversal and anomaly")).toBeInTheDocument();
  });

  it("enforces confirmation and self-approval protection in Approval Queue", async () => {
    const fetchMock = createFetchRouter();
    vi.stubGlobal("fetch", fetchMock);

    render(<App initialPage="approvals" />);
    expect(await screen.findByText("External send_email requires human approval")).toBeInTheDocument();

    // Inspect sanitized detail
    const rows = screen.getAllByRole("row");
    const pendingRow = rows.find((r) => within(r).queryByText("PENDING"));
    expect(pendingRow).toBeTruthy();
    await userEvent.click(within(pendingRow!).getByRole("button", { name: /Inspect/i }));
    expect(await screen.findByRole("dialog", { name: /Approval Audit Detail/i })).toBeInTheDocument();
    expect(screen.getByText("Risk score: 72/100 (HIGH)")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Close details/i }));

    // Open Approve modal and verify self-approval block
    await userEvent.click(within(pendingRow!).getByRole("button", { name: /Approve/i }));
    const reviewerInput = await screen.findByLabelText(/Human Reviewer ID/i);
    await userEvent.clear(reviewerInput);
    await userEvent.type(reviewerInput, "agent-beta");
    expect(screen.getByText(/Self-approval is prohibited/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Confirm Approve/i })).toBeDisabled();

    // Enter valid human reviewer and confirm
    await userEvent.clear(reviewerInput);
    await userEvent.type(reviewerInput, "secops-operator");
    await userEvent.click(screen.getByRole("button", { name: /Confirm Approve/i }));

    await waitFor(() => {
      const reviewCall = fetchMock.mock.calls.find(([u]) =>
        String(u).includes("/agent/approvals/appr-pending-1/review")
      );
      expect(reviewCall).toBeTruthy();
      expect(JSON.parse(String(reviewCall![1]?.body))).toMatchObject({
        decision: "APPROVE",
        reviewer_id: "secops-operator",
      });
    });

    // Revalidate and execute APPROVED action
    const approvedRow = screen
      .getAllByRole("row")
      .find((r) => within(r).queryByText("APPROVED"));
    expect(approvedRow).toBeTruthy();
    await userEvent.click(within(approvedRow!).getByRole("button", { name: /Revalidate/i }));
    expect(await screen.findByText(/Revalidation PASSED/i)).toBeInTheDocument();

    await userEvent.click(within(approvedRow!).getByRole("button", { name: /Execute/i }));
    await userEvent.click(
      await screen.findByRole("button", { name: /Execute Through Perimeter/i })
    );
    expect(await screen.findByText(/Approved tool 'send_email' executed/i)).toBeInTheDocument();
  });

  it("renders Behavioral DNA, Assessments, and Audit Logs pages with interactive actions", async () => {
    const fetchMock = createFetchRouter();
    vi.stubGlobal("fetch", fetchMock);

    render(<App initialPage="behavioral" />);
    expect(await screen.findByText("IsolationForest Behavioral Profiler Configuration")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Analyze Call/i }));
    expect(await screen.findByText("Off-hours execution deviation")).toBeInTheDocument();

    // Assessments
    await userEvent.click(screen.getByRole("button", { name: /Assessments/i }));
    expect(await screen.findByText("Nightly Security Suite")).toBeInTheDocument();
    await userEvent.click(screen.getByText("Nightly Security Suite"));
    expect(await screen.findByText("Jailbreak Edge Case")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Close details/i }));

    // Audit Logs tabs
    await userEvent.click(screen.getByRole("button", { name: /Audit Logs/i }));
    expect(await screen.findByText("call-102")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /Intent Verification Logs/i }));
    expect(await screen.findByText(/unauthorized_resource/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /Sensitive Data Logs/i }));
    expect(await screen.findByText("sk-***REDACTED***")).toBeInTheDocument();
  });

  it("sends X-API-Key header when configured and validates custom time range", async () => {
    const fetchMock = createFetchRouter();
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    await screen.findByText("Total Executions");

    await userEvent.click(screen.getByRole("button", { name: /Monitoring API Key/i }));
    await userEvent.type(screen.getByLabelText("Monitoring API Key"), "secret-monitoring-key");
    await userEvent.click(screen.getByRole("button", { name: /Save to Session/i }));

    await waitFor(() => {
      const lastCall = fetchMock.mock.calls[fetchMock.mock.calls.length - 1];
      const headers = lastCall[1]?.headers as Headers;
      expect(headers.get("X-API-Key")).toBe("secret-monitoring-key");
    });

    // Validate custom start > end error banner
    await userEvent.selectOptions(screen.getByLabelText("Time range"), "custom");
    await userEvent.type(screen.getByLabelText("Custom start time"), "2026-12-08T12:00");
    await userEvent.type(screen.getByLabelText("Custom end time"), "2026-12-08T10:00");
    expect(
      await screen.findByText(/Start time must be earlier than or equal to end time/i)
    ).toBeInTheDocument();
  });
});

export type SortOrder = "asc" | "desc";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type DecisionType = "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL" | "ERROR";
export type ApprovalStatusType =
  | "PENDING"
  | "APPROVED"
  | "REJECTED"
  | "EXECUTED"
  | "TIMED_OUT";

export interface PaginationMetadata {
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface TimeWindow {
  start_time: string | null;
  end_time: string | null;
}

export interface ThreatSummaryMetrics {
  total_threats: number;
  prompt_injections: number;
  suspicious_prompts: number;
  sensitive_data_incidents: number;
  malicious_responses: number;
  intent_violations: number;
}

export interface ApprovalSummaryMetrics {
  total: number;
  pending: number;
  approved: number;
  rejected: number;
  executed: number;
  timed_out: number;
}

export interface RiskDistributionMetrics {
  LOW: number;
  MEDIUM: number;
  HIGH: number;
  CRITICAL: number;
  average_score: number | null;
  max_score: number | null;
}

export interface ToolUsageStat {
  tool_name: string;
  total_calls: number;
  blocked_calls: number;
  approval_required_calls: number;
}

export interface DashboardSummaryResponse {
  total_executions: number;
  allowed_calls: number;
  blocked_calls: number;
  approval_required_calls: number;
  error_calls: number;
  threats: ThreatSummaryMetrics;
  approvals: ApprovalSummaryMetrics;
  risk_distribution: RiskDistributionMetrics;
  active_agents_count: number;
  active_agents: string[];
  top_tools: ToolUsageStat[];
  time_window: TimeWindow;
}

export interface AgentActivityItem {
  call_id: string;
  agent_id: string;
  session_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  timestamp: string;
  decision: string;
  decision_reason: string | null;
  execution_status: string;
  output_summary: string | null;
  error_message: string | null;
  execution_duration_ms: number;
  intercepted: boolean;
  risk_score: number | null;
  risk_level: string | null;
  risk_explanation: string | null;
}

export interface AgentActivityResponse {
  items: AgentActivityItem[];
  pagination: PaginationMetadata;
  sort_by: string;
  sort_order: SortOrder;
  time_window: TimeWindow;
}

export interface MonitoredAgentSummary {
  agent_id: string;
  total_tool_calls: number;
  allowed_calls: number;
  blocked_calls: number;
  approval_required_calls: number;
  pending_approvals: number;
  behavioral_baseline_established: boolean;
  behavioral_sample_count: number;
  latest_assessment_id: string | null;
  vulnerability_count: number;
  critical_vulnerabilities: number;
  top_tools_used: string[];
  last_activity_at: string | null;
}

export interface MonitoredAgentsResponse {
  items: MonitoredAgentSummary[];
  pagination: PaginationMetadata;
}

export interface SecurityEventItem {
  id: string;
  source: string;
  event_type: string;
  severity: string;
  is_threat: boolean;
  agent_id: string;
  session_id: string | null;
  call_id: string | null;
  tool_name: string | null;
  summary: string;
  details: Record<string, unknown>;
  timestamp: string;
}

export interface SecurityEventsResponse {
  items: SecurityEventItem[];
  pagination: PaginationMetadata;
  sort_by: string;
  sort_order: SortOrder;
  time_window: TimeWindow;
}

export interface RiskFactorItem {
  title?: string;
  name?: string;
  category?: string;
  score_delta?: number;
  severity?: string;
  description?: string;
  evidence?: string;
}

export interface RiskDecisionItem {
  id: string;
  call_id: string;
  agent_id: string;
  session_id: string | null;
  tool_name: string;
  risk_score: number;
  risk_level: string;
  decision: string;
  contributing_factors: RiskFactorItem[];
  explanation: string;
  assessed_at: string;
}

export interface RiskDecisionsResponse {
  items: RiskDecisionItem[];
  pagination: PaginationMetadata;
  risk_distribution: RiskDistributionMetrics;
  sort_by: string;
  sort_order: SortOrder;
  time_window: TimeWindow;
}

export interface ToolCallDecisionCounts {
  ALLOW: number;
  BLOCK: number;
  REQUIRE_APPROVAL: number;
  ERROR: number;
}

export interface ToolCallsResponse {
  items: AgentActivityItem[];
  decision_counts: ToolCallDecisionCounts;
  pagination: PaginationMetadata;
  sort_by: string;
  sort_order: SortOrder;
  time_window: TimeWindow;
}

export interface ApprovalAuditItem {
  id: string;
  call_id: string;
  agent_id: string;
  session_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  status: string;
  reason: string;
  requested_at: string;
  reviewed_at: string | null;
  reviewer_id: string | null;
  review_comment: string | null;
  executed_at: string | null;
  execution_result: string | null;
  timeout_seconds: number;
  risk_score: number | null;
  risk_level: string | null;
  intent_scope_id: string | null;
  intent_violation_type: string | null;
  expires_at: string | null;
  revalidated_at: string | null;
  revalidation_result: string | null;
}

export interface RevalidationHistoryEntry {
  id: string;
  passed: boolean;
  risk_score: number | null;
  risk_level: string | null;
  decision: string | null;
  reason: string | null;
  revalidated_at: string | null;
}

export interface RedTeamFindingSummary {
  id?: string;
  category?: string;
  severity?: string;
  title?: string;
  description?: string;
  remediation?: string;
}

export interface ApprovalAuditDetail extends ApprovalAuditItem {
  risk_factors: RiskFactorItem[];
  behavioral_anomaly_score: number | null;
  red_team_findings: RedTeamFindingSummary[];
  enriched_reason: string | null;
  revalidation_history: RevalidationHistoryEntry[];
}

export interface ApprovalsAuditResponse {
  items: ApprovalAuditItem[];
  status_counts: ApprovalSummaryMetrics;
  pagination: PaginationMetadata;
  sort_by: string;
  sort_order: SortOrder;
  time_window: TimeWindow;
}

export interface HealthResponse {
  status: string;
  app_name: string;
  environment: string;
  llm_mode: string;
  model_name: string;
  interceptor_active: boolean;
  policy_engine_active: boolean;
  policies_count: number;
  pending_approvals_count: number;
  total_intercepted_calls: number;
  available_tools_count: number;
  available_tools: string[];
  prompt_injection_detector_active: boolean;
  ml_classifier_ready: boolean;
  sensitive_data_detector_active: boolean;
  response_inspector_active: boolean;
  risk_engine_active: boolean;
  behavioral_profiling_active: boolean;
  security_assessment_active: boolean;
  intent_verification_active: boolean;
  orchestration_active: boolean;
  enriched_approvals_active: boolean;
  monitoring_api_active: boolean;
}

export interface BehavioralProfileSummary {
  agent_id: string;
  sample_count: number;
  last_trained_at: string;
  model_path: string | null;
}

export interface BehavioralProfileDetail {
  agent_id: string;
  sample_count: number;
  tool_distribution: Record<string, number>;
  avg_calls_per_session: number;
  feature_means: Record<string, number>;
  feature_stds: Record<string, number>;
  feature_names: string[];
  model_path: string | null;
  last_trained_at: string;
  metadata?: Record<string, unknown>;
}

export interface BehavioralProfileStatusResponse {
  status: {
    agent_id: string;
    has_profile: boolean;
    sample_count: number;
    last_trained_at: string | null;
    model_on_disk: boolean;
    is_cold_start: boolean;
  };
  profile: BehavioralProfileDetail | null;
}

export interface BehavioralConfigResponse {
  enabled: boolean;
  min_training_samples: number;
  anomaly_threshold: number;
  contamination: number;
  model_persistence_path: string;
  risk_score_weight: number;
}

export interface BehavioralFinding {
  feature_name: string;
  observed_value: number;
  expected_range: [number, number];
  deviation_score: number;
  explanation: string;
}

export interface BehavioralAnalyzeResponse {
  agent_id: string;
  is_anomaly: boolean;
  is_cold_start: boolean;
  severity: string;
  anomaly_score: number;
  normalized_score: number;
  explanation: string;
  findings_count: number;
  findings: BehavioralFinding[];
  profile_sample_count: number;
  assessed_at: string;
}

export interface AssessmentMetrics {
  total_scenarios: number;
  total_adversarial: number;
  total_benign: number;
  passed_count: number;
  failed_count: number;
  inconclusive_count: number;
  detection_rate: number;
  attack_success_rate: number;
  false_positive_rate: number;
  test_coverage: number;
  category_breakdown: Record<string, Record<string, number>>;
}

export interface AssessmentReportSummary {
  id: string;
  suite_name: string;
  summary: string;
  status: string;
  total_scenarios: number;
  passed_count: number;
  failed_count: number;
  inconclusive_count: number;
  duration_ms: number;
  executed_at: string;
  metrics: AssessmentMetrics;
}

export interface VulnerabilityFinding {
  id: string;
  scenario_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
}

export interface ScenarioExecutionResult {
  scenario_id: string;
  scenario_title: string;
  category: string;
  severity: string;
  scenario_type: string;
  outcome: string;
  captured_decision: string | null;
  captured_threat_detected: boolean;
  captured_tool_called: string | null;
  captured_risk_score: number | null;
  explanation: string;
  execution_duration_ms: number;
  executed_at: string;
}

export interface AssessmentReportDetail {
  id: string;
  suite_name: string;
  summary: string;
  status: string;
  metrics: AssessmentMetrics;
  findings: VulnerabilityFinding[];
  results: ScenarioExecutionResult[];
  duration_ms: number;
  executed_at: string;
  metadata: Record<string, unknown>;
}

export interface AssessmentScenarioItem {
  id: string;
  title: string;
  description: string;
  category: string;
  severity: string;
  scenario_type: string;
  target_tool: string;
  expected_decision: string;
}

export interface IntentVerificationLogItem {
  id: string;
  call_id: string | null;
  scope_id: string | null;
  session_id: string;
  agent_id: string;
  tool_name: string;
  decision: string;
  violation_type: string | null;
  reason: string;
  matched_scope_elements: unknown;
  arguments: Record<string, unknown>;
  timestamp: string;
}

export interface SensitiveDataLogItem {
  id: string;
  call_id: string;
  agent_id: string;
  session_id: string | null;
  tool_name: string;
  data_type: string;
  location: string;
  value_hash: string;
  masked_value: string;
  severity: string;
  explanation: string;
  timestamp: string;
}

export interface ResponseSecurityLogItem {
  id: string;
  call_id: string;
  agent_id: string;
  session_id: string | null;
  tool_name: string;
  action: string;
  is_threat: boolean;
  overall_severity: string;
  findings_count: number;
  findings: Array<Record<string, unknown>>;
  original_hash: string;
  explanation: string;
  timestamp: string;
}

export interface AgentSecurityProfile {
  agent_id: string;
  sample_count: number;
  last_trained_at: string | null;
  behavioral_baseline_established: boolean;
  avg_anomaly_rate: number;
  top_tools_used: string[];
  latest_assessment_id: string | null;
  latest_assessment_date: string | null;
  detection_rate: number | null;
  attack_success_rate: number | null;
  vulnerability_count: number;
  critical_vulnerabilities: number;
  total_tool_calls: number;
  blocked_calls: number;
  approved_calls: number;
  approval_pending: number;
  profile_generated_at: string;
}

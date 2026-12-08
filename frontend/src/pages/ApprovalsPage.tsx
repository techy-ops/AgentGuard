import React, { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, Check, Play, ShieldCheck, XCircle } from "lucide-react";
import { api } from "../api/client";
import type {
  ApprovalAuditDetail,
  ApprovalAuditItem,
  ApprovalSummaryMetrics,
  PaginationMetadata,
  SortOrder,
} from "../types/api";
import {
  Badge,
  ConfirmModal,
  DetailDrawer,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  PaginationBar,
  RiskScoreBar,
  SearchInput,
  StatCard,
} from "../components/ui";
import { formatTimestamp, prettyJson } from "../utils/format";

export const ApprovalsPage: React.FC<{
  startTime?: string;
  endTime?: string;
  refreshTick: number;
  onQueueChanged: () => void;
}> = ({ startTime, endTime, refreshTick, onQueueChanged }) => {
  const [items, setItems] = useState<ApprovalAuditItem[]>([]);
  const [statusCounts, setStatusCounts] = useState<ApprovalSummaryMetrics>({
    total: 0,
    pending: 0,
    approved: 0,
    rejected: 0,
    executed: 0,
    timed_out: 0,
  });
  const [pagination, setPagination] = useState<PaginationMetadata>({
    total: 0,
    limit: 25,
    offset: 0,
    has_more: false,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState("");
  const [searchText, setSearchText] = useState("");
  const [sortBy, setSortBy] = useState("requested_at");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);

  // Detail Drawer
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detail, setDetail] = useState<ApprovalAuditDetail | null>(null);

  // Review Confirmation Modal
  const [reviewModal, setReviewModal] = useState<{
    approval: ApprovalAuditItem;
    decision: "APPROVE" | "REJECT";
  } | null>(null);
  const [reviewerId, setReviewerId] = useState("secops-operator");
  const [reviewComment, setReviewComment] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const [actionBanner, setActionBanner] = useState<{
    tone: "success" | "danger";
    message: string;
  } | null>(null);

  // Execute Confirmation Modal
  const [executeTarget, setExecuteTarget] = useState<ApprovalAuditItem | null>(null);

  const loadApprovals = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const resp = await api.getApprovals(
          {
            status: statusFilter || undefined,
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
        setStatusCounts(resp.status_counts);
        setPagination(resp.pagination);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load approval queue.");
      } finally {
        setLoading(false);
      }
    },
    [statusFilter, startTime, endTime, sortBy, sortOrder, limit, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadApprovals(controller.signal);
    return () => controller.abort();
  }, [loadApprovals, refreshTick]);

  const openApprovalDetail = async (approvalId: string) => {
    setDetailOpen(true);
    setDetailLoading(true);
    setDetailError(null);
    try {
      const data = await api.getApprovalDetail(approvalId);
      setDetail(data);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Failed to load approval details.");
      setDetail(null);
    } finally {
      setDetailLoading(false);
    }
  };

  const openReviewConfirmation = (
    approval: ApprovalAuditItem,
    decision: "APPROVE" | "REJECT"
  ) => {
    setReviewComment("");
    setReviewModal({ approval, decision });
  };

  const submitReview = async () => {
    if (!reviewModal) return;
    const trimmedReviewer = reviewerId.trim();
    if (!trimmedReviewer) {
      setActionBanner({ tone: "danger", message: "Reviewer ID is required." });
      return;
    }
    if (trimmedReviewer === reviewModal.approval.agent_id.trim()) {
      setActionBanner({
        tone: "danger",
        message: "Self-approval forbidden: reviewer ID cannot match the requesting agent ID.",
      });
      return;
    }

    setActionBusy(true);
    setActionBanner(null);
    try {
      const updated = await api.reviewApproval(reviewModal.approval.id, {
        decision: reviewModal.decision,
        reviewer_id: trimmedReviewer,
        comment: reviewComment.trim() || undefined,
      });
      setActionBanner({
        tone: "success",
        message: `Approval ${updated.id} marked as ${updated.status} by ${updated.reviewer_id}.`,
      });
      const targetId = reviewModal.approval.id;
      setReviewModal(null);
      await loadApprovals();
      onQueueChanged();
      if (detail?.id === targetId) {
        void openApprovalDetail(targetId);
      }
    } catch (err) {
      setActionBanner({
        tone: "danger",
        message: err instanceof Error ? err.message : "Failed to submit approval review.",
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleRevalidate = async (approval: ApprovalAuditItem) => {
    setActionBusy(true);
    setActionBanner(null);
    try {
      const res = await api.revalidateApproval(approval.id);
      setActionBanner({
        tone: res.passed ? "success" : "danger",
        message: `Revalidation ${res.passed ? "PASSED" : "FAILED"}: ${res.reason}`,
      });
      await loadApprovals();
      if (detail?.id === approval.id) {
        void openApprovalDetail(approval.id);
      }
    } catch (err) {
      setActionBanner({
        tone: "danger",
        message: err instanceof Error ? err.message : "Revalidation failed.",
      });
    } finally {
      setActionBusy(false);
    }
  };

  const confirmExecuteApproved = async () => {
    if (!executeTarget) return;
    setActionBusy(true);
    setActionBanner(null);
    try {
      const res = await api.executeApprovedAction(executeTarget.id);
      setActionBanner({
        tone: "success",
        message: `Approved tool '${res.tool_name}' executed (${res.status}).`,
      });
      const targetId = executeTarget.id;
      setExecuteTarget(null);
      await loadApprovals();
      onQueueChanged();
      if (detail?.id === targetId) {
        void openApprovalDetail(targetId);
      }
    } catch (err) {
      setActionBanner({
        tone: "danger",
        message: err instanceof Error ? err.message : "Execution of approved action failed.",
      });
      setExecuteTarget(null);
    } finally {
      setActionBusy(false);
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (a) =>
        a.id.toLowerCase().includes(q) ||
        a.agent_id.toLowerCase().includes(q) ||
        a.tool_name.toLowerCase().includes(q) ||
        a.reason.toLowerCase().includes(q)
    );
  }, [items, searchText]);

  const isSelfApproval =
    reviewModal !== null &&
    reviewerId.trim() !== "" &&
    reviewerId.trim() === reviewModal.approval.agent_id.trim();

  return (
    <>
      {actionBanner ? (
        <div
          className={`alert-banner ${actionBanner.tone}`}
          role="status"
          aria-live="polite"
        >
          <span>{actionBanner.message}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setActionBanner(null)}
          >
            Dismiss
          </button>
        </div>
      ) : null}

      <section className="kpi-grid" aria-label="Approval status counts">
        <StatCard
          label="Pending Review"
          value={statusCounts.pending}
          accentColor="var(--orange)"
          onClick={() => {
            setStatusFilter(statusFilter === "PENDING" ? "" : "PENDING");
            setOffset(0);
          }}
        />
        <StatCard
          label="Approved"
          value={statusCounts.approved}
          accentColor="var(--success)"
          onClick={() => {
            setStatusFilter(statusFilter === "APPROVED" ? "" : "APPROVED");
            setOffset(0);
          }}
        />
        <StatCard
          label="Executed"
          value={statusCounts.executed}
          accentColor="var(--accent)"
          onClick={() => {
            setStatusFilter(statusFilter === "EXECUTED" ? "" : "EXECUTED");
            setOffset(0);
          }}
        />
        <StatCard
          label="Rejected"
          value={statusCounts.rejected}
          accentColor="var(--danger)"
          onClick={() => {
            setStatusFilter(statusFilter === "REJECTED" ? "" : "REJECTED");
            setOffset(0);
          }}
        />
        <StatCard
          label="Timed Out"
          value={statusCounts.timed_out}
          onClick={() => {
            setStatusFilter(statusFilter === "TIMED_OUT" ? "" : "TIMED_OUT");
            setOffset(0);
          }}
        />
      </section>

      <div className="filter-bar">
        <SearchInput
          value={searchText}
          onChange={setSearchText}
          placeholder="Search approval ID, agent, tool, or reason..."
          ariaLabel="Search approval requests"
        />
        <select
          className="select"
          aria-label="Filter by approval status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All Statuses</option>
          <option value="PENDING">PENDING</option>
          <option value="APPROVED">APPROVED</option>
          <option value="EXECUTED">EXECUTED</option>
          <option value="REJECTED">REJECTED</option>
          <option value="TIMED_OUT">TIMED_OUT</option>
        </select>
        <select
          className="select"
          aria-label="Sort approvals by"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
        >
          <option value="requested_at">Sort: Requested At</option>
          <option value="risk_score">Sort: Risk Score</option>
          <option value="status">Sort: Status</option>
          <option value="reviewed_at">Sort: Reviewed At</option>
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

      <section className="card" aria-label="Human approval queue">
        {loading && items.length === 0 ? (
          <LoadingPanel message="Loading human approval queue..." />
        ) : error ? (
          <ErrorPanel message={error} onRetry={() => void loadApprovals()} />
        ) : filteredItems.length === 0 ? (
          <EmptyPanel
            title="No approval requests found"
            description="No pending or historical human approval records matched your filters."
          />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Requested</th>
                    <th>Status</th>
                    <th>Agent</th>
                    <th>Tool</th>
                    <th>Risk</th>
                    <th>Reason</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredItems.map((req) => (
                    <tr key={req.id}>
                      <td className="mono">{formatTimestamp(req.requested_at)}</td>
                      <td>
                        <Badge label={req.status} />
                      </td>
                      <td className="mono">{req.agent_id}</td>
                      <td className="mono">{req.tool_name}</td>
                      <td>
                        <RiskScoreBar score={req.risk_score} level={req.risk_level} />
                      </td>
                      <td style={{ maxWidth: 280 }}>{req.reason}</td>
                      <td>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => void openApprovalDetail(req.id)}
                          >
                            Inspect
                          </button>
                          {req.status === "PENDING" ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-sm btn-success"
                                onClick={() => openReviewConfirmation(req, "APPROVE")}
                                disabled={actionBusy}
                              >
                                <Check size={13} /> Approve
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-danger"
                                onClick={() => openReviewConfirmation(req, "REJECT")}
                                disabled={actionBusy}
                              >
                                <XCircle size={13} /> Reject
                              </button>
                            </>
                          ) : null}
                          {req.status === "APPROVED" ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => void handleRevalidate(req)}
                                disabled={actionBusy}
                              >
                                <ShieldCheck size={13} /> Revalidate
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                onClick={() => setExecuteTarget(req)}
                                disabled={actionBusy}
                              >
                                <Play size={13} /> Execute
                              </button>
                            </>
                          ) : null}
                        </div>
                      </td>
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
        open={detailOpen}
        title="Approval Audit Detail"
        subtitle={detail?.id}
        onClose={() => setDetailOpen(false)}
        footer={
          detail?.status === "PENDING" ? (
            <>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => openReviewConfirmation(detail, "REJECT")}
              >
                Reject Action
              </button>
              <button
                type="button"
                className="btn btn-success"
                onClick={() => openReviewConfirmation(detail, "APPROVE")}
              >
                Approve Action
              </button>
            </>
          ) : detail?.status === "APPROVED" ? (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => void handleRevalidate(detail)}
              >
                Revalidate
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setExecuteTarget(detail)}
              >
                Execute Action
              </button>
            </>
          ) : null
        }
      >
        {detailLoading ? (
          <LoadingPanel message="Loading sanitized approval context..." />
        ) : detailError ? (
          <ErrorPanel message={detailError} />
        ) : detail ? (
          <>
            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Status</div>
                <div className="kv-val">
                  <Badge label={detail.status} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Tool</div>
                <div className="kv-val mono">{detail.tool_name}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Agent ID</div>
                <div className="kv-val mono">{detail.agent_id}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Risk Score</div>
                <div className="kv-val">
                  <RiskScoreBar score={detail.risk_score} level={detail.risk_level} />
                </div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Expires At</div>
                <div className="kv-val mono">{formatTimestamp(detail.expires_at)}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Intent Violation</div>
                <div className="kv-val mono">{detail.intent_violation_type || "None"}</div>
              </div>
            </div>

            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>
                Enriched Security Context
              </div>
              <div className="code-block">{detail.enriched_reason || detail.reason}</div>
            </div>

            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>
                Sanitized Tool Arguments
              </div>
              <pre className="code-block">{prettyJson(detail.arguments)}</pre>
            </div>

            {detail.risk_factors.length > 0 ? (
              <div>
                <div className="kv-label" style={{ marginBottom: 6 }}>
                  Risk Contributing Factors
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {detail.risk_factors.map((rf, idx) => (
                    <div key={idx} className="kv-item">
                      <div style={{ display: "flex", justifyContent: "space-between" }}>
                        <strong>{rf.title || rf.name || "Risk Factor"}</strong>
                        {rf.score_delta !== undefined ? (
                          <Badge label={`+${rf.score_delta}`} tone="orange" />
                        ) : null}
                      </div>
                      {rf.description ? (
                        <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                          {rf.description}
                        </div>
                      ) : null}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            {detail.revalidation_history.length > 0 ? (
              <div>
                <div className="kv-label" style={{ marginBottom: 6 }}>
                  Pre-Execution Revalidation History
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {detail.revalidation_history.map((rv) => (
                    <div key={rv.id} className="kv-item">
                      <div style={{ display: "flex", justifyContent: "space-between" }}>
                        <Badge
                          label={rv.passed ? "PASSED" : "FAILED"}
                          tone={rv.passed ? "success" : "danger"}
                        />
                        <span className="mono" style={{ color: "var(--text-muted)" }}>
                          {formatTimestamp(rv.revalidated_at)}
                        </span>
                      </div>
                      <div style={{ fontSize: 12, marginTop: 4 }}>{rv.reason || "—"}</div>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            {detail.execution_result ? (
              <div>
                <div className="kv-label" style={{ marginBottom: 6 }}>
                  Execution Result
                </div>
                <div className="code-block">{detail.execution_result}</div>
              </div>
            ) : null}
          </>
        ) : null}
      </DetailDrawer>

      <ConfirmModal
        open={Boolean(reviewModal)}
        title={
          reviewModal?.decision === "APPROVE"
            ? "Confirm Sensitive Action Approval"
            : "Confirm Sensitive Action Rejection"
        }
        onClose={() => setReviewModal(null)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              onClick={() => setReviewModal(null)}
              disabled={actionBusy}
            >
              Cancel
            </button>
            <button
              type="button"
              className={`btn ${reviewModal?.decision === "APPROVE" ? "btn-success" : "btn-danger"}`}
              onClick={() => void submitReview()}
              disabled={actionBusy || isSelfApproval || !reviewerId.trim()}
            >
              {actionBusy
                ? "Submitting..."
                : reviewModal?.decision === "APPROVE"
                  ? "Confirm Approve"
                  : "Confirm Reject"}
            </button>
          </>
        }
      >
        {reviewModal ? (
          <>
            <div className="alert-banner">
              <span style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                <span>
                  You are about to <strong>{reviewModal.decision}</strong> tool{" "}
                  <code className="mono">{reviewModal.approval.tool_name}</code> requested by{" "}
                  <code className="mono">{reviewModal.approval.agent_id}</code>.
                </span>
              </span>
            </div>

            <div className="kv-grid">
              <div className="kv-item">
                <div className="kv-label">Approval ID</div>
                <div className="kv-val mono">{reviewModal.approval.id}</div>
              </div>
              <div className="kv-item">
                <div className="kv-label">Risk Score</div>
                <div className="kv-val">
                  <RiskScoreBar
                    score={reviewModal.approval.risk_score}
                    level={reviewModal.approval.risk_level}
                  />
                </div>
              </div>
            </div>

            <div>
              <div className="kv-label" style={{ marginBottom: 6 }}>
                Sanitized Arguments
              </div>
              <pre className="code-block">{prettyJson(reviewModal.approval.arguments)}</pre>
            </div>

            <div>
              <label
                htmlFor="reviewer-id-input"
                className="kv-label"
                style={{ display: "block", marginBottom: 6 }}
              >
                Human Reviewer ID (required)
              </label>
              <input
                id="reviewer-id-input"
                type="text"
                className="input"
                style={{ width: "100%" }}
                value={reviewerId}
                onChange={(e) => setReviewerId(e.target.value)}
                placeholder="e.g. secops-lead"
              />
              {isSelfApproval ? (
                <div style={{ color: "var(--danger)", fontSize: 12, marginTop: 4 }}>
                  Self-approval is prohibited: reviewer ID must differ from the requesting agent ID.
                </div>
              ) : null}
            </div>

            <div>
              <label
                htmlFor="review-comment-input"
                className="kv-label"
                style={{ display: "block", marginBottom: 6 }}
              >
                Review Notes (optional)
              </label>
              <textarea
                id="review-comment-input"
                className="textarea"
                value={reviewComment}
                onChange={(e) => setReviewComment(e.target.value)}
                placeholder="Document justification for audit trail..."
              />
            </div>
          </>
        ) : null}
      </ConfirmModal>

      <ConfirmModal
        open={Boolean(executeTarget)}
        title="Confirm Approved Action Execution"
        onClose={() => setExecuteTarget(null)}
        footer={
          <>
            <button
              type="button"
              className="btn"
              onClick={() => setExecuteTarget(null)}
              disabled={actionBusy}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void confirmExecuteApproved()}
              disabled={actionBusy}
            >
              {actionBusy ? "Executing..." : "Execute Through Perimeter"}
            </button>
          </>
        }
      >
        {executeTarget ? (
          <>
            <p style={{ margin: 0, fontSize: 13 }}>
              Executing approval <code className="mono">{executeTarget.id}</code> will run{" "}
              <code className="mono">{executeTarget.tool_name}</code> through the AgentGuard
              perimeter with replay protection and pre-execution revalidation.
            </p>
            <pre className="code-block">{prettyJson(executeTarget.arguments)}</pre>
          </>
        ) : null}
      </ConfirmModal>
    </>
  );
};

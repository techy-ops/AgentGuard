"""Developer-friendly synchronous and asynchronous Python clients for AgentGuard."""

from typing import Any, Dict, List, Optional, Type, TypeVar
import httpx
from opentelemetry.propagate import inject as otel_inject

from agentguard_sdk.config import AgentGuardConfig
from agentguard_sdk.exceptions import (
    AgentGuardAPIError,
    AgentGuardAuthError,
    AgentGuardBlockedError,
    AgentGuardConnectionError,
    AgentGuardNotFoundError,
    AgentGuardValidationError,
)
from agentguard_sdk.models import (
    AgentRunResult,
    ApprovalRecord,
    PolicyRuleModel,
    TelemetrySummaryModel,
    TraceSpanModel,
)
from app.telemetry import generate_correlation_id, get_correlation_id, telemetry

T = TypeVar("T")


class _BaseClientMixin:
    """Shared request preparation and error-translation logic (zero duplication)."""

    def __init__(self, config: Optional[AgentGuardConfig] = None) -> None:
        self.config = config or AgentGuardConfig()

    def _build_headers(self, correlation_id: Optional[str] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": "application/json",
            **self.config.default_headers,
        }
        if self.config.api_key:
            headers["X-API-Key"] = self.config.api_key

        cid = correlation_id or self.config.correlation_id or get_correlation_id() or generate_correlation_id()
        headers["X-Correlation-ID"] = cid

        try:
            otel_inject(headers)
        except Exception:
            pass
        return headers

    @staticmethod
    def _clean_params(params: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in params.items() if v is not None}

    @staticmethod
    def _extract_error_detail(response: httpx.Response) -> str:
        try:
            payload = response.json()
            if isinstance(payload, dict) and "detail" in payload:
                return str(payload["detail"])
        except Exception:
            pass
        return response.text or f"HTTP {response.status_code}"

    def _raise_for_response(self, response: httpx.Response) -> None:
        if 200 <= response.status_code < 300:
            return
        detail = self._extract_error_detail(response)
        cid = response.headers.get("X-Correlation-ID")
        tid = response.headers.get("X-Trace-ID")

        if response.status_code in (401, 403):
            raise AgentGuardAuthError(detail, status_code=response.status_code, correlation_id=cid, trace_id=tid)
        if response.status_code == 404:
            raise AgentGuardNotFoundError(detail, status_code=404, correlation_id=cid, trace_id=tid)
        if response.status_code == 422:
            raise AgentGuardValidationError(detail, status_code=422, correlation_id=cid, trace_id=tid)
        raise AgentGuardAPIError(detail, status_code=response.status_code, correlation_id=cid, trace_id=tid)

    def _check_blocked(self, result: AgentRunResult, raise_on_block: Optional[bool]) -> AgentRunResult:
        should_raise = self.config.raise_on_block if raise_on_block is None else raise_on_block
        if should_raise and result.status == "blocked":
            raise AgentGuardBlockedError(
                "AgentGuard blocked the request.",
                reason=result.response,
                correlation_id=result.correlation_id,
                trace_id=result.trace_id,
            )
        return result


class AgentGuardClient(_BaseClientMixin):
    """Synchronous Python SDK client for AgentGuard APIs."""

    def __init__(
        self,
        config: Optional[AgentGuardConfig] = None,
        *,
        http_client: Optional[httpx.Client] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        super().__init__(config)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=self.config.base_url,
            timeout=self.config.timeout_seconds,
            transport=transport,
        )

    def __enter__(self) -> "AgentGuardClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> Any:
        cid = correlation_id or self.config.correlation_id or get_correlation_id() or generate_correlation_id()
        with telemetry.span(
            f"agentguard.sdk.{method.lower()}",
            attributes={
                "http.method": method,
                "http.route": path,
                "agentguard.correlation_id": cid,
            },
        ):
            headers = self._build_headers(correlation_id=cid)
            try:
                resp = self._client.request(
                    method=method,
                    url=path,
                    json=json_body,
                    params=self._clean_params(params or {}),
                    headers=headers,
                )
            except httpx.HTTPError as exc:
                raise AgentGuardConnectionError(
                    f"Failed connecting to AgentGuard gateway at {self.config.base_url}: {exc}",
                    correlation_id=headers.get("X-Correlation-ID"),
                ) from exc

            self._raise_for_response(resp)
            return resp.json()

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/health")

    def run(
        self,
        prompt: str,
        *,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        security_context: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
        raise_on_block: Optional[bool] = None,
    ) -> AgentRunResult:
        data = self._request(
            "POST",
            "/agent/run",
            json_body={
                "prompt": prompt,
                "agent_id": agent_id or self.config.agent_id,
                "session_id": session_id or self.config.session_id,
                "security_context": security_context,
            },
            correlation_id=correlation_id,
        )
        return self._check_blocked(AgentRunResult(**data), raise_on_block)

    def resume(
        self,
        approval_id: str,
        *,
        prompt: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> AgentRunResult:
        data = self._request(
            "POST",
            "/agent/resume",
            json_body={"approval_id": approval_id, "prompt": prompt},
            correlation_id=correlation_id,
        )
        return AgentRunResult(**data)

    def list_tools(self) -> List[Dict[str, Any]]:
        return self._request("GET", "/agent/tools")

    def list_policies(
        self,
        *,
        agent_id: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> List[PolicyRuleModel]:
        data = self._request(
            "GET",
            "/agent/policies",
            params={"agent_id": agent_id, "tool_name": tool_name},
        )
        return [PolicyRuleModel(**item) for item in data]

    def create_policy(
        self,
        *,
        agent_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        description: Optional[str] = None,
    ) -> PolicyRuleModel:
        data = self._request(
            "POST",
            "/agent/policies",
            json_body={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "decision": decision,
                "reason": reason,
                "description": description,
            },
        )
        return PolicyRuleModel(**data)

    def delete_policy(self, policy_id: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/agent/policies/{policy_id}")

    def scan_prompt(
        self,
        prompt: str,
        *,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/agent/security/scan-prompt",
            json_body={
                "prompt": prompt,
                "agent_id": agent_id or self.config.agent_id,
                "session_id": session_id or self.config.session_id,
            },
        )

    def scan_sensitive(
        self,
        *,
        text: Optional[str] = None,
        arguments: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/agent/security/sensitive-scan",
            json_body={"text": text, "arguments": arguments},
        )

    def evaluate_risk(
        self,
        *,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        security_context: Optional[Dict[str, Any]] = None,
        response_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/agent/security/evaluate-risk",
            json_body={
                "tool_name": tool_name,
                "arguments": arguments or {},
                "agent_id": agent_id or self.config.agent_id,
                "session_id": session_id or self.config.session_id,
                "security_context": security_context,
                "response_text": response_text,
            },
        )

    def verify_intent(
        self,
        *,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        user_prompt: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/agent/security/verify-intent",
            json_body={
                "tool_name": tool_name,
                "arguments": arguments or {},
                "user_prompt": user_prompt,
                "agent_id": agent_id or self.config.agent_id,
                "session_id": session_id or self.config.session_id,
            },
        )

    def list_approvals(self, *, status: Optional[str] = None) -> List[ApprovalRecord]:
        data = self._request("GET", "/agent/approvals", params={"status": status})
        return [ApprovalRecord(**item) for item in data]

    def review_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        reviewer_id: str,
        comment: Optional[str] = None,
    ) -> ApprovalRecord:
        data = self._request(
            "POST",
            f"/agent/approvals/{approval_id}/review",
            json_body={
                "decision": decision,
                "reviewer_id": reviewer_id,
                "comment": comment,
            },
        )
        return ApprovalRecord(**data)

    def revalidate_approval(self, approval_id: str) -> Dict[str, Any]:
        return self._request("POST", f"/agent/approvals/{approval_id}/revalidate")

    def execute_approved(self, approval_id: str) -> Dict[str, Any]:
        return self._request("POST", f"/agent/approvals/{approval_id}/execute")

    def get_audit_logs(
        self,
        *,
        session_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        return self._request(
            "GET",
            "/agent/audit-logs",
            params={
                "session_id": session_id,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "limit": limit,
            },
        )

    def get_summary(
        self,
        *,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "GET",
            "/agent/monitoring/summary",
            params={
                "agent_id": agent_id,
                "session_id": session_id,
                "start_time": start_time,
                "end_time": end_time,
            },
        )

    def get_activity(self, **params: Any) -> Dict[str, Any]:
        return self._request("GET", "/agent/monitoring/activity", params=params)

    def get_events(self, **params: Any) -> Dict[str, Any]:
        return self._request("GET", "/agent/monitoring/events", params=params)

    def get_telemetry_summary(self) -> TelemetrySummaryModel:
        data = self._request("GET", "/agent/monitoring/telemetry")
        return TelemetrySummaryModel(**data)

    def get_traces(
        self,
        *,
        correlation_id: Optional[str] = None,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[TraceSpanModel]:
        data = self._request(
            "GET",
            "/agent/monitoring/traces",
            params={
                "correlation_id": correlation_id,
                "session_id": session_id,
                "trace_id": trace_id,
                "limit": limit,
            },
        )
        return [TraceSpanModel(**item) for item in data.get("items", [])]


class AsyncAgentGuardClient(_BaseClientMixin):
    """Asynchronous Python SDK client for AgentGuard APIs."""

    def __init__(
        self,
        config: Optional[AgentGuardConfig] = None,
        *,
        http_client: Optional[httpx.AsyncClient] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        super().__init__(config)
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            base_url=self.config.base_url,
            timeout=self.config.timeout_seconds,
            transport=transport,
        )

    async def __aenter__(self) -> "AsyncAgentGuardClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> Any:
        cid = correlation_id or self.config.correlation_id or get_correlation_id() or generate_correlation_id()
        with telemetry.span(
            f"agentguard.sdk.{method.lower()}",
            attributes={
                "http.method": method,
                "http.route": path,
                "agentguard.correlation_id": cid,
            },
        ):
            headers = self._build_headers(correlation_id=cid)
            try:
                resp = await self._client.request(
                    method=method,
                    url=path,
                    json=json_body,
                    params=self._clean_params(params or {}),
                    headers=headers,
                )
            except httpx.HTTPError as exc:
                raise AgentGuardConnectionError(
                    f"Failed connecting to AgentGuard gateway at {self.config.base_url}: {exc}",
                    correlation_id=headers.get("X-Correlation-ID"),
                ) from exc

            self._raise_for_response(resp)
            return resp.json()

    async def health(self) -> Dict[str, Any]:
        return await self._request("GET", "/health")

    async def run(
        self,
        prompt: str,
        *,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        security_context: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
        raise_on_block: Optional[bool] = None,
    ) -> AgentRunResult:
        data = await self._request(
            "POST",
            "/agent/run",
            json_body={
                "prompt": prompt,
                "agent_id": agent_id or self.config.agent_id,
                "session_id": session_id or self.config.session_id,
                "security_context": security_context,
            },
            correlation_id=correlation_id,
        )
        return self._check_blocked(AgentRunResult(**data), raise_on_block)

    async def get_telemetry_summary(self) -> TelemetrySummaryModel:
        data = await self._request("GET", "/agent/monitoring/telemetry")
        return TelemetrySummaryModel(**data)

    async def get_traces(
        self,
        *,
        correlation_id: Optional[str] = None,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[TraceSpanModel]:
        data = await self._request(
            "GET",
            "/agent/monitoring/traces",
            params={
                "correlation_id": correlation_id,
                "session_id": session_id,
                "trace_id": trace_id,
                "limit": limit,
            },
        )
        return [TraceSpanModel(**item) for item in data.get("items", [])]

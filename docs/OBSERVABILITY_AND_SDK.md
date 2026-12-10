# AgentGuard Phase 4.3 — Observability & Developer Integration

## Overview

Phase 4.3 provides end-to-end OpenTelemetry observability, cross-layer correlation IDs, a typed Python SDK (`agentguard_sdk`), and context-aware LangGraph and FastMCP adapters while keeping all security enforcement deterministic and independent of telemetry.

---

## 1. OpenTelemetry Configuration

Configure observability via `.env` or environment variables:

```env
OTEL_ENABLED=true
OTEL_SERVICE_NAME=agentguard
OTEL_EXPORTER=memory        # Options: memory, console, otlp, none
OTEL_OTLP_ENDPOINT=         # Optional OTLP HTTP base URL (e.g. http://localhost:4318)
OTEL_CAPTURE_PAYLOADS=false # Strict default: raw prompts/args/secrets are never exported
```

### Traced Spans
- `agentguard.http.request` (extracts W3C `traceparent` and `X-Correlation-ID`)
- `agentguard.security.prompt_injection`
- `agentguard.security.intent_register`
- `agentguard.agent.session`
- `agentguard.langgraph.agent_node` & `agentguard.langgraph.tools_node`
- `agentguard.mcp.tool_call`
- `agentguard.tool.intercept`
  - `agentguard.security.risk_assess`
  - `agentguard.security.sensitive_data`
  - `agentguard.security.policy_eval`
  - `agentguard.tool.execute`
  - `agentguard.security.response_inspect`
- `agentguard.approval.create`, `agentguard.approval.review`, `agentguard.approval.revalidate`, `agentguard.approval.execute`

### Recorded Metrics
- `agentguard.sessions.total` (Counter)
- `agentguard.tool_calls.total` (Counter by `tool_name`, `decision`, `execution_status`, `agent_id`)
- `agentguard.blocked_calls.total` (Counter)
- `agentguard.errors.total` (Counter)
- `agentguard.approvals.total` (Counter)
- `agentguard.risk_signals.total` (Counter)
- `agentguard.tool_call.duration_ms` (Histogram)
- `agentguard.security_eval.duration_ms` (Histogram)
- `agentguard.risk_score` (Histogram)
- `agentguard.session.duration_ms` (Histogram)

Inspect live metrics and recent sanitized spans via:
- `GET /agent/monitoring/telemetry`
- `GET /agent/monitoring/traces?correlation_id=<id>&session_id=<id>`

---

## 2. Python SDK Quickstart

### Gateway Client (`AgentGuardClient` / `AsyncAgentGuardClient`)

```python
from agentguard_sdk import AgentGuardClient, AgentGuardConfig, AgentGuardBlockedError

config = AgentGuardConfig(
    base_url="http://127.0.0.1:8000",
    agent_id="support-bot-01",
    raise_on_block=True,
)

with AgentGuardClient(config) as client:
    try:
        res = client.run("Search emails for Q3 milestones", correlation_id="corr-req-42")
        print(res.status, res.correlation_id, res.trace_id)
    except AgentGuardBlockedError as exc:
        print(f"Blocked ({exc.correlation_id}): {exc.reason}")

    # Query correlated traces & audit logs
    traces = client.get_traces(correlation_id="corr-req-42")
    metrics = client.get_telemetry_summary()
```

### Async Client

```python
import asyncio
from agentguard_sdk import AsyncAgentGuardClient, AgentGuardConfig

async def main():
    async with AsyncAgentGuardClient(AgentGuardConfig()) as client:
        res = await client.run("Read file /data/reports/q3_summary.txt")
        print(res.response)

asyncio.run(main())
```

### LangGraph & MCP Embedded Integration

```python
from agentguard_sdk import (
    create_langgraph_tools,
    create_tool_adapter,
    guard_custom_tool,
    mcp_execution_context,
)
from app.mcp_server.server import mcp_server

# 1. Context-bound LangChain / LangGraph tools
tools = create_langgraph_tools(
    agent_id="research-agent",
    session_id="sess-100",
    correlation_id="corr-100",
)

# 2. FastMCP server calls with propagated identity & correlation
with mcp_execution_context(agent_id="ide-assistant", session_id="sess-mcp-1", correlation_id="corr-mcp-1"):
    # Calls inside this scope record agent_id="ide-assistant", session_id="sess-mcp-1", correlation_id="corr-mcp-1"
    pass

# 3. Protect any custom Python tool through AgentGuard SecurityInterceptor
output = guard_custom_tool(
    tool_name="custom_lookup",
    arguments={"target": "inventory"},
    executor=lambda args: f"lookup:{args['target']}",
    agent_id="custom-bot",
    correlation_id="corr-custom-1",
)
```

---

## 3. Privacy & Security Guarantees

- Telemetry never exports raw prompts, raw tool arguments, raw tool outputs, `X-API-Key`, or `one_time_auth_token`.
- Tool spans record only argument key names (`agentguard.arg_keys`), never raw values.
- Any error strings attached to spans are scrubbed via `sensitive_detector.mask_text`.
- Telemetry initialization and span recording are wrapped in fail-safe handlers so exporter errors never bypass policy enforcement.

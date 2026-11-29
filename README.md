# AgentGuard — AI Agent Security Gateway

AgentGuard is an AI Agent Security Gateway designed to govern, inspect, and enforce security policies over autonomous agent actions and tool calls.

This repository implements the complete **Phase 1: Foundation, Security Interception, Policy Engine & End-to-End Integration** (Phases 1.1 through 1.4).

---

## Architecture Overview (Phase 1.4)

```
                                      +-------------------------+
                                      |   HTTP Client / User    |
                                      +------------+------------+
                                                   |
                                                   v
                                      +-------------------------+
                                      |   FastAPI REST Gateway   |
                                      |      POST /agent/run    |
                                      |   POST /agent/resume    |
                                      |   GET /agent/audit-logs |
                                      |   GET /agent/policies   |
                                      |   GET /agent/approvals  |
                                      |   POST /approvals/...   |
                                      +------------+------------+
                                                   |
                                                   v
+-----------------------------------------------------------------------------------------------+
| LangGraph ReAct Agent                                                                         |
|                                                                                               |
|      +---------------+       needs tool?        +--------------------------+                  |
|      |  Agent Node   | -----------------------> |        Tools Node        |                  |
|      | (LLM Planner) | <----------------------- | (invoke_tool Gateway)    |                  |
|      +---------------+       tool result        +------------+-------------+                  |
+--------------------------------------------------------------|--------------------------------+
                                                               |
                                                               v
                                      +-----------------------------------------+
                                      |   AGENTGUARD SECURITY INTERCEPTOR       |
                                      |=========================================|
                                      | 1. Capture: agent_id, session_id, tool, |
                                      |    arguments, UTC timestamp, call_id    |
                                      | 2. Policy Evaluation: ALLOW, BLOCK,     |
                                      |    or REQUIRE_APPROVAL                  |
                                      | 3. Structured Logging & Audit Record    |
                                      | 4. Perimeter Context Token Authorization|
                                      +--------------------+--------------------+
                                                           |
                                                           v
                                      +-----------------------------------------+
                                      |        POLICY & DECISION ENGINE         |
                                      |-----------------------------------------|
                                      | - Agent Permissions (Tool-level RBAC)   |
                                      | - Deterministic Argument Validation     |
                                      | - Sensitive Action Gating (send_email)  |
                                      | - Fail-Closed Execution Controls        |
                                      +--------------------+--------------------+
                                                           |
                      +------------------------------------+------------------------------------+
                      |                                    |                                    |
            (ALLOW)   v                          (BLOCK)   v                 (REQUIRE_APPROVAL) v
   +-----------------------------+        +-----------------------------+        +-----------------------------+
   | Context-Token Authorization |        | Immediate Execution Halt    |        | SQLite Approvals Queue      |
   | Dispatch to FastMCP Tool    |        | Return structured error     |        | Human SecOps Review         |
   +--------------+--------------+        | Zero tool invocation        |        +--------------+--------------+
                  |                       +-----------------------------+                       |
                  v                                                              +--------------+--------------+
     +-------------------------+                                                 |                             |
     | Synthetic Mock DB       |                                      (APPROVE)  v                    (REJECT) v
     | (virtual emails & files)|                                  +-----------------------+     +-----------------------+
     +-------------------------+                                  | Token-Authorized Exec |     | Rejection Recorded    |
                                                                  | Replay Guard (1-time) |     | Execution Forbidden   |
                                                                  +-----------+-----------+     +-----------+-----------+
                                                                              |                             |
                                                                              +--------------+--------------+
                                                                                             |
                                                                                             v
                                                                                +-------------------------+
                                                                                | Agent Workflow Resume   |
                                                                                | Synthesizes final reply |
                                                                                +-------------------------+
```

---

## Directory Structure

```
AgentGuard/
├── app/
│   ├── __init__.py
│   ├── config.py                 # Pydantic Settings & environment variables
│   ├── main.py                   # FastAPI application setup and lifespan
│   ├── api/
│   │   ├── __init__.py
│   │   └── routes.py             # REST endpoints: /agent/run, /agent/resume, /tools, /audit-logs, /policies, /approvals
│   ├── interceptor/              # Security Interception Layer
│   │   ├── __init__.py
│   │   ├── models.py             # ToolCallContext, InterceptionDecision, AuditLogRecord
│   │   ├── interceptor.py        # SecurityInterceptor engine, execute_approved_action, & SecurityBypassError guard
│   │   ├── audit.py              # In-memory and SQLite audit log store
│   │   └── policy.py             # BasePolicy abstract contract
│   ├── policy/                   # Policy & Decision Engine
│   │   ├── __init__.py
│   │   ├── models.py             # PolicyRule, ArgumentRule, ApprovalRequest, ApprovalStatus
│   │   ├── engine.py             # PolicyEngine evaluating ALLOW, BLOCK, REQUIRE_APPROVAL
│   │   ├── validator.py          # Deterministic argument validation rules (path traversal, domain blacklist, bounds)
│   │   └── repository.py         # Persistent SQLite repository for policies, approvals, and audit logs
│   ├── mcp_server/
│   │   ├── __init__.py
│   │   ├── server.py             # FastMCP server instance and tool registrations
│   │   └── tools.py              # Synthetic tools: search_emails, read_file, send_email (with bypass guards)
│   ├── agent/
│   │   ├── __init__.py
│   │   ├── adapter.py            # FastMCP to LangChain adapter routing strictly through interceptor
│   │   ├── state.py              # LangGraph AgentState (messages, agent_id, session_id, security_context)
│   │   ├── graph.py              # Compiled LangGraph workflow (agent -> tools -> agent -> END)
│   │   └── llm.py                # LLM factory (ChatOpenAI with automatic offline mock fallback)
│   └── data/
│       ├── __init__.py
│       └── mock_db.py            # In-memory synthetic datastore for emails and virtual files
├── scripts/
│   ├── verify_phase1_1.py        # Phase 1.1 verification script
│   ├── verify_phase1_2.py        # Phase 1.2 interception verification script
│   ├── verify_phase1_3.py        # Phase 1.3 policy engine verification script
│   └── verify_phase1_4.py        # Phase 1.4 end-to-end pipeline verification script
├── tests/
│   ├── __init__.py
│   ├── test_e2e.py               # [PHASE 1.4] End-to-end integration tests (allow, block, approvals, timeout, replay)
│   ├── test_policy_engine.py     # Policy permissions, argument validation, & approval tests
│   ├── test_interception.py      # Bypass prevention, metadata capture, & audit tests
│   ├── test_mcp_tools.py         # Unit tests for mock tools & FastMCP server
│   ├── test_agent.py             # Integration tests for LangGraph agent
│   └── test_api.py               # REST API tests including policies, approvals, and execution
├── .env.example                  # Environment configuration template
├── .gitignore                    # Python gitignore (including *.db)
├── requirements.txt              # Project dependencies
├── README.md                     # Documentation
└── run.py                        # Server runner entrypoint
```

---

## Security Pipeline & End-to-End Lifecycle (Phase 1.4)

### 1. Unified Security Pipeline
Every tool request originating from the LangGraph agent follows a deterministic security pipeline:
$$\text{Request} \longrightarrow \text{Interceptor} \longrightarrow \text{Policy Evaluation} \longrightarrow \text{Decision} \longrightarrow \text{Execution / Approval Queue}$$

### 2. Decision Outcomes
- **`ALLOW`**: Call satisfies RBAC and argument rules. Executed under a single-use context token.
- **`BLOCK`**: Call violates RBAC (unauthorized tool) or argument rules (path traversal, blacklisted domain). Tool execution is strictly prevented (zero execution), and a structured `SECURITY_POLICY_VIOLATION` is returned.
- **`REQUIRE_APPROVAL`**: Call triggers sensitive action gating (e.g. `send_email`). Pauses agent execution, stores an `ApprovalRequest` in SQLite, and alerts the operator.

### 3. Complete Human Approval & Execution Lifecycle
1. **Approval Request**: Gated actions enter `PENDING` state with an expiry timeout.
2. **Anti-Self-Approval Guard**: Agents cannot approve their own actions. Calls from `reviewer_id == agent_id` fail with `403 Forbidden`.
3. **Operator Review**: Authorized humans approve (`APPROVE`) or reject (`REJECT`) via `POST /agent/approvals/{id}/review`.
4. **Authorized Execution**: Approved actions are executed via `POST /agent/approvals/{id}/execute` using single-use perimeter authorization tokens.
5. **Replay Attack Prevention**: An approved action can only be executed once. Subsequent attempts fail with `400 Bad Request` ("Replay attack prevented").
6. **Fail-Closed Timeout**: Requests not reviewed within `timeout_seconds` automatically expire to `TIMED_OUT`. Subsequent review or execution attempts are rejected.
7. **Agent Workflow Resumption**: `POST /agent/resume` injects approved execution results or operator rejection notices into the conversation history and invokes the LLM to synthesize the final response.

### 4. Persistent SQLite Storage & Complete Audit Trail
- All policies, argument validation rules, approval requests, and tool execution logs are stored in `agentguard.db`.
- Queryable via `GET /agent/audit-logs` by `session_id`, `agent_id`, or `tool_name`.

---

## REST API Reference

| Method | Path | Description |
|---|---|---|
| `POST` | `/agent/run` | Execute LangGraph agent (governed by AgentGuard perimeter). |
| `POST` | `/agent/resume` | Resume agent conversational flow post-approval or rejection. |
| `GET` | `/agent/tools` | List active tools and input schemas. |
| `GET` | `/agent/audit-logs` | Filter and query captured tool call audit logs. |
| `GET` | `/agent/policies` | List active policy rules. |
| `POST` | `/agent/policies` | Create or update a policy rule. |
| `DELETE` | `/agent/policies/{id}` | Delete a policy rule. |
| `GET` | `/agent/approvals` | List pending or reviewed human approval requests. |
| `POST` | `/agent/approvals/{id}/review` | Submit human operator decision (`APPROVE` or `REJECT`). |
| `POST` | `/agent/approvals/{id}/execute` | Execute an approved sensitive tool call under perimeter authorization. |
| `GET` | `/health` | Gateway, interceptor, and policy engine health. |

---

## Example Workflows

### 1. Allowed Tool Execution
```bash
curl -X POST http://127.0.0.1:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Search emails for security briefing", "agent_id": "auditor-agent"}'
```

### 2. Blocked Call (Path Traversal Attempt)
```bash
curl -X POST http://127.0.0.1:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Read file /data/policies/../../etc/passwd", "agent_id": "auditor-agent"}'
```

### 3. Sensitive Action (Approval -> Review -> Execute -> Resume)
```bash
# 1. Trigger sensitive action
curl -X POST http://127.0.0.1:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Send email to oncall@agentguard.local with system health update", "agent_id": "ops-agent"}'
# Returns approval_id: "appr-..."

# 2. Operator reviews and approves
curl -X POST http://127.0.0.1:8000/agent/approvals/<approval_id>/review \
  -H "Content-Type: application/json" \
  -d '{"decision": "APPROVE", "reviewer_id": "secops-lead", "comment": "Verified valid oncall recipient"}'

# 3. Execute approved action
curl -X POST http://127.0.0.1:8000/agent/approvals/<approval_id>/execute

# 4. Resume agent workflow
curl -X POST http://127.0.0.1:8000/agent/resume \
  -H "Content-Type: application/json" \
  -d '{"approval_id": "<approval_id>"}'
```

---

## Testing & Verification

### Pytest Test Suite (48 Tests)
Run all unit, integration, security, and end-to-end tests:
```bash
pytest -v
```

Test breakdown:
- `tests/test_e2e.py` (7 tests): Full end-to-end integration flows (allow, block, path traversal, malicious domain, approval review & execute, operator rejection, approval timeout fail-closed).
- `tests/test_policy_engine.py` (12 tests): RBAC permissions, argument validations, approval creation.
- `tests/test_interception.py` (8 tests): Perimeter bypass defense, token authorization, metadata capture.
- `tests/test_mcp_tools.py` (6 tests): Mock tools implementations and input validations.
- `tests/test_agent.py` (6 tests): LangGraph ReAct agent invocation and adapter.
- `tests/test_api.py` (9 tests): FastAPI REST endpoints, CRUD policies, audit logs.

### Live End-to-End Verification Script
Run the automated live verification script against a running gateway:
```bash
# Terminal 1: Start gateway
python run.py

# Terminal 2: Run Phase 1.4 verification
python scripts/verify_phase1_4.py
```
Verification checks:
1. System health check (`GET /health`).
2. Allowed tool execution (`search_emails` through FastMCP).
3. Unauthorized agent blocked (`restricted-agent` reading files).
4. Path traversal blocked (`read_file` with `..`).
5. Blacklisted email domain blocked (`attacker@evil.com`).
6. Sensitive action full lifecycle (`send_email` -> approval pause -> anti-self-approval guard -> operator approval -> authorized execution -> replay attack prevention -> agent resumption).
7. Operator rejection lifecycle (rejection -> execution forbidden -> agent notified).
8. Audit trail persistence (`GET /agent/audit-logs`).

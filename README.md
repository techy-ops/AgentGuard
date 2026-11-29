# AgentGuard — AI Agent Security Gateway

AgentGuard is an AI Agent Security Gateway designed to govern, inspect, and enforce security policies over autonomous agent actions and tool calls.

This repository implements **Phase 1.1 (Foundation & Agent Setup)**, **Phase 1.2 (Security Interception Layer)**, and **Phase 1.3 (Policy & Decision Engine)**.

---

## Architecture Overview (Phase 1.3)

```
                                      +-------------------------+
                                      |   HTTP Client / User    |
                                      +------------+------------+
                                                   |
                                                   v
                                      +-------------------------+
                                      |   FastAPI REST Gateway   |
                                      |      POST /agent/run    |
                                      |   GET /agent/audit-logs |
                                      |   GET /agent/policies   |
                                      |   GET /agent/approvals  |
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
                                      |     POLICY & DECISION ENGINE (1.3)      |
                                      |-----------------------------------------|
                                      | - Agent Permissions (Tool-level RBAC)   |
                                      | - Deterministic Argument Validation     |
                                      | - Sensitive Action Gating (send_email)  |
                                      +--------------------+--------------------+
                                                           |
                                              +------------+------------+
                                              |                         |
                               (ALLOW)        v                         v  (REQUIRE_APPROVAL)
                    +-----------------------------+       +-----------------------------+
                    | Context-Token Authorization |       | SQLite Approvals Queue      |
                    | Dispatch to MCP Tool        |       | Paused pending operator     |
                    +--------------+--------------+       | review via REST API         |
                                   |                      +-----------------------------+
                                   v
                      +-------------------------+
                      | In-Memory Synthetic DB  |
                      | (mock emails & files)   |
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
│   │   └── routes.py             # REST endpoints: /agent/run, /tools, /audit-logs, /policies, /approvals
│   ├── interceptor/              # [PHASE 1.2] Security Interception Layer
│   │   ├── __init__.py
│   │   ├── models.py             # ToolCallContext, InterceptionDecision, AuditLogRecord
│   │   ├── interceptor.py        # SecurityInterceptor engine & SecurityBypassError guard
│   │   ├── audit.py              # In-memory and SQLite audit log store
│   │   └── policy.py             # BasePolicy abstract contract
│   ├── policy/                   # [PHASE 1.3] Policy & Decision Engine
│   │   ├── __init__.py
│   │   ├── models.py             # PolicyRule, ArgumentRule, ApprovalRequest
│   │   ├── engine.py             # PolicyEngine evaluating ALLOW, BLOCK, REQUIRE_APPROVAL
│   │   ├── validator.py          # Deterministic argument validation rules
│   │   └── repository.py         # Persistent SQLite repository for policies & approvals
│   ├── mcp_server/
│   │   ├── __init__.py
│   │   ├── server.py             # FastMCP server instance and tool registrations
│   │   └── tools.py              # Synthetic tools: search_emails, read_file, send_email (with bypass guards)
│   ├── agent/
│   │   ├── __init__.py
│   │   ├── adapter.py            # FastMCP to LangChain adapter routing through interceptor
│   │   ├── state.py              # LangGraph AgentState (messages, agent_id, session_id, security_context)
│   │   ├── graph.py              # Compiled LangGraph workflow (agent -> tools -> agent -> END)
│   │   └── llm.py                # LLM factory (ChatOpenAI with automatic offline mock fallback)
│   └── data/
│       ├── __init__.py
│       └── mock_db.py            # In-memory synthetic datastore for emails and virtual files
├── scripts/
│   ├── verify_phase1_1.py        # Phase 1.1 verification script
│   ├── verify_phase1_2.py        # Phase 1.2 interception verification script
│   └── verify_phase1_3.py        # Phase 1.3 policy engine verification script
├── tests/
│   ├── __init__.py
│   ├── test_policy_engine.py     # [PHASE 1.3] Policy permissions, validation, & approval tests
│   ├── test_interception.py      # [PHASE 1.2] Bypass prevention, metadata capture, & audit tests
│   ├── test_mcp_tools.py         # Unit tests for mock tools & FastMCP server
│   ├── test_agent.py             # Integration tests for LangGraph agent
│   └── test_api.py               # REST API tests including policies and approvals
├── .env.example                  # Environment configuration template
├── .gitignore                    # Python gitignore (including *.db)
├── requirements.txt              # Project dependencies
├── README.md                     # Documentation
└── run.py                        # Server runner entrypoint
```

---

## Phase 1.3 Decision & Policy Engine Features

### 1. Three Security Decisions
- **`ALLOW`**: Call satisfies all agent permissions and argument constraints. Executed securely.
- **`BLOCK`**: Call violates policy (unauthorized tool, path traversal, blacklisted domain, etc.). Execution is immediately halted and returns a structured `SECURITY_POLICY_VIOLATION`.
- **`REQUIRE_APPROVAL`**: Call involves a sensitive action (e.g. `send_email`). Pauses execution, enqueues an `ApprovalRequest` in SQLite, and returns `status: "requires_approval"` with an `approval_id`.

### 2. Tool-Level Permissions (RBAC)
Configurable policies map agent identities to tool decisions:
- Pre-configured agent permissions:
  - `*` (Default): `search_emails` (ALLOW), `read_file` (ALLOW), `send_email` (REQUIRE_APPROVAL).
  - `restricted-agent`: `read_file` (BLOCK), `send_email` (BLOCK).
  - `admin-agent`: `send_email` (ALLOW - pre-approved administrative access).

### 3. Deterministic Argument Validation
- **Path Traversal Protection (`read_file`)**:
  - Forbids path traversal sequences (`..`, `../`, `..\\`).
  - Restricts virtual paths to the permitted directory (`/data/`).
- **Email Validation & Domain Blacklisting (`send_email`)**:
  - Enforces valid email syntax (`user@domain.ext`).
  - Rejects malicious domains (`@evil.com`, `@attacker.local`, `@blacklisted.net`).
  - Enforces non-empty subject lines.
- **Query & Limit Bounds (`search_emails`)**:
  - Enforces maximum character limits (150 chars).
  - Enforces limit boundaries ($1 \le limit \le 50$).

### 4. Human Approval Workflow & Anti-Self-Approval Guard
- Sensitive calls pause execution and register a record in the `approvals` table.
- Operators review requests via `POST /agent/approvals/{approval_id}/review`.
- **Security Rule**: Agents are strictly forbidden from approving their own actions. Attempted self-approval returns `403 Forbidden`.

### 5. Persistent SQLite Storage
Policies, argument validation rules, human approval requests, and audit logs are persisted in a local SQLite database (`agentguard.db`), configured via `Settings.database_path`.

---

## REST Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/agent/run` | Execute LangGraph agent (governed by Policy Engine). |
| `GET` | `/agent/tools` | List active tools and input schemas. |
| `GET` | `/agent/audit-logs` | Filter and query captured tool call audit logs. |
| `GET` | `/agent/policies` | List active policy rules. |
| `POST` | `/agent/policies` | Create or update a policy rule. |
| `DELETE` | `/agent/policies/{id}` | Delete a policy rule. |
| `GET` | `/agent/approvals` | List pending or reviewed human approval requests. |
| `POST` | `/agent/approvals/{id}/review` | Operator decision (`APPROVE` or `REJECT`). |
| `GET` | `/health` | Gateway, interceptor, and policy engine health. |

---

## Testing & Verification

Run the full pytest suite (41 tests):
```bash
pytest -v
```

Run the live Phase 1.3 verification script against a running gateway:
```bash
# Terminal 1:
python run.py

# Terminal 2:
python scripts/verify_phase1_3.py
```
Verification checks:
1. System health reports `policy_engine_active: true`.
2. Authorized tool execution (`ALLOW`).
3. Unauthorized agent tool execution (`BLOCK`).
4. Path traversal argument rejection (`BLOCK`).
5. Sensitive action gating (`REQUIRE_APPROVAL`).
6. Agent self-approval attempt (`403 Forbidden`).
7. Human operator approval review (`APPROVED`).

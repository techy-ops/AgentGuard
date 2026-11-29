# AgentGuard — AI Agent Security Gateway

AgentGuard is an AI Agent Security Gateway designed to govern, inspect, and enforce security policies over autonomous agent actions and tool calls.

This repository implements **Phase 1.1 (Foundation & Agent Setup)** and **Phase 1.2 (Security Interception Layer)**.

---

## Architecture Overview (Phase 1.2)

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
                                      | 2. Policy Evaluation (Phase 1.3 ready)  |
                                      | 3. Structured Logging & Audit Record    |
                                      | 4. Perimeter Context Token Authorization|
                                      +--------------------+--------------------+
                                                           |
                                  Authorized Token Context | (Direct execution without token
                                                           |  is BLOCKED by SecurityBypassError)
                                                           v
                                              +-------------------------+
                                              |    MCP Tool Registry    |
                                              | (FastMCP / Tool Impls)  |
                                              +------------+------------+
                                                           |
                                 +-------------------------+-------------------------+
                                 |                         |                         |
                                 v                         v                         v
                       +-------------------+     +-------------------+     +-------------------+
                       |   search_emails   |     |     read_file     |     |    send_email     |
                       +---------+---------+     +---------+---------+     +---------+---------+
                                 |                         |                         |
                                 +-------------------------+-------------------------+
                                                           |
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
│   │   └── routes.py             # REST endpoints: /agent/run, /agent/tools, /agent/audit-logs, /health
│   ├── interceptor/              # [PHASE 1.2] Security Interception Layer
│   │   ├── __init__.py
│   │   ├── models.py             # ToolCallContext, InterceptionDecision, AuditLogRecord
│   │   ├── interceptor.py        # SecurityInterceptor engine & SecurityBypassError guard
│   │   ├── audit.py              # In-memory thread-safe AuditStore and structured logger
│   │   └── policy.py             # BasePolicy contract ready for Phase 1.3 Policy Engine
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
│   └── verify_phase1_2.py        # Phase 1.2 interception verification script
├── tests/
│   ├── __init__.py
│   ├── test_interception.py      # [PHASE 1.2] Bypass prevention, metadata capture, & audit tests
│   ├── test_mcp_tools.py         # Unit tests for mock tools & FastMCP server
│   ├── test_agent.py             # Integration tests for LangGraph agent
│   └── test_api.py               # REST API tests including audit logs
├── .env.example                  # Environment configuration template
├── .gitignore                    # Python gitignore
├── requirements.txt              # Project dependencies
├── README.md                     # Documentation
└── run.py                        # Server runner entrypoint
```

---

## Phase 1.2 Security Features

### 1. Mandatory Interception & Bypass Prevention
Every tool call is wrapped inside the `SecurityInterceptor`. If any caller attempts to invoke tool implementations directly (e.g. `search_emails_impl(...)`) without passing through the interceptor, a `SecurityBypassError` is immediately raised:
```python
from app.mcp_server.tools import search_emails_impl

# This raises SecurityBypassError:
search_emails_impl("security")
# SecurityBypassError: Direct execution of tool 'search_emails' forbidden. All tool calls must be routed through AgentGuard Security Interceptor.
```

### 2. Context Metadata Capture
The interceptor captures and logs the following execution context for every single tool request:
- `call_id`: Unique identifier for the invocation event.
- `agent_id`: Identifier of the calling agent (e.g. `agentguard-agent` or custom ID).
- `session_id`: Session or trace identifier for correlation across turns.
- `tool_name`: Name of the MCP tool (`search_emails`, `read_file`, `send_email`).
- `arguments`: Complete dictionary of tool arguments.
- `timestamp`: UTC ISO 8601 timestamp.
- `security_context`: Upstream caller credentials, user roles, or tenant context.

### 3. Structured Logging & Audit Trail
Every tool request and execution outcome is logged via Python's standard `logging` and recorded in a queryable in-memory ledger (`AuditStore`).
Audit logs can be retrieved programmatically or through the REST API:
```bash
curl "http://localhost:8000/agent/audit-logs?session_id=sess-12345"
```

### 4. Phase 1.3 Policy Engine Readiness
The interceptor uses an extensible `BasePolicy` contract:
```python
class BasePolicy(ABC):
    @abstractmethod
    def evaluate(self, context: ToolCallContext) -> InterceptionDecision:
        pass
```
Custom security rules, rate limiters, DLP checks, and prompt injection filters can be registered via `interceptor.register_policy(policy)` without modifying agent or tool logic.

---

## Setup & Execution

### 1. Environment Setup
```bash
python -m venv .venv
# Activate:
.venv\Scripts\activate   # Windows
source .venv/bin/activate # Linux / macOS

pip install -r requirements.txt
cp .env.example .env
```

### 2. Running the FastAPI Gateway
```bash
python run.py
```
API runs on `http://localhost:8000`. Interactive docs at `http://localhost:8000/docs`.

### 3. Running Tests
```bash
pytest -v
```
All 27 unit and integration tests will execute (interception layer, bypass prevention, MCP tools, LangGraph agent, and REST API).

### 4. Live End-to-End Verification
With the server running in one terminal, run:
```bash
python scripts/verify_phase1_2.py
```
This script tests:
1. Attempting direct tool bypass (asserts `SecurityBypassError` is raised).
2. Health check inspection (`interceptor_active: True`).
3. Running an agent query via `POST /agent/run` with `agent_id` and `session_id`.
4. Querying `GET /agent/audit-logs` and asserting all execution metadata was captured.

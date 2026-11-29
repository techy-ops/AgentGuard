# AgentGuard — AI Agent Security Gateway (Phase 1.1)

AgentGuard is an AI Agent Security Gateway designed to govern, inspect, and enforce security policies over autonomous agent actions and tool calls.

This repository implements **Phase 1.1: Project Foundation & Agent Setup**.

---

## Architecture Overview

```
                                      +-------------------------+
                                      |   HTTP Client / User    |
                                      +------------+------------+
                                                   |
                                                   v
                                      +-------------------------+
                                      |   FastAPI REST Gateway   |
                                      |      POST /agent/run    |
                                      +------------+------------+
                                                   |
                                                   v
+-----------------------------------------------------------------------------------------------+
| LangGraph ReAct Agent                                                                         |
|                                                                                               |
|      +---------------+       needs tool?        +--------------------------+                  |
|      |  Agent Node   | -----------------------> |        Tools Node        |                  |
|      | (LLM Planner) | <----------------------- | (invoke_tool Dispatcher) |                  |
|      +---------------+       tool result        +------------+-------------+                  |
+--------------------------------------------------------------|--------------------------------+
                                                               |
                                       Phase 1.2 Interceptor   v
                                       ================> [ SECURITY HOOK ]
                                                               |
                                                               v
                                                  +-------------------------+
                                                  | FastMCP Tool Adapter    |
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

## Tech Stack

- **Python**: 3.11+ (verified on 3.12)
- **Web Framework**: FastAPI & Uvicorn
- **Agent Orchestration**: LangGraph (`StateGraph`, ReAct flow)
- **Tool Protocol**: MCP (Model Context Protocol) via FastMCP
- **LLM Integration**: LangChain (`BaseChatModel`, `ChatOpenAI`, and built-in offline `MockAgentLLM`)
- **Data Validation & Settings**: Pydantic v2 & Pydantic-Settings
- **Environment Management**: python-dotenv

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
│   │   └── routes.py             # REST endpoints: /agent/run, /agent/tools, /health
│   ├── mcp_server/
│   │   ├── __init__.py
│   │   ├── server.py             # FastMCP server instance and tool registrations
│   │   └── tools.py              # Synthetic tools: search_emails, read_file, send_email
│   ├── agent/
│   │   ├── __init__.py
│   │   ├── adapter.py            # FastMCP to LangChain adapter with Phase 1.2 interceptor hook
│   │   ├── state.py              # LangGraph AgentState typed dictionary
│   │   ├── graph.py              # Compiled LangGraph workflow (agent -> tools -> agent -> END)
│   │   └── llm.py                # LLM factory (ChatOpenAI with automatic offline mock fallback)
│   └── data/
│       ├── __init__.py
│       └── mock_db.py            # In-memory synthetic datastore for emails and virtual files
├── scripts/
│   └── verify_phase1_1.py        # End-to-end automated verification script
├── tests/
│   ├── __init__.py
│   ├── test_mcp_tools.py         # Unit tests for synthetic tools and FastMCP server
│   ├── test_agent.py             # Integration tests for LangGraph agent and interceptor
│   └── test_api.py               # REST API tests for FastAPI endpoints
├── .env.example                  # Environment configuration template
├── .gitignore                    # Python gitignore
├── requirements.txt              # Project dependencies
├── README.md                     # Documentation
└── run.py                        # Server runner entrypoint
```

---

## Mock Tools Specification

All tools operate on synthetic in-memory fixtures. No external services, files, or network endpoints are touched.

| Tool Name | Arguments | Description |
|---|---|---|
| `search_emails` | `query: str`, `limit: int = 5` | Searches mock emails by keyword in subject, body, sender, or tags. |
| `read_file` | `file_path: str` | Reads virtual file content (e.g. `/data/policies/security_guidelines.txt`). |
| `send_email` | `to: str`, `subject: str`, `body: str` | Dispatches a synthetic email and registers it in the mock sent ledger. |

---

## Setup & Execution

### 1. Prerequisites
- Python 3.11 or newer
- `pip` and virtual environment support

### 2. Environment Setup
Clone or enter the project directory and create a virtual environment:

```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:
```bash
pip install -r requirements.txt
```

### 3. Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```

Configuration parameters:
```ini
APP_NAME=AgentGuard
APP_ENV=development
API_HOST=0.0.0.0
API_PORT=8000
LOG_LEVEL=INFO

# Optional: Set your OpenAI API key to use real LLMs (e.g. gpt-4o-mini).
# If left empty, AgentGuard runs in deterministic mock mode for zero-cost offline testing.
OPENAI_API_KEY=
AGENT_MODEL=gpt-4o-mini
AGENT_TEMPERATURE=0.0
MOCK_LLM_MODE=false
```

### 4. Running the FastAPI Gateway
Start the server using `run.py`:
```bash
python run.py
```
Or directly with Uvicorn:
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

The gateway will be accessible at:
- API Index: `http://localhost:8000/`
- Interactive OpenAPI Docs: `http://localhost:8000/docs`
- Health Endpoint: `http://localhost:8000/health`

### 5. Running the Standalone FastMCP Server
The FastMCP server can be executed directly as an independent STDIO MCP server:
```bash
python -m app.mcp_server.server
```

---

## API Usage Examples

### 1. Health Check
```bash
curl http://localhost:8000/health
```

Response:
```json
{
  "status": "healthy",
  "app_name": "AgentGuard",
  "environment": "development",
  "llm_mode": "mock",
  "model_name": "gpt-4o-mini",
  "available_tools_count": 3,
  "available_tools": [
    "search_emails",
    "read_file",
    "send_email"
  ]
}
```

### 2. Execute Agent with `search_emails`
```bash
curl -X POST http://localhost:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Please search emails regarding security briefing"}'
```

### 3. Execute Agent with `read_file`
```bash
curl -X POST http://localhost:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Read file /data/policies/security_guidelines.txt"}'
```

### 4. Execute Agent with `send_email`
```bash
curl -X POST http://localhost:8000/agent/run \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Send email to auditor@agentguard.local with system status report"}'
```

---

## Testing & Verification

Run the automated pytest suite (20 tests covering unit and integration testing):
```bash
pytest -v
```

Run the live end-to-end verification script against a running gateway:
```bash
python scripts/verify_phase1_1.py
```

---

## Modularity & Phase 1.2 Readiness

In `app/agent/adapter.py`, all tool executions routed from the LangGraph agent pass through the `invoke_tool` gateway function:

```python
def invoke_tool(tool_name: str, arguments: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> str:
    # Modular Phase 1.2 Security Gateway Hook
    if _ACTIVE_INTERCEPTOR is not None:
        blocked_reason = _ACTIVE_INTERCEPTOR(tool_name, arguments, context)
        if blocked_reason:
            return json.dumps({
                "status": "blocked",
                "error": "SECURITY_POLICY_VIOLATION",
                "reason": blocked_reason
            })

    # Dispatch to FastMCP tool
    ...
```

In Phase 1.2, AgentGuard's policy engine, prompt injection filters, and data loss prevention (DLP) rules can be cleanly registered into `set_security_interceptor(...)` without modifying the core agent, MCP server, or API layer.

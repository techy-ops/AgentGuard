"""Main FastAPI application entrypoint for AgentGuard.

Initializes the FastAPI application, registers middleware, includes API routes,
and sets up application lifespan logging.
"""

from contextlib import asynccontextmanager
import logging
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings, setup_logging
from app.api.routes import router as api_router
from app.api.monitoring import monitoring_router
from app.agent.adapter import get_langchain_tools

setup_logging()
logger = logging.getLogger("agentguard.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan context manager for startup and shutdown routines."""
    tools = get_langchain_tools()
    tool_names = [t.name for t in tools]
    logger.info("==================================================")
    logger.info(" Starting %s (Env: %s)", settings.app_name, settings.app_env)
    logger.info(" LLM Mode: %s (Model: %s)", "MOCK" if settings.is_mock_llm else "OPENAI", settings.agent_model)
    logger.info(" Registered MCP Tools (%d): %s", len(tool_names), ", ".join(tool_names))
    logger.info(" Gateway ready at http://%s:%d", settings.api_host, settings.api_port)
    logger.info("==================================================")
    yield
    logger.info("Shutting down %s...", settings.app_name)


def create_app() -> FastAPI:
    """FastAPI application factory."""
    app = FastAPI(
        title="AgentGuard Gateway",
        description=(
            "AgentGuard Phase 1.1: AI Agent Security Gateway Foundation. "
            "Integrates FastAPI, LangGraph, and FastMCP tools."
        ),
        version="0.1.0",
        lifespan=lifespan
    )

    # Enable CORS for frontend or external client testing
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Mount API routes
    app.include_router(api_router)
    app.include_router(monitoring_router)

    @app.get("/", summary="Root Index")
    async def root():
        return {
            "name": "AgentGuard Security Gateway",
            "phase": "4.2 - Security Dashboard & Monitoring",
            "docs_url": "/docs",
            "health_url": "/health",
            "agent_endpoint": "/agent/run",
            "dashboard_url": "/dashboard"
        }

    # Serve Phase 4.2 Security Dashboard if built assets exist
    frontend_dist = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    assets_dir = frontend_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/dashboard/assets", StaticFiles(directory=str(assets_dir)), name="dashboard-assets")

    @app.get("/dashboard", include_in_schema=False)
    @app.get("/dashboard/{full_path:path}", include_in_schema=False)
    async def serve_dashboard(full_path: str = ""):
        index_file = frontend_dist / "index.html"
        if not index_file.is_file():
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Dashboard assets are not built. Run 'npm run build' in frontend/."
                },
            )
        if full_path:
            candidate = (frontend_dist / full_path).resolve()
            if (
                candidate.is_file()
                and frontend_dist.resolve() in candidate.parents
            ):
                return FileResponse(str(candidate))
        return FileResponse(str(index_file))

    return app


app = create_app()

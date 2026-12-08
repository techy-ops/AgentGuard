"""Backend integration tests for serving the Phase 4.2 Security Dashboard."""

from pathlib import Path
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_root_json_preserved_with_dashboard_link():
    """Verify GET / still returns gateway JSON metadata."""
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "AgentGuard Security Gateway"
    assert data["dashboard_url"] == "/dashboard"


def test_dashboard_html_served_when_built():
    """Verify GET /dashboard serves the compiled Phase 4.2 dashboard entrypoint."""
    dist_index = Path(__file__).resolve().parent.parent / "frontend" / "dist" / "index.html"
    assert dist_index.is_file(), "frontend/dist/index.html must be built"

    resp = client.get("/dashboard")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert "AgentGuard" in resp.text

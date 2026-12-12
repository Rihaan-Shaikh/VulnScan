# ============================================================
# Health & Readiness Endpoint Tests
# ============================================================

from unittest.mock import MagicMock, patch

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_liveness(client: AsyncClient):
    """Test /health endpoint returns service metadata and 200 OK."""
    response = await client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["data"]["app"] == "VulnScan"
    assert data["data"]["status"] == "healthy"


@pytest.mark.asyncio
async def test_health_live_probe(client: AsyncClient):
    """Test /health/live probe returns alive status."""
    response = await client.get("/health/live")
    assert response.status_code == 200
    data = response.json()
    assert data["data"]["alive"] is True


@pytest.mark.asyncio
async def test_health_readiness_response_structure(client: AsyncClient):
    """Test /health/ready checks dependencies and returns structured status."""
    response = await client.get("/health/ready")
    # Response code is either 200 (if dependencies connected) or 503 (if dependencies unavailable)
    assert response.status_code in (200, 503)
    data = response.json()
    assert "database" in data["data"]
    assert "redis" in data["data"]
    assert "ready" in data["data"]


@pytest.mark.asyncio
async def test_health_readiness_reports_connected_celery_workers(client: AsyncClient):
    """Test /health/ready reports workers=connected when Celery inspect ping responds."""
    mock_inspect = MagicMock()
    mock_inspect.ping.return_value = {"celery@worker-1": {"ok": "pong"}}

    with patch("backend.app.workers.celery_app.celery_app.control.inspect", return_value=mock_inspect):
        response = await client.get("/health/ready")

    assert response.status_code in (200, 503)
    data = response.json()
    assert data["data"]["workers"] == "connected"

"""
Integration tests — end-to-end proxy pipeline without hitting a real LLM.
Uses FastAPI's TestClient to test the full request lifecycle.
"""

import pytest
from fastapi.testclient import TestClient

from src.api.main import app


@pytest.fixture
def client():
    """Create a test client for the FastAPI app."""
    with TestClient(app) as c:
        yield c


class TestHealthEndpoint:

    def test_health_check(self, client):
        response = client.get("/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "active_detectors" in data
        assert "regex" in data["active_detectors"]


class TestChatCompletionsEndpoint:
    """
    These tests verify the request processing pipeline.
    They will fail with 502 (no upstream LLM) but we can verify
    PII detection happened by checking logs / using mocks.

    TODO: Add httpx mock to simulate LLM responses for full E2E testing.
    """

    def test_request_schema_validation(self, client):
        """Invalid request body should return 422."""
        response = client.post(
            "/v1/chat/completions",
            json={"invalid": "body"},
        )
        assert response.status_code == 422

    def test_valid_request_structure(self, client):
        """Valid request should be accepted (will fail at upstream call)."""
        response = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4",
                "messages": [
                    {"role": "user", "content": "Hello, world!"}
                ],
            },
        )
        # Will be 502 (no upstream) or 400 (no API key) — not 422
        assert response.status_code != 422

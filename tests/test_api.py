"""API endpoint tests for LinkRakshak."""
import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, AsyncMock


class TestHealthEndpoints:
    """Test health and info endpoints."""

    def test_health_check(self, client: TestClient):
        """Test health check endpoint."""
        response = client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data
        assert "engines_available" in data

    def test_list_engines(self, client: TestClient):
        """Test engines list endpoint."""
        response = client.get("/api/engines")
        assert response.status_code == 200
        data = response.json()
        assert "available" in data
        assert "configured" in data


class TestScanEndpoints:
    """Test scan endpoints."""

    def test_scan_invalid_url(self, client: TestClient):
        """Test scan with invalid URL."""
        response = client.post("/api/scan", json={"url": "not-a-url"})
        assert response.status_code == 422  # Validation error

    def test_scan_valid_url_no_engines(self, client: TestClient):
        """Test scan with valid URL but no engines configured."""
        with patch("app.api.routes.scanner_manager") as mock_manager:
            mock_manager.get_available_engines.return_value = []
            mock_manager.scan_url = AsyncMock(return_value=None)

            # We need to mock the actual scan_url to return a proper response
            from app.models.scan import ScanResponse, ThreatLevel, ScanEngine
            mock_response = ScanResponse(
                url="https://example.com",
                overall_threat_level=ThreatLevel.UNKNOWN,
                risk_score=0,
                engines_scanned=[],
                engine_results=[],
                summary="No scan engines configured"
            )
            mock_manager.scan_url.return_value = mock_response

            response = client.post("/api/scan", json={"url": "https://example.com"})
            assert response.status_code == 200
            data = response.json()
            assert data["overall_threat_level"] == "unknown"

    def test_home_page(self, client: TestClient):
        """Test home page loads."""
        response = client.get("/")
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "LinkRakshak" in response.text


class TestWebFormScan:
    """Test web form scanning."""

    def test_scan_form_get(self, client: TestClient):
        """Test scan form page."""
        response = client.get("/")
        assert response.status_code == 200

    def test_scan_form_post_invalid(self, client: TestClient):
        """Test scan form with invalid URL."""
        response = client.post("/scan", data={"url": "invalid"})
        assert response.status_code == 200  # Returns HTML error
        assert "Invalid URL" in response.text or "error" in response.text.lower()
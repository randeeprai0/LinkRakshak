"""Model tests."""
import pytest
from pydantic import HttpUrl, ValidationError
from app.models.scan import (
    ThreatLevel,
    ScanEngine,
    EngineResult,
    ScanRequest,
    ScanResponse,
    ScanHistoryItem,
    HealthCheck
)
from datetime import datetime


class TestThreatLevel:
    """Test ThreatLevel enum."""

    def test_threat_levels(self):
        assert ThreatLevel.CLEAN == "clean"
        assert ThreatLevel.LOW == "low"
        assert ThreatLevel.MEDIUM == "medium"
        assert ThreatLevel.HIGH == "high"
        assert ThreatLevel.CRITICAL == "critical"
        assert ThreatLevel.UNKNOWN == "unknown"


class TestScanEngine:
    """Test ScanEngine enum."""

    def test_engines(self):
        assert ScanEngine.VIRUSTOTAL == "virustotal"
        assert ScanEngine.GOOGLE_SAFE_BROWSING == "google_safe_browsing"
        assert ScanEngine.URLSCAN == "urlscan"
        assert ScanEngine.ABUSEIPDB == "abuseipdb"
        assert ScanEngine.HYBRID_ANALYSIS == "hybrid_analysis"


class TestEngineResult:
    """Test EngineResult model."""

    def test_create_result(self):
        result = EngineResult(
            engine=ScanEngine.VIRUSTOTAL,
            threat_level=ThreatLevel.CLEAN,
            detected=False,
            details={"test": "data"},
            scan_time_ms=100
        )
        assert result.engine == ScanEngine.VIRUSTOTAL
        assert result.threat_level == ThreatLevel.CLEAN
        assert result.detected is False
        assert result.details == {"test": "data"}
        assert result.scan_time_ms == 100

    def test_result_with_error(self):
        result = EngineResult(
            engine=ScanEngine.URLSCAN,
            threat_level=ThreatLevel.UNKNOWN,
            detected=False,
            error="API key not configured"
        )
        assert result.error == "API key not configured"


class TestScanRequest:
    """Test ScanRequest model."""

    def test_valid_url(self):
        request = ScanRequest(url="https://example.com")
        assert str(request.url) == "https://example.com/"

    def test_valid_url_with_path(self):
        request = ScanRequest(url="https://example.com/path?query=1")
        assert str(request.url) == "https://example.com/path?query=1"

    def test_invalid_url(self):
        with pytest.raises(ValidationError):
            ScanRequest(url="not-a-url")

    def test_force_refresh(self):
        request = ScanRequest(url="https://example.com", force_refresh=True)
        assert request.force_refresh is True


class TestScanResponse:
    """Test ScanResponse model."""

    def test_create_response(self):
        response = ScanResponse(
            url="https://example.com",
            overall_threat_level=ThreatLevel.CLEAN,
            risk_score=0,
            engines_scanned=[ScanEngine.VIRUSTOTAL],
            engine_results=[],
            summary="Test summary"
        )
        assert response.is_safe is True
        assert response.threat_count == 0

    def test_response_with_threats(self):
        engine_result = EngineResult(
            engine=ScanEngine.VIRUSTOTAL,
            threat_level=ThreatLevel.HIGH,
            detected=True,
            details={"malicious": 3}
        )
        response = ScanResponse(
            url="https://malicious.com",
            overall_threat_level=ThreatLevel.HIGH,
            risk_score=75,
            engines_scanned=[ScanEngine.VIRUSTOTAL],
            engine_results=[engine_result],
            summary="Threat detected"
        )
        assert response.is_safe is False
        assert response.threat_count == 1

    def test_risk_score_bounds(self):
        with pytest.raises(ValidationError):
            ScanResponse(
                url="https://example.com",
                overall_threat_level=ThreatLevel.CLEAN,
                risk_score=101,  # Invalid: > 100
                engines_scanned=[],
                engine_results=[],
                summary="Test"
            )

        with pytest.raises(ValidationError):
            ScanResponse(
                url="https://example.com",
                overall_threat_level=ThreatLevel.CLEAN,
                risk_score=-1,  # Invalid: < 0
                engines_scanned=[],
                engine_results=[],
                summary="Test"
            )


class TestScanHistoryItem:
    """Test ScanHistoryItem model."""

    def test_create_history_item(self):
        item = ScanHistoryItem(
            scan_id="test-id",
            url="https://example.com",
            overall_threat_level=ThreatLevel.CLEAN,
            risk_score=0,
            scanned_at=datetime.utcnow(),
            threat_count=0
        )
        assert item.scan_id == "test-id"
        assert item.url == "https://example.com"


class TestHealthCheck:
    """Test HealthCheck model."""

    def test_create_health_check(self):
        health = HealthCheck(
            status="healthy",
            version="1.0.0",
            engines_available={"virustotal": True},
            cache_connected=True
        )
        assert health.status == "healthy"
        assert health.version == "1.0.0"
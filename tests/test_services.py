"""Service layer tests."""
import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from app.models.scan import (
    ThreatLevel,
    ScanEngine,
    EngineResult,
    ScanRequest
)
from app.services.manager import ScannerManager
from app.services.virustotal import VirusTotalScanner
from app.services.google_safe_browsing import GoogleSafeBrowsingScanner
from app.services.urlscan import URLScanScanner
from app.services.abuseipdb import AbuseIPDBScanner


class TestScannerManager:
    """Test ScannerManager."""

    @pytest.fixture
    def manager(self):
        """Create a fresh manager for each test."""
        return ScannerManager()

    def test_get_available_engines_empty(self, manager):
        """Test getting engines when none configured."""
        # All scanners return False for is_configured by default
        engines = manager.get_available_engines()
        assert engines == []

    def test_calculate_overall_threat_clean(self, manager):
        """Test threat calculation with clean results."""
        results = [
            EngineResult(engine=ScanEngine.VIRUSTOTAL, threat_level=ThreatLevel.CLEAN, detected=False),
            EngineResult(engine=ScanEngine.GOOGLE_SAFE_BROWSING, threat_level=ThreatLevel.CLEAN, detected=False),
        ]
        threat = manager._calculate_overall_threat(results)
        assert threat == ThreatLevel.CLEAN

    def test_calculate_overall_threat_critical(self, manager):
        """Test threat calculation with critical threat."""
        results = [
            EngineResult(engine=ScanEngine.VIRUSTOTAL, threat_level=ThreatLevel.CLEAN, detected=False),
            EngineResult(engine=ScanEngine.GOOGLE_SAFE_BROWSING, threat_level=ThreatLevel.CRITICAL, detected=True),
        ]
        threat = manager._calculate_overall_threat(results)
        assert threat == ThreatLevel.CRITICAL

    def test_calculate_overall_threat_mixed(self, manager):
        """Test threat calculation with mixed results."""
        results = [
            EngineResult(engine=ScanEngine.VIRUSTOTAL, threat_level=ThreatLevel.MEDIUM, detected=True),
            EngineResult(engine=ScanEngine.GOOGLE_SAFE_BROWSING, threat_level=ThreatLevel.HIGH, detected=True),
        ]
        threat = manager._calculate_overall_threat(results)
        assert threat == ThreatLevel.HIGH

    def test_calculate_risk_score_clean(self, manager):
        """Test risk score for clean results."""
        results = [
            EngineResult(engine=ScanEngine.VIRUSTOTAL, threat_level=ThreatLevel.CLEAN, detected=False),
        ]
        score = manager._calculate_risk_score(results)
        assert score == 0

    def test_calculate_risk_score_with_threats(self, manager):
        """Test risk score with threats."""
        results = [
            EngineResult(engine=ScanEngine.VIRUSTOTAL, threat_level=ThreatLevel.HIGH, detected=True),
            EngineResult(engine=ScanEngine.GOOGLE_SAFE_BROWSING, threat_level=ThreatLevel.HIGH, detected=True),
        ]
        score = manager._calculate_risk_score(results)
        assert score > 0
        assert score <= 100

    def test_calculate_risk_score_with_errors(self, manager):
        """Test risk score with engine errors."""
        results = [
            EngineResult(engine=ScanEngine.VIRUSTOTAL, threat_level=ThreatLevel.UNKNOWN, detected=False, error="Timeout"),
        ]
        score = manager._calculate_risk_score(results)
        assert score == 10  # Small uncertainty score

    def test_clear_cache(self, manager):
        """Test cache clearing."""
        manager._cache["test"] = "data"
        manager.clear_cache()
        assert len(manager._cache) == 0

    def test_get_cache_stats(self, manager):
        """Test cache stats."""
        manager._cache["scan:https://example.com"] = "data"
        stats = manager.get_cache_stats()
        assert stats["cached_scans"] == 1


class TestVirusTotalScanner:
    """Test VirusTotal scanner."""

    @pytest.fixture
    def scanner(self):
        return VirusTotalScanner()

    def test_is_configured_false_by_default(self, scanner):
        assert scanner.is_configured() is False


class TestGoogleSafeBrowsingScanner:
    """Test Google Safe Browsing scanner."""

    @pytest.fixture
    def scanner(self):
        return GoogleSafeBrowsingScanner()

    def test_is_configured_false_by_default(self, scanner):
        assert scanner.is_configured() is False

    def test_determine_threat_level(self, scanner):
        assert scanner._determine_threat_level(["MALWARE"]) == ThreatLevel.CRITICAL
        assert scanner._determine_threat_level(["SOCIAL_ENGINEERING"]) == ThreatLevel.CRITICAL
        assert scanner._determine_threat_level(["UNWANTED_SOFTWARE"]) == ThreatLevel.HIGH
        assert scanner._determine_threat_level(["POTENTIALLY_HARMFUL_APPLICATION"]) == ThreatLevel.HIGH
        assert scanner._determine_threat_level(["UNKNOWN_TYPE"]) == ThreatLevel.MEDIUM


class TestURLScanScanner:
    """Test urlscan.io scanner."""

    @pytest.fixture
    def scanner(self):
        return URLScanScanner()

    def test_is_configured_false_by_default(self, scanner):
        assert scanner.is_configured() is False

    def test_parse_clean_result(self, scanner):
        result = scanner._parse_results(
            {"verdicts": {"overall": {"malicious": False, "score": 0, "categories": []}}},
            "scan-id",
            1.0,
        )

        assert result.engine == ScanEngine.URLSCAN
        assert result.threat_level == ThreatLevel.CLEAN
        assert result.detected is False
        assert result.details["result_url"] == "https://urlscan.io/result/scan-id/"

    def test_parse_malicious_result(self, scanner):
        result = scanner._parse_results(
            {"verdicts": {"overall": {"malicious": True, "score": 85, "categories": ["phishing"]}}},
            "scan-id",
            1.0,
        )

        assert result.threat_level == ThreatLevel.CRITICAL
        assert result.detected is True
        assert result.details["categories"] == ["phishing"]

    def test_parse_missing_verdict_as_unknown(self, scanner):
        result = scanner._parse_results({}, "scan-id", 1.0)

        assert result.threat_level == ThreatLevel.UNKNOWN
        assert result.detected is False

    @pytest.mark.asyncio
    async def test_scan_submits_unlisted_url_and_fetches_result(self, scanner):
        scanner.api_key = "test-key"
        scanner.client = AsyncMock()

        submit_response = MagicMock()
        submit_response.json.return_value = {"uuid": "scan-id"}
        result_response = MagicMock()
        result_response.json.return_value = {
            "verdicts": {"overall": {"malicious": False, "score": 0, "categories": []}}
        }
        scanner.client.post.return_value = submit_response
        scanner.client.get.return_value = result_response

        result = await scanner.scan("https://example.com/")

        scanner.client.post.assert_awaited_once()
        assert scanner.client.post.await_args.kwargs["json"] == {
            "url": "https://example.com/",
            "visibility": "unlisted",
        }
        assert scanner.client.post.await_args.kwargs["headers"]["API-Key"] == "test-key"
        scanner.client.get.assert_awaited_once()
        assert result.threat_level == ThreatLevel.CLEAN


class TestAbuseIPDBScanner:
    """Test AbuseIPDB scanner."""

    @pytest.fixture
    def scanner(self):
        return AbuseIPDBScanner()

    def test_is_configured_false_by_default(self, scanner):
        assert scanner.is_configured() is False

    def test_extract_domain(self, scanner):
        assert scanner._extract_domain("https://example.com/path") == "example.com"
        assert scanner._extract_domain("http://sub.domain.com:8080/path") == "sub.domain.com:8080"
        assert scanner._extract_domain("example.com") == "example.com"
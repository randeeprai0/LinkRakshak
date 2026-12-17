"""AbuseIPDB scanner service."""
import time
from typing import Dict, Any
import httpx
from loguru import logger
from urllib.parse import urlparse

from app.services.base import BaseScanner
from app.models.scan import EngineResult, ScanEngine, ThreatLevel
from app.core.config import get_settings


class AbuseIPDBScanner(BaseScanner):
    """AbuseIPDB API scanner for IP reputation."""

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self):
        super().__init__(ScanEngine.ABUSEIPDB)
        self.api_key = get_settings().ABUSEIPDB_API_KEY

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key != "your_abuseipdb_api_key_here")

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL."""
        parsed = urlparse(url)
        return parsed.netloc or parsed.path.split('/')[0]

    async def scan(self, url: str) -> EngineResult:
        """Scan domain/IP with AbuseIPDB."""
        if not self.is_configured():
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error="AbuseIPDB API key not configured"
            )

        start_time = time.time()
        domain = self._extract_domain(url)

        try:
            # Check if it's an IP or domain
            import socket
            try:
                socket.inet_aton(domain)
                is_ip = True
            except socket.error:
                is_ip = False

            if not is_ip:
                # For domains, we'd need to resolve first
                # For simplicity, skip domain resolution in this basic version
                return self._create_result(
                    ThreatLevel.UNKNOWN,
                    False,
                    error="AbuseIPDB only supports IP addresses directly",
                    details={"domain": domain},
                    scan_time_ms=int((time.time() - start_time) * 1000)
                )

            response = await self._make_request(
                "GET",
                f"{self.BASE_URL}/check",
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={
                    "ipAddress": domain,
                    "maxAgeInDays": 90,
                    "verbose": True
                }
            )
            data = response.json()
            return self._parse_results(data, domain, time.time() - start_time)

        except httpx.HTTPStatusError as e:
            logger.error(f"AbuseIPDB API error: {e.response.status_code}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=f"API error: {e.response.status_code}",
                scan_time_ms=int((time.time() - start_time) * 1000)
            )
        except Exception as e:
            logger.error(f"AbuseIPDB scan error: {e}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=str(e),
                scan_time_ms=int((time.time() - start_time) * 1000)
            )

    def _parse_results(self, data: Dict[str, Any], ip: str, elapsed: float) -> EngineResult:
        """Parse AbuseIPDB check results."""
        result_data = data.get("data", {})
        abuse_confidence = result_data.get("abuseConfidenceScore", 0)
        total_reports = result_data.get("totalReports", 0)
        is_public = result_data.get("isPublic", True)
        country = result_data.get("countryCode", "Unknown")
        isp = result_data.get("isp", "Unknown")
        domain = result_data.get("domain", "Unknown")
        usage_type = result_data.get("usageType", "Unknown")

        # Determine threat level based on abuse confidence score
        if abuse_confidence >= 75:
            threat_level = ThreatLevel.CRITICAL
            detected = True
        elif abuse_confidence >= 50:
            threat_level = ThreatLevel.HIGH
            detected = True
        elif abuse_confidence >= 25:
            threat_level = ThreatLevel.MEDIUM
            detected = True
        elif abuse_confidence > 0:
            threat_level = ThreatLevel.LOW
            detected = True
        else:
            threat_level = ThreatLevel.CLEAN
            detected = False

        details = {
            "ip": ip,
            "abuse_confidence_score": abuse_confidence,
            "total_reports": total_reports,
            "is_public": is_public,
            "country": country,
            "isp": isp,
            "domain": domain,
            "usage_type": usage_type,
            "last_reported_at": result_data.get("lastReportedAt"),
            "reports": result_data.get("reports", [])[:5]  # Limit to 5 recent reports
        }

        return self._create_result(
            threat_level=threat_level,
            detected=detected,
            details=details,
            scan_time_ms=int(elapsed * 1000)
        )
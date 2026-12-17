"""VirusTotal scanner service."""
import time
from typing import Dict, Any
import httpx
from loguru import logger

from app.services.base import BaseScanner
from app.models.scan import EngineResult, ScanEngine, ThreatLevel
from app.core.config import get_settings


class VirusTotalScanner(BaseScanner):
    """VirusTotal URL scanner."""

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self):
        super().__init__(ScanEngine.VIRUSTOTAL)
        self.api_key = get_settings().VIRUSTOTAL_API_KEY

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key != "your_virustotal_api_key_here")

    async def scan(self, url: str) -> EngineResult:
        """Scan URL with VirusTotal."""
        if not self.is_configured():
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error="VirusTotal API key not configured"
            )

        start_time = time.time()
        headers = {"x-apikey": self.api_key}

        try:
            # Submit URL for scanning
            submit_response = await self._make_request(
                "POST",
                f"{self.BASE_URL}/urls",
                headers=headers,
                data={"url": url}
            )
            submit_data = submit_response.json()
            analysis_id = submit_data.get("data", {}).get("id")

            if not analysis_id:
                return self._create_result(
                    ThreatLevel.UNKNOWN,
                    False,
                    error="Failed to submit URL for analysis"
                )

            # Wait for analysis to complete
            await self._wait_for_analysis(analysis_id, headers)

            # Get analysis results
            analysis_response = await self._make_request(
                "GET",
                f"{self.BASE_URL}/analyses/{analysis_id}",
                headers=headers
            )
            analysis_data = analysis_response.json()

            return self._parse_results(analysis_data, time.time() - start_time)

        except httpx.HTTPStatusError as e:
            logger.error(f"VirusTotal API error: {e.response.status_code} - {e.response.text}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=f"API error: {e.response.status_code}",
                scan_time_ms=int((time.time() - start_time) * 1000)
            )
        except Exception as e:
            logger.error(f"VirusTotal scan error: {e}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=str(e),
                scan_time_ms=int((time.time() - start_time) * 1000)
            )

    async def _wait_for_analysis(self, analysis_id: str, headers: Dict[str, str], max_wait: int = 30):
        """Wait for analysis to complete."""
        waited = 0
        while waited < max_wait:
            response = await self._make_request(
                "GET",
                f"{self.BASE_URL}/analyses/{analysis_id}",
                headers=headers
            )
            data = response.json()
            status = data.get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                return
            await self._sleep(2)
            waited += 2
        logger.warning(f"VirusTotal analysis timed out for {analysis_id}")

    async def _sleep(self, seconds: int):
        import asyncio
        await asyncio.sleep(seconds)

    def _parse_results(self, data: Dict[str, Any], elapsed: float) -> EngineResult:
        """Parse VirusTotal analysis results."""
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        total = malicious + suspicious + harmless + undetected

        # Determine threat level
        if malicious > 0:
            threat_level = ThreatLevel.CRITICAL if malicious >= 3 else ThreatLevel.HIGH
            detected = True
        elif suspicious > 0:
            threat_level = ThreatLevel.MEDIUM
            detected = True
        else:
            threat_level = ThreatLevel.CLEAN
            detected = False

        details = {
            "stats": stats,
            "total_engines": total,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": harmless,
            "undetected_count": undetected,
            "permalink": f"https://www.virustotal.com/gui/url/{attributes.get('url', '')}/detection"
        }

        return self._create_result(
            threat_level=threat_level,
            detected=detected,
            details=details,
            scan_time_ms=int(elapsed * 1000)
        )
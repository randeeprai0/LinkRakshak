"""Google Safe Browsing scanner service."""
import time
from typing import Dict, Any, List
import httpx
from loguru import logger

from app.services.base import BaseScanner
from app.models.scan import EngineResult, ScanEngine, ThreatLevel
from app.core.config import get_settings


class GoogleSafeBrowsingScanner(BaseScanner):
    """Google Safe Browsing API v4 scanner."""

    BASE_URL = "https://safebrowsing.googleapis.com/v4"

    def __init__(self):
        super().__init__(ScanEngine.GOOGLE_SAFE_BROWSING)
        self.api_key = get_settings().GOOGLE_SAFE_BROWSING_API_KEY

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key != "your_google_safe_browsing_api_key_here")

    async def scan(self, url: str) -> EngineResult:
        """Scan URL with Google Safe Browsing."""
        if not self.is_configured():
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error="Google Safe Browsing API key not configured"
            )

        start_time = time.time()

        try:
            threat_matches = await self._check_url(url)

            if threat_matches:
                # Threats found
                threat_types = [match.get("threatType") for match in threat_matches]
                platforms = [match.get("platformType") for match in threat_matches]

                # Determine threat level based on threat types
                threat_level = self._determine_threat_level(threat_types)

                details = {
                    "threats": threat_matches,
                    "threat_types": threat_types,
                    "platforms": platforms,
                    "threat_count": len(threat_matches)
                }

                return self._create_result(
                    threat_level=threat_level,
                    detected=True,
                    details=details,
                    scan_time_ms=int((time.time() - start_time) * 1000)
                )
            else:
                # No threats found
                return self._create_result(
                    threat_level=ThreatLevel.CLEAN,
                    detected=False,
                    details={"message": "No threats found"},
                    scan_time_ms=int((time.time() - start_time) * 1000)
                )

        except httpx.HTTPStatusError as e:
            logger.error(f"Google Safe Browsing API error: {e.response.status_code}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=f"API error: {e.response.status_code}",
                scan_time_ms=int((time.time() - start_time) * 1000)
            )
        except Exception as e:
            logger.error(f"Google Safe Browsing scan error: {e}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=str(e),
                scan_time_ms=int((time.time() - start_time) * 1000)
            )

    async def _check_url(self, url: str) -> List[Dict[str, Any]]:
        """Check URL against Safe Browsing lists."""
        payload = {
            "client": {
                "clientId": "url-malware-scanner",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }

        response = await self._make_request(
            "POST",
            f"{self.BASE_URL}/threatMatches:find?key={self.api_key}",
            json=payload
        )
        data = response.json()
        return data.get("matches", [])

    def _determine_threat_level(self, threat_types: List[str]) -> ThreatLevel:
        """Determine threat level from threat types."""
        critical_types = {"MALWARE", "SOCIAL_ENGINEERING"}
        high_types = {"UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"}

        if any(t in critical_types for t in threat_types):
            return ThreatLevel.CRITICAL
        elif any(t in high_types for t in threat_types):
            return ThreatLevel.HIGH
        return ThreatLevel.MEDIUM
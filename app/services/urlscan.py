"""urlscan.io scanner service."""
import asyncio
import time
from typing import Any

import httpx
from loguru import logger

from app.models.scan import EngineResult, ScanEngine, ThreatLevel
from app.services.base import BaseScanner


class URLScanScanner(BaseScanner):
    """Submit URLs to urlscan.io and interpret the resulting verdict."""

    BASE_URL = "https://urlscan.io/api/v1"
    MAX_WAIT_SECONDS = 60
    POLL_INTERVAL_SECONDS = 2

    def __init__(self):
        super().__init__(ScanEngine.URLSCAN)
        self.api_key = self.settings.URLSCAN_API_KEY

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key != "your_urlscan_api_key_here")

    async def scan(self, url: str) -> EngineResult:
        """Submit a URL and wait briefly for urlscan.io to finish the scan."""
        api_key = self.api_key
        if not api_key or api_key == "your_urlscan_api_key_here":
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error="urlscan.io API key not configured",
            )
        if self.client is None:
            raise RuntimeError("Scanner not initialized. Use async context manager.")

        started_at = time.monotonic()
        headers = {"API-Key": api_key, "Content-Type": "application/json"}
        try:
            response = await self.client.post(
                f"{self.BASE_URL}/scan/",
                headers=headers,
                json={"url": url, "visibility": "unlisted"},
                timeout=15.0,
            )
            response.raise_for_status()
            scan_id = response.json().get("uuid")
            if not scan_id:
                return self._create_result(
                    ThreatLevel.UNKNOWN,
                    False,
                    error="urlscan.io did not return a scan ID",
                    scan_time_ms=int((time.monotonic() - started_at) * 1000),
                )

            data = await self._wait_for_result(scan_id, headers)
            if data is None:
                return self._create_result(
                    ThreatLevel.UNKNOWN,
                    False,
                    details={"result_url": f"https://urlscan.io/result/{scan_id}/"},
                    error="urlscan.io scan did not finish before the wait timeout",
                    scan_time_ms=int((time.monotonic() - started_at) * 1000),
                )

            return self._parse_results(
                data,
                scan_id,
                time.monotonic() - started_at,
            )
        except httpx.HTTPStatusError as exc:
            logger.error(f"urlscan.io API error: {exc.response.status_code}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error=f"API error: {exc.response.status_code}",
                scan_time_ms=int((time.monotonic() - started_at) * 1000),
            )
        except httpx.HTTPError as exc:
            logger.error(f"urlscan.io request failed: {exc}")
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                error="Could not communicate with urlscan.io",
                scan_time_ms=int((time.monotonic() - started_at) * 1000),
            )

    async def _wait_for_result(
        self,
        scan_id: str,
        headers: dict[str, str],
    ) -> dict[str, Any] | None:
        """Poll the result endpoint until the scan is ready or the wait expires."""
        if self.client is None:
            raise RuntimeError("Scanner not initialized. Use async context manager.")

        deadline = time.monotonic() + self.MAX_WAIT_SECONDS
        while time.monotonic() < deadline:
            response = await self.client.get(
                f"{self.BASE_URL}/result/{scan_id}/",
                headers=headers,
                timeout=10.0,
            )
            if response.status_code == httpx.codes.NOT_FOUND:
                await asyncio.sleep(self.POLL_INTERVAL_SECONDS)
                continue
            response.raise_for_status()
            return response.json()
        return None

    def _parse_results(
        self,
        data: dict[str, Any],
        scan_id: str,
        elapsed: float,
    ) -> EngineResult:
        """Translate urlscan.io's overall verdict into a scanner result."""
        verdicts = data.get("verdicts")
        overall = verdicts.get("overall") if isinstance(verdicts, dict) else None
        result_url = f"https://urlscan.io/result/{scan_id}/"
        if not isinstance(overall, dict) or not isinstance(overall.get("malicious"), bool):
            return self._create_result(
                ThreatLevel.UNKNOWN,
                False,
                details={"result_url": result_url},
                error="urlscan.io response did not contain an overall verdict",
                scan_time_ms=int(elapsed * 1000),
            )

        score = overall.get("score")
        categories = overall.get("categories", [])
        brands = overall.get("brands", [])
        malicious = overall["malicious"]

        if malicious:
            if isinstance(score, int | float) and score >= 80:
                threat_level = ThreatLevel.CRITICAL
            elif isinstance(score, int | float) and score >= 50:
                threat_level = ThreatLevel.HIGH
            else:
                threat_level = ThreatLevel.MEDIUM
        else:
            threat_level = ThreatLevel.CLEAN

        return self._create_result(
            threat_level,
            malicious,
            details={
                "score": score,
                "categories": categories,
                "brands": brands,
                "result_url": result_url,
                "visibility": "unlisted",
            },
            scan_time_ms=int(elapsed * 1000),
        )

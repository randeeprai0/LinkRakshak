"""Scanner manager to coordinate all scanning services."""
import asyncio
import time
from typing import List, Dict, Any, Optional
from loguru import logger

from app.services.virustotal import VirusTotalScanner
from app.services.google_safe_browsing import GoogleSafeBrowsingScanner
from app.services.urlscan import URLScanScanner
from app.services.abuseipdb import AbuseIPDBScanner
from app.models.scan import (
    ScanEngine, EngineResult, ScanResponse, ThreatLevel, ScanRequest
)
from app.core.config import get_settings


class ScannerManager:
    """Manages and coordinates all scanner services."""

    def __init__(self):
        self.settings = get_settings()
        self.scanners = {
            ScanEngine.VIRUSTOTAL: VirusTotalScanner(),
            ScanEngine.GOOGLE_SAFE_BROWSING: GoogleSafeBrowsingScanner(),
            ScanEngine.URLSCAN: URLScanScanner(),
            ScanEngine.ABUSEIPDB: AbuseIPDBScanner(),
        }
        self._cache: Dict[str, ScanResponse] = {}

    def get_available_engines(self) -> List[ScanEngine]:
        """Get list of configured and available scan engines."""
        return [
            engine for engine, scanner in self.scanners.items()
            if scanner.is_configured()
        ]

    async def scan_url(self, request: ScanRequest) -> ScanResponse:
        """Scan a URL with all available engines."""
        url_str = str(request.url)
        cache_key = f"scan:{url_str}"

        # Check cache first
        if not request.force_refresh and cache_key in self._cache:
            cached = self._cache[cache_key]
            cached.cached = True
            logger.info(f"Cache hit for {url_str}")
            return cached

        # Get available engines
        available_engines = self.get_available_engines()
        if not available_engines:
            logger.warning("No scan engines configured")
            return ScanResponse(
                url=request.url,
                overall_threat_level=ThreatLevel.UNKNOWN,
                risk_score=0,
                engines_scanned=[],
                engine_results=[],
                summary="No scan engines configured. Please add API keys to .env file. / कोई स्कैन इंजन कॉन्फ़िगर नहीं। कृपया .env फ़ाइल में API कुंजियाँ जोड़ें।",
                cached=False
            )

        logger.info(f"Scanning {url_str} with {len(available_engines)} engines")

        # Run all scanners concurrently
        engine_results = await self._run_scanners(url_str, available_engines)

        # Aggregate results
        overall_threat = self._calculate_overall_threat(engine_results)
        risk_score = self._calculate_risk_score(engine_results)
        summary = self._generate_summary(engine_results, overall_threat, risk_score)

        response = ScanResponse(
            url=request.url,
            overall_threat_level=overall_threat,
            risk_score=risk_score,
            engines_scanned=available_engines,
            engine_results=engine_results,
            summary=summary,
            cached=False
        )

        # Cache the result
        self._cache[cache_key] = response

        return response

    async def _run_scanners(
        self,
        url: str,
        engines: List[ScanEngine]
    ) -> List[EngineResult]:
        """Run all scanners concurrently."""
        async def run_scanner(engine: ScanEngine) -> EngineResult:
            scanner = self.scanners[engine]
            try:
                async with scanner:
                    return await scanner.scan(url)
            except Exception as e:
                logger.error(f"Scanner {engine} failed: {e}")
                return EngineResult(
                    engine=engine,
                    threat_level=ThreatLevel.UNKNOWN,
                    detected=False,
                    error=str(e)
                )

        tasks = [run_scanner(engine) for engine in engines]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Handle any exceptions
        engine_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"Scanner {engines[i]} raised exception: {result}")
                engine_results.append(EngineResult(
                    engine=engines[i],
                    threat_level=ThreatLevel.UNKNOWN,
                    detected=False,
                    error=str(result)
                ))
            else:
                engine_results.append(result)

        return engine_results

    def _calculate_overall_threat(self, results: List[EngineResult]) -> ThreatLevel:
        """Calculate overall threat level from engine results."""
        if not results:
            return ThreatLevel.UNKNOWN

        # Priority order for threat levels
        threat_priority = {
            ThreatLevel.CRITICAL: 5,
            ThreatLevel.HIGH: 4,
            ThreatLevel.MEDIUM: 3,
            ThreatLevel.LOW: 2,
            ThreatLevel.CLEAN: 1,
            ThreatLevel.UNKNOWN: 0
        }

        # Get highest threat level from detected results
        detected_results = [r for r in results if r.detected and r.threat_level != ThreatLevel.UNKNOWN]

        if not detected_results:
            # Check if any engine had an error
            if any(r.error for r in results):
                return ThreatLevel.UNKNOWN
            return ThreatLevel.CLEAN

        return max(detected_results, key=lambda r: threat_priority.get(r.threat_level, 0)).threat_level

    def _calculate_risk_score(self, results: List[EngineResult]) -> int:
        """Calculate risk score 0-100 from engine results."""
        if not results:
            return 0

        threat_scores = {
            ThreatLevel.CRITICAL: 95,
            ThreatLevel.HIGH: 75,
            ThreatLevel.MEDIUM: 50,
            ThreatLevel.LOW: 25,
            ThreatLevel.CLEAN: 0,
            ThreatLevel.UNKNOWN: 10
        }

        detected_results = [r for r in results if r.detected and r.threat_level != ThreatLevel.UNKNOWN]

        if not detected_results:
            # If any engine had an error, give a small uncertainty score
            if any(r.error for r in results):
                return 10
            return 0

        # Weight by number of detecting engines
        max_score = max(threat_scores.get(r.threat_level, 0) for r in detected_results)
        detection_ratio = len(detected_results) / len(results)

        # Combine max score with detection ratio
        score = int(max_score * (0.5 + 0.5 * detection_ratio))
        return min(100, max(0, score))

    def _generate_summary(
        self,
        results: List[EngineResult],
        overall_threat: ThreatLevel,
        risk_score: int
    ) -> str:
        """Generate human-readable summary."""
        detected_count = sum(1 for r in results if r.detected)
        total_count = len(results)
        error_count = sum(1 for r in results if r.error)

        threat_labels = {
            ThreatLevel.CLEAN: "Safe",
            ThreatLevel.LOW: "Low Risk",
            ThreatLevel.MEDIUM: "Medium Risk",
            ThreatLevel.HIGH: "High Risk",
            ThreatLevel.CRITICAL: "Critical Threat",
            ThreatLevel.UNKNOWN: "Unknown"
        }

        label = threat_labels.get(overall_threat, "Unknown")

        parts = [
            f"Overall: {label} (Risk Score: {risk_score}/100)",
            f"Engines: {detected_count}/{total_count} detected threats"
        ]

        if error_count:
            parts.append(f"{error_count} engine(s) had errors")

        # Add specific detections
        detections = []
        for r in results:
            if r.detected and r.threat_level != ThreatLevel.UNKNOWN:
                details = r.details.get("threat_types") or r.details.get("stats") or {}
                if isinstance(details, dict) and details:
                    detections.append(f"{r.engine.value}: {r.threat_level.value}")
                else:
                    detections.append(f"{r.engine.value}: {r.threat_level.value}")

        if detections:
            parts.append("Detections: " + "; ".join(detections[:3]))

        return " | ".join(parts)

    def clear_cache(self):
        """Clear the scan cache."""
        self._cache.clear()
        logger.info("Scan cache cleared")

    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        return {
            "cached_scans": len(self._cache),
            "cache_keys": list(self._cache.keys())[:10]  # Limit to 10
        }


# Global scanner manager instance
scanner_manager = ScannerManager()
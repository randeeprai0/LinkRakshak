"""Base scanner service with common functionality."""
import time
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
import httpx
from loguru import logger
from tenacity import retry, stop_after_attempt, wait_exponential

from app.models.scan import EngineResult, ScanEngine, ThreatLevel
from app.core.config import get_settings


class BaseScanner(ABC):
    """Abstract base class for all scanner services."""

    def __init__(self, engine: ScanEngine):
        self.engine = engine
        self.settings = get_settings()
        self.client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self):
        self.client = httpx.AsyncClient(timeout=30.0)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.client:
            await self.client.aclose()

    @abstractmethod
    async def scan(self, url: str) -> EngineResult:
        """Scan a URL and return results."""
        pass

    @abstractmethod
    def is_configured(self) -> bool:
        """Check if the scanner is properly configured."""
        pass

    def _create_result(
        self,
        threat_level: ThreatLevel,
        detected: bool,
        details: Dict[str, Any] = None,
        error: Optional[str] = None,
        scan_time_ms: int = 0
    ) -> EngineResult:
        """Create a standardized engine result."""
        return EngineResult(
            engine=self.engine,
            threat_level=threat_level,
            detected=detected,
            details=details or {},
            error=error,
            scan_time_ms=scan_time_ms
        )

    @retry(
        wait=wait_exponential(multiplier=1, min=1, max=10),
        stop=stop_after_attempt(3)
    )
    async def _make_request(
        self,
        method: str,
        url: str,
        **kwargs
    ) -> httpx.Response:
        """Make HTTP request with retry logic."""
        if not self.client:
            raise RuntimeError("Scanner not initialized. Use async context manager.")
        response = await self.client.request(method, url, **kwargs)
        response.raise_for_status()
        return response
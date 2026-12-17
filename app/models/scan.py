"""Data models for scan results."""
from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, HttpUrl
from uuid import uuid4


class ThreatLevel(str, Enum):
    """Threat severity levels."""
    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class ScanEngine(str, Enum):
    """Supported scan engines."""
    VIRUSTOTAL = "virustotal"
    GOOGLE_SAFE_BROWSING = "google_safe_browsing"
    URLSCAN = "urlscan"
    ABUSEIPDB = "abuseipdb"
    HYBRID_ANALYSIS = "hybrid_analysis"


class EngineResult(BaseModel):
    """Result from a single scan engine."""
    engine: ScanEngine
    threat_level: ThreatLevel
    detected: bool
    details: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    scan_time_ms: int = 0


class ScanRequest(BaseModel):
    """Request model for URL scanning."""
    url: HttpUrl
    force_refresh: bool = False


class ScanResponse(BaseModel):
    """Response model for scan results."""
    scan_id: str = Field(default_factory=lambda: str(uuid4()))
    url: HttpUrl
    overall_threat_level: ThreatLevel
    risk_score: int = Field(ge=0, le=100, description="Risk score 0-100")
    engines_scanned: List[ScanEngine]
    engine_results: List[EngineResult]
    summary: str
    scanned_at: datetime = Field(default_factory=datetime.utcnow)
    cached: bool = False

    @property
    def is_safe(self) -> bool:
        return self.overall_threat_level in [ThreatLevel.CLEAN, ThreatLevel.LOW]

    @property
    def threat_count(self) -> int:
        return sum(1 for r in self.engine_results if r.detected)


class ScanHistoryItem(BaseModel):
    """Lightweight scan history item."""
    scan_id: str
    url: str
    overall_threat_level: ThreatLevel
    risk_score: int
    scanned_at: datetime
    threat_count: int


class HealthCheck(BaseModel):
    """Health check response."""
    status: str
    version: str
    engines_available: Dict[str, bool]
    cache_connected: bool
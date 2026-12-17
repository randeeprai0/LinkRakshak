"""Application configuration using Pydantic Settings."""
from functools import lru_cache
from typing import Optional
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

    # Application
    APP_NAME: str = "LinkRakshak"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # Security API Keys
    VIRUSTOTAL_API_KEY: Optional[str] = None
    GOOGLE_SAFE_BROWSING_API_KEY: Optional[str] = None
    URLSCAN_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    HYBRID_ANALYSIS_API_KEY: Optional[str] = None

    # Cache
    REDIS_URL: str = "redis://localhost:6379/0"
    CACHE_TTL_SECONDS: int = 3600

    # Rate Limiting
    RATE_LIMIT_REQUESTS: int = 30
    RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Security
    SECRET_KEY: str = "change-me-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    @property
    def has_virustotal(self) -> bool:
        return bool(self.VIRUSTOTAL_API_KEY and self.VIRUSTOTAL_API_KEY != "your_virustotal_api_key_here")

    @property
    def has_google_safe_browsing(self) -> bool:
        return bool(self.GOOGLE_SAFE_BROWSING_API_KEY and self.GOOGLE_SAFE_BROWSING_API_KEY != "your_google_safe_browsing_api_key_here")

    @property
    def has_urlscan(self) -> bool:
        return bool(self.URLSCAN_API_KEY and self.URLSCAN_API_KEY != "your_urlscan_api_key_here")

    @property
    def has_abuseipdb(self) -> bool:
        return bool(self.ABUSEIPDB_API_KEY and self.ABUSEIPDB_API_KEY != "your_abuseipdb_api_key_here")

    @property
    def has_hybrid_analysis(self) -> bool:
        return bool(self.HYBRID_ANALYSIS_API_KEY and self.HYBRID_ANALYSIS_API_KEY != "your_hybrid_analysis_api_key_here")


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
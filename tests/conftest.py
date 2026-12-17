"""Pytest configuration and fixtures."""
import os

import pytest
from fastapi.testclient import TestClient


def pytest_configure():
    """Prevent tests from using provider credentials in the local .env file."""
    os.environ.update({
        "VIRUSTOTAL_API_KEY": "your_virustotal_api_key_here",
        "GOOGLE_SAFE_BROWSING_API_KEY": "your_google_safe_browsing_api_key_here",
        "URLSCAN_API_KEY": "your_urlscan_api_key_here",
        "ABUSEIPDB_API_KEY": "your_abuseipdb_api_key_here",
        "HYBRID_ANALYSIS_API_KEY": "your_hybrid_analysis_api_key_here",
    })


@pytest.fixture
def app():
    """Create test app."""
    from app.main import create_app

    return create_app()


@pytest.fixture
def client(app):
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def sample_url():
    """Sample URL for testing."""
    return "https://example.com"
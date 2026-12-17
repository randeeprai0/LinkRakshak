"""API routes for the URL scanner."""
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import HttpUrl
from loguru import logger

from app.models.scan import ScanRequest, ScanResponse, HealthCheck
from app.services.manager import scanner_manager
from app.core.config import get_settings


router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Home page with URL scan form."""
    settings = get_settings()
    available_engines = scanner_manager.get_available_engines()

    return templates.TemplateResponse("index.html", {
        "request": request,
        "app_name": settings.APP_NAME,
        "app_version": settings.APP_VERSION,
        "available_engines": [e.value for e in available_engines],
        "engines_configured": len(available_engines)
    })


@router.post("/scan", response_class=HTMLResponse)
async def scan_url(request: Request, url: str = Form(...), force_refresh: bool = Form(False)):
    """Scan a URL and return results as HTML fragment."""
    try:
        # Validate URL
        scan_request = ScanRequest(url=url, force_refresh=force_refresh)
    except Exception as e:
        logger.error(f"Invalid URL: {url} - {e}")
        return templates.TemplateResponse("partials/error.html", {
            "request": request,
            "error": f"Invalid URL: {str(e)}"
        })

    try:
        result = await scanner_manager.scan_url(scan_request)
        # Return the scanner console view wrapped for #stage swap
        return templates.TemplateResponse("partials/scanner.html", {
            "request": request,
            "result": result
        })
    except Exception as e:
        logger.error(f"Scan failed for {url}: {e}")
        return templates.TemplateResponse("partials/error.html", {
            "request": request,
            "error": f"Scan failed: {str(e)}"
        })


@router.post("/api/scan", response_model=ScanResponse)
async def api_scan(scan_request: ScanRequest):
    """API endpoint for URL scanning."""
    try:
        result = await scanner_manager.scan_url(scan_request)
        return result
    except Exception as e:
        logger.error(f"API scan failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/api/health", response_model=HealthCheck)
async def health_check():
    """Health check endpoint."""
    settings = get_settings()
    available_engines = scanner_manager.get_available_engines()

    return HealthCheck(
        status="healthy",
        version=settings.APP_VERSION,
        engines_available={
            "virustotal": settings.has_virustotal,
            "google_safe_browsing": settings.has_google_safe_browsing,
            "urlscan": settings.has_urlscan,
            "abuseipdb": settings.has_abuseipdb
        },
        cache_connected=len(scanner_manager._cache) >= 0  # Always true for in-memory cache
    )


@router.get("/api/engines")
async def list_engines():
    """List available scan engines."""
    available = scanner_manager.get_available_engines()
    settings = get_settings()

    return {
        "available": [e.value for e in available],
        "configured": {
            "virustotal": settings.has_virustotal,
            "google_safe_browsing": settings.has_google_safe_browsing,
            "urlscan": settings.has_urlscan,
            "abuseipdb": settings.has_abuseipdb
        }
    }


@router.post("/api/cache/clear")
async def clear_cache():
    """Clear scan cache."""
    scanner_manager.clear_cache()
    return {"message": "Cache cleared successfully"}


@router.get("/api/cache/stats")
async def cache_stats():
    """Get cache statistics."""
    return scanner_manager.get_cache_stats()
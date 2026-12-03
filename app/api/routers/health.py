from fastapi import APIRouter, Request

from app.schemas.analysis import HealthResponse
from app.services.attachment_analysis import clamav_is_available
from app.services.model_service import ModelService


router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health(request: Request) -> HealthResponse:
    model_service = getattr(request.app.state, "model_service", None)
    loaded = isinstance(model_service, ModelService) and model_service.loaded
    settings = request.app.state.settings
    scanner_configured = bool(settings.attachment_scanner_host)
    scanner_available = scanner_configured and clamav_is_available(
        settings.attachment_scanner_host,
        settings.attachment_scanner_port,
        settings.attachment_scanner_health_timeout_seconds,
    )
    return HealthResponse(
        status="healthy" if loaded else "degraded",
        model_loaded=loaded,
        scanner_configured=scanner_configured,
        scanner_available=scanner_available,
        scanner_provider="ClamAV" if scanner_configured else None,
    )


@router.get("/")
def root() -> dict[str, str]:
    return {"message": "PhishTriage API is running", "version": "2.0.0"}

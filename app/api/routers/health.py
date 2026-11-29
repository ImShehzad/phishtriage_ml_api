from fastapi import APIRouter, Request

from app.schemas.analysis import HealthResponse
from app.services.model_service import ModelService


router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health(request: Request) -> HealthResponse:
    model_service = getattr(request.app.state, "model_service", None)
    loaded = isinstance(model_service, ModelService) and model_service.loaded
    return HealthResponse(
        status="healthy" if loaded else "degraded",
        model_loaded=loaded,
    )


@router.get("/")
def root() -> dict[str, str]:
    return {"message": "PhishTriage API is running", "version": "2.0.0"}

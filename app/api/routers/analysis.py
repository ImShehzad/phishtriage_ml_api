from fastapi import APIRouter, HTTPException, Request

from app.schemas.analysis import (
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    HeaderAnalysis,
    HeaderAnalysisRequest,
)
from app.services.analysis_service import analyze_email
from app.services.header_analysis import analyze_headers
from app.services.model_service import ModelService


router = APIRouter(prefix="/api/v1/analyze", tags=["analysis"])


def _model_service(request: Request) -> ModelService | None:
    service = getattr(request.app.state, "model_service", None)
    return service if isinstance(service, ModelService) else None


@router.post("/email", response_model=EmailAnalysisResponse)
def analyze_email_endpoint(
    payload: EmailAnalysisRequest,
    request: Request,
) -> EmailAnalysisResponse:
    return analyze_email(
        payload,
        _model_service(request),
        request.app.state.settings,
    )


@router.post("/headers", response_model=HeaderAnalysis)
def analyze_headers_endpoint(
    payload: HeaderAnalysisRequest,
    request: Request,
) -> HeaderAnalysis:
    try:
        return analyze_headers(payload.headers, request.app.state.settings)
    except (UnicodeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail="The supplied email headers could not be analyzed.",
        ) from None

from fastapi import APIRouter, Body, HTTPException, Request

from app.schemas.analysis import (
    CompatibilityPredictionResponse,
    EmailAnalysisRequest,
)
from app.services.analysis_service import analyze_email
from app.services.model_service import ModelService


router = APIRouter(tags=["compatibility"])


def _predict(request: Request, subject: str, body: str) -> CompatibilityPredictionResponse:
    model_service = getattr(request.app.state, "model_service", None)
    if not isinstance(model_service, ModelService) or not model_service.loaded:
        raise HTTPException(status_code=503, detail="Email classification is temporarily unavailable.")
    result = analyze_email(
        EmailAnalysisRequest(subject=subject, body=body),
        model_service,
        request.app.state.settings,
    )
    if result.ml_classification.prediction is None:
        raise HTTPException(status_code=503, detail="Email classification is temporarily unavailable.")
    return CompatibilityPredictionResponse(
        prediction=result.ml_classification.prediction,
        risk_level=result.risk_level if result.risk_level != "UNKNOWN" else "MEDIUM",
        url_analysis=result.url_analysis,
    )


@router.post("/predict", response_model=CompatibilityPredictionResponse)
def predict_email_endpoint(payload: EmailAnalysisRequest, request: Request):
    return _predict(request, payload.subject, payload.body)


@router.post("/predict-text", response_model=CompatibilityPredictionResponse)
def predict_plain_text(request: Request, text: str = Body(..., media_type="text/plain", max_length=1_000_000)):
    return _predict(request, "", text)

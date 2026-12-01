import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routers.attachments import AttachmentRateLimiter, router as attachments_router
from app.api.routers.analysis import router as analysis_router
from app.api.routers.compatibility import router as compatibility_router
from app.api.routers.health import router as health_router
from app.core.config import Settings, get_settings
from app.core.middleware import AttachmentRequestGuardMiddleware
from app.services.model_service import ModelService


logger = logging.getLogger(__name__)
settings: Settings = get_settings()


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    model_service = ModelService(settings.model_dir)
    try:
        model_service.load()
        application.state.model_service = model_service
        logger.info("Email classifier artifacts loaded.")
    except FileNotFoundError:
        application.state.model_service = None
        logger.error("Required email classifier artifacts are unavailable.")
    except Exception:
        application.state.model_service = None
        logger.exception("Email classifier artifacts could not be loaded.")
    yield


app = FastAPI(
    title="PhishTriage API",
    description="Email and header analysis service.",
    version="2.0.0",
    lifespan=lifespan,
)
app.state.settings = settings
app.state.attachment_rate_limiter = AttachmentRateLimiter()
app.state.attachment_scan_semaphore = asyncio.Semaphore(2)
app.add_middleware(AttachmentRequestGuardMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request, exc: RequestValidationError) -> JSONResponse:
    logger.info(
        "Rejected request with %d validation error(s).",
        len(exc.errors()),
    )
    return JSONResponse(
        status_code=422,
        content={"detail": "Request data is invalid or exceeds supported limits."},
    )


app.include_router(health_router)
app.include_router(analysis_router)
app.include_router(attachments_router)
app.include_router(compatibility_router)

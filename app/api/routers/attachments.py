import asyncio
import hmac
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from starlette.datastructures import UploadFile

from app.core.config import Settings
from app.schemas.analysis import AttachmentAnalysisResponse
from app.services.attachment_analysis import analyze_attachment, failed_upload_result


router = APIRouter(prefix="/api/v1/analyze", tags=["attachments"])


class AttachmentRateLimiter:
    def __init__(self) -> None:
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            requests = self._requests[key]
            while requests and now - requests[0] >= window_seconds:
                requests.popleft()
            if len(requests) >= limit:
                return False
            requests.append(now)
            if len(self._requests) > 10_000:
                expired = [
                    address
                    for address, timestamps in self._requests.items()
                    if not timestamps or now - timestamps[-1] >= window_seconds
                ]
                for address in expired:
                    self._requests.pop(address, None)
                if len(self._requests) > 10_000:
                    oldest = sorted(
                        self._requests,
                        key=lambda address: (
                            self._requests[address][-1] if self._requests[address] else 0
                        ),
                    )
                    for address in oldest[: len(self._requests) - 10_000]:
                        self._requests.pop(address, None)
            return True


async def _authorize_upload(
    request: Request,
    authorization: str | None = Header(default=None),
) -> Settings:
    settings: Settings = request.app.state.settings
    expected_token = settings.attachment_analysis_token
    if not expected_token:
        raise HTTPException(
            status_code=503,
            detail="Attachment analysis is disabled until an upload token is configured.",
        )
    client_host = request.client.host if request.client else "unknown"
    limiter: AttachmentRateLimiter = request.app.state.attachment_rate_limiter
    if not limiter.allow(
        client_host,
        settings.attachment_rate_limit_count,
        settings.attachment_rate_limit_window_seconds,
    ):
        raise HTTPException(
            status_code=429,
            detail="Attachment analysis rate limit exceeded.",
            headers={"Retry-After": str(settings.attachment_rate_limit_window_seconds)},
        )

    expected_header = "Bearer " + expected_token
    if not authorization or not hmac.compare_digest(authorization, expected_header):
        raise HTTPException(
            status_code=401,
            detail="A valid attachment-analysis bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return settings


@router.post("/attachments", response_model=AttachmentAnalysisResponse)
async def analyze_attachments(
    request: Request,
    settings: Settings = Depends(_authorize_upload),
) -> AttachmentAnalysisResponse:
    external_consent_value = ""
    uploaded_files: list[UploadFile] = []
    async with request.form(
        max_files=settings.attachment_max_files + 1,
        max_fields=1,
        max_part_size=settings.attachment_max_request_bytes,
    ) as form:
        for key, value in form.multi_items():
            if key == "files" and isinstance(value, UploadFile):
                uploaded_files.append(value)
            elif key == "external_provider_consent" and isinstance(value, str):
                external_consent_value = value
            else:
                raise HTTPException(status_code=422, detail="Unexpected multipart field.")

        if not uploaded_files:
            raise HTTPException(
                status_code=422,
                detail="At least one multipart file field named 'files' is required.",
            )
        if len(uploaded_files) > settings.attachment_max_files:
            raise HTTPException(
                status_code=413,
                detail="The attachment count exceeds the configured limit.",
            )

        external_consent = external_consent_value.strip().lower() == "true"
        if settings.attachment_scanner_is_external and not external_consent:
            raise HTTPException(
                status_code=428,
                detail="Explicit consent is required before external scanning.",
            )

        results = []
        for uploaded_file in uploaded_files:
            filename = uploaded_file.filename or "attachment"
            declared_mime = uploaded_file.content_type or ""
            uploaded_size = max(0, uploaded_file.size or 0)
            if uploaded_size > settings.attachment_max_file_bytes:
                results.append(
                    failed_upload_result(
                        filename,
                        uploaded_size,
                        declared_mime,
                        "File exceeds the configured per-file size limit; it was not scanned.",
                    )
                )
                continue

            data = await uploaded_file.read(settings.attachment_max_file_bytes + 1)
            if len(data) > settings.attachment_max_file_bytes:
                results.append(
                    failed_upload_result(
                        filename,
                        uploaded_size or len(data),
                        declared_mime,
                        "File exceeds the configured per-file size limit; it was not scanned.",
                    )
                )
                del data
                continue

            try:
                semaphore: asyncio.Semaphore = request.app.state.attachment_scan_semaphore
                async with semaphore:
                    result = await asyncio.to_thread(
                        analyze_attachment,
                        filename,
                        declared_mime,
                        data,
                        settings,
                        external_provider_consent=external_consent,
                    )
                results.append(result)
            finally:
                del data
        return AttachmentAnalysisResponse(results=results)

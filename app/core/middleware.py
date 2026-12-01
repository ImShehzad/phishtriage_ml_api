import asyncio
import time
from typing import Any


class AttachmentRequestGuardMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("path") != "/api/v1/analyze/attachments"
            or scope.get("method") != "POST"
        ):
            await self.app(scope, receive, send)
            return

        settings = scope["app"].state.settings
        max_bytes = settings.attachment_max_request_bytes
        timeout = settings.attachment_request_timeout_seconds
        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length", b"")
        if content_length:
            try:
                if int(content_length) > max_bytes:
                    await self._send_error(send, 413, "Request exceeds the configured size limit.")
                    return
            except ValueError:
                await self._send_error(send, 400, "Invalid request content length.")
                return

        started = time.monotonic()
        received_bytes = 0
        response_started = False

        async def limited_receive() -> dict[str, Any]:
            nonlocal received_bytes
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                raise asyncio.TimeoutError
            message = await asyncio.wait_for(receive(), timeout=remaining)
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > max_bytes:
                    raise _RequestTooLarge
            return message

        async def track_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await asyncio.wait_for(
                self.app(scope, limited_receive, track_send),
                timeout=timeout,
            )
        except _RequestTooLarge:
            if not response_started:
                await self._send_error(send, 413, "Request exceeds the configured size limit.")
        except asyncio.TimeoutError:
            if not response_started:
                await self._send_error(send, 408, "Attachment request timed out.")

    @staticmethod
    async def _send_error(send: Any, status_code: int, detail: str) -> None:
        body = ('{"detail":"' + detail + '"}').encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class _RequestTooLarge(Exception):
    pass

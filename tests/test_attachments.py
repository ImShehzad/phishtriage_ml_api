import asyncio
import hashlib
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient

from app.api.routers.attachments import AttachmentRateLimiter
from app.core.middleware import AttachmentRequestGuardMiddleware
from app.core.config import Settings
from app.main import app
from app.services.attachment_analysis import analyze_attachment
from app.services import attachment_analysis as attachment_service


UPLOAD_TOKEN = "test-attachment-upload-token-32chars"


def settings(**overrides):
    values = {
        "model_dir": None,
        "cors_origins": ("https://localhost:3000",),
        "trusted_auth_servers": frozenset(),
        "trusted_receiving_hops": frozenset(),
        "auth_results_provenance_established": False,
        "received_hops_provenance_established": False,
        "microsoft_headers_provenance_established": False,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture(scope="module")
def client():
    original_settings = app.state.settings
    original_limiter = app.state.attachment_rate_limiter
    app.state.settings = settings(attachment_analysis_token=UPLOAD_TOKEN)
    app.state.attachment_rate_limiter = AttachmentRateLimiter()
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.state.settings = original_settings
        app.state.attachment_rate_limiter = original_limiter


def _zip_file(entries):
    content = BytesIO()
    with ZipFile(content, "w", ZIP_DEFLATED) as archive:
        for name, value in entries:
            archive.writestr(name, value)
    return content.getvalue()


def _upload(client, files, data=None):
    return client.post(
        "/api/v1/analyze/attachments",
        headers={"Authorization": "Bearer " + UPLOAD_TOKEN},
        files=files,
        data=data or {"external_provider_consent": "false"},
    )


def test_multipart_upload_hashes_and_sanitizes_filename(client):
    content = b"%PDF-1.7\nexample"
    response = _upload(
        client,
        [("files", ("../../report.pdf", content, "application/pdf"))],
    )

    assert response.status_code == 200
    result = response.json()["results"][0]
    assert result["filename"] == "report.pdf"
    assert result["size"] == len(content)
    assert result["declared_mime_type"] == "application/pdf"
    assert result["detected_file_type"] == "PDF document"
    assert result["sha256"] == hashlib.sha256(content).hexdigest()
    assert result["scan_status"] == "not_scanned"
    assert result["verdict"] == "unknown"
    assert "Scanner unavailable" in " ".join(result["findings"])
    assert result["sent_to_external_provider"] is False


def test_upload_requires_bearer_token_and_is_disabled_without_configuration(client):
    unauthorized = client.post(
        "/api/v1/analyze/attachments",
        files=[("files", ("note.txt", b"sample", "text/plain"))],
    )
    assert unauthorized.status_code == 401

    previous = app.state.settings
    app.state.settings = settings()
    try:
        disabled = client.post(
            "/api/v1/analyze/attachments",
            headers={"Authorization": "Bearer " + UPLOAD_TOKEN},
            files=[("files", ("note.txt", b"sample", "text/plain"))],
        )
    finally:
        app.state.settings = previous
    assert disabled.status_code == 503


def test_upload_enforces_per_file_count_and_request_size_limits(client):
    previous = app.state.settings
    app.state.settings = settings(
        attachment_analysis_token=UPLOAD_TOKEN,
        attachment_max_file_bytes=3,
    )
    try:
        too_large = _upload(
            client,
            [("files", ("large.bin", b"1234", "application/octet-stream"))],
        )
        assert too_large.status_code == 200
        assert too_large.json()["results"][0]["scan_status"] == "failed"
        assert "size limit" in too_large.json()["results"][0]["findings"][0]

        app.state.settings = settings(
            attachment_analysis_token=UPLOAD_TOKEN,
            attachment_max_files=1,
        )
        too_many = _upload(
            client,
            [
                ("files", ("one.txt", b"1", "text/plain")),
                ("files", ("two.txt", b"2", "text/plain")),
            ],
        )
        assert too_many.status_code == 413

        app.state.settings = settings(
            attachment_analysis_token=UPLOAD_TOKEN,
            attachment_max_request_bytes=10,
        )
        oversized_request = _upload(
            client,
            [("files", ("data.txt", b"0123456789", "text/plain"))],
        )
        assert oversized_request.status_code == 413
    finally:
        app.state.settings = previous


def test_endpoint_rate_limits_authenticated_uploads(client):
    previous = app.state.settings
    app.state.settings = settings(
        attachment_analysis_token=UPLOAD_TOKEN,
        attachment_rate_limit_count=1,
    )
    app.state.attachment_rate_limiter = AttachmentRateLimiter()
    try:
        file = [("files", ("note.txt", b"content", "text/plain"))]
        assert _upload(client, file).status_code == 200
        limited = _upload(client, file)
        assert limited.status_code == 429
        assert limited.headers["Retry-After"] == "60"
    finally:
        app.state.settings = previous


def test_extension_and_mime_mismatch_are_reported_from_content():
    result = analyze_attachment(
        "invoice.txt",
        "text/plain",
        b"%PDF-1.7\n",
        settings(),
    )

    assert result.detected_file_type == "PDF document"
    assert any("extension .txt does not match" in item for item in result.findings)
    assert any("MIME type text/plain does not match" in item for item in result.findings)
    assert result.scan_status == "not_scanned"
    assert result.verdict == "suspicious"


@pytest.mark.parametrize(
    ("scanner_result", "expected_verdict"),
    [
        ("malicious", "malicious"),
        ("no_known_threat_detected", "no_known_threat_detected"),
    ],
)
def test_mocked_scanner_results_are_reported(scanner_result, expected_verdict):
    configured = settings(attachment_scanner_host="clamav.internal")
    result = analyze_attachment(
        "report.pdf",
        "application/pdf",
        b"%PDF-1.7\n",
        configured,
        scanner=lambda data, host, port, timeout: scanner_result,
    )

    assert result.scan_status == "scanned"
    assert result.verdict == expected_verdict
    assert result.scanner == "ClamAV"
    assert result.sent_to_external_provider is False


def test_static_pdf_finding_keeps_no_known_threat_from_being_overstated():
    result = analyze_attachment(
        "report.pdf",
        "application/pdf",
        b"%PDF-1.7\n/OpenAction /JavaScript",
        settings(attachment_scanner_host="clamav.internal"),
        scanner=lambda data, host, port, timeout: "no_known_threat_detected",
    )

    assert result.scan_status == "scanned"
    assert result.verdict == "suspicious"
    assert any("active-content marker" in item for item in result.findings)


def test_external_scanner_requires_consent_before_invocation():
    configured = settings(
        attachment_scanner_host="scanner.example",
        attachment_scanner_is_external=True,
    )

    def unexpected_scan(data, host, port, timeout):
        raise AssertionError("Scanner must not be invoked without consent.")

    result = analyze_attachment(
        "note.txt",
        "text/plain",
        b"ordinary content",
        configured,
        scanner=unexpected_scan,
    )

    assert result.scan_status == "not_scanned"
    assert result.sent_to_external_provider is False
    assert any("not authorized" in item for item in result.findings)


def test_external_scanner_endpoint_requires_explicit_consent(client):
    previous = app.state.settings
    app.state.settings = settings(
        attachment_analysis_token=UPLOAD_TOKEN,
        attachment_scanner_host="scanner.example",
        attachment_scanner_is_external=True,
    )
    try:
        response = _upload(
            client,
            [("files", ("note.txt", b"private file contents", "text/plain"))],
        )
    finally:
        app.state.settings = previous

    assert response.status_code == 428
    assert "private file contents" not in response.text


def test_request_guard_enforces_upload_timeout():
    async def run_guard():
        response_messages = []
        test_settings = settings(
            attachment_request_timeout_seconds=0.001,
            attachment_max_request_bytes=1024,
        )
        scope = {
            "type": "http",
            "path": "/api/v1/analyze/attachments",
            "method": "POST",
            "headers": [],
            "app": type("App", (), {"state": type("State", (), {"settings": test_settings})()})(),
        }

        async def receive():
            await asyncio.sleep(0.02)
            return {"type": "http.request", "body": b"x", "more_body": False}

        async def send(message):
            response_messages.append(message)

        async def application(inner_scope, inner_receive, inner_send):
            await inner_receive()

        await AttachmentRequestGuardMiddleware(application)(scope, receive, send)
        return response_messages

    messages = asyncio.run(run_guard())
    assert messages[0]["status"] == 408


@pytest.mark.parametrize(
    ("entries", "limits", "expected_warning"),
    [
        (
            [("one.txt", b"123456"), ("two.txt", b"7")],
            {"attachment_archive_max_expanded_bytes": 5},
            "expanded-size limit",
        ),
        (
            [("one.txt", b"1"), ("two.txt", b"2")],
            {"attachment_archive_max_files": 1},
            "nested-file count limit",
        ),
    ],
)
def test_archive_expanded_size_and_file_count_limits(entries, limits, expected_warning):
    result = analyze_attachment(
        "bundle.zip",
        "application/zip",
        _zip_file(entries),
        settings(**limits),
    )

    assert result.scan_status == "not_scanned"
    assert any(expected_warning in item for item in result.findings)


def test_nested_archive_depth_and_malformed_zip_are_reported():
    nested = _zip_file([("inner.txt", b"content")])
    outer = _zip_file([("nested.zip", nested)])
    depth_limited = analyze_attachment(
        "outer.zip",
        "application/zip",
        outer,
        settings(attachment_archive_max_depth=0),
    )
    malformed = analyze_attachment(
        "broken.zip",
        "application/zip",
        b"PK\x03\x04broken",
        settings(),
    )

    assert any("depth limit" in item for item in depth_limited.findings)
    assert any("malformed" in item for item in malformed.findings)


def test_archive_timeout_and_office_macro_active_content_checks(monkeypatch):
    archive = _zip_file(
        [
            ("word/document.xml", b"<document/>"),
            ("word/vbaProject.bin", b"macro"),
            ("word/activeX/control.bin", b"active"),
        ]
    )
    macro = analyze_attachment(
        "document.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        archive,
        settings(),
    )
    times = iter([0.0, 4.0])
    monkeypatch.setattr(attachment_service.time, "monotonic", lambda: next(times))
    timed_out = analyze_attachment(
        "bundle.zip",
        "application/zip",
        _zip_file([("file.txt", b"sample")]),
        settings(attachment_archive_timeout_seconds=3),
    )

    assert any("Office macro content" in item for item in macro.findings)
    assert any("Office active or embedded content" in item for item in macro.findings)
    assert any("extension .docx does not match" in item for item in macro.findings)
    assert any("time limit" in item for item in timed_out.findings)


def test_external_scanner_result_records_submission_after_consent():
    result = analyze_attachment(
        "note.txt",
        "text/plain",
        b"ordinary content",
        settings(
            attachment_scanner_host="scanner.example",
            attachment_scanner_is_external=True,
        ),
        external_provider_consent=True,
        scanner=lambda data, host, port, timeout: "no_known_threat_detected",
    )

    assert result.scan_status == "scanned"
    assert result.verdict == "no_known_threat_detected"
    assert result.sent_to_external_provider is True


def test_email_response_reports_attachment_capabilities_without_uploading_content(client):
    previous = app.state.settings
    app.state.settings = settings(attachment_analysis_token=UPLOAD_TOKEN)
    try:
        response = client.post(
            "/api/v1/analyze/email",
            json={"subject": "Notice", "body": "Text"},
        )
    finally:
        app.state.settings = previous

    assert response.status_code == 200
    capabilities = response.json()["attachment_analysis_capabilities"]
    assert capabilities["enabled"] is True
    assert capabilities["scanner_configured"] is False
    assert capabilities["scanner_is_external"] is False
    assert response.json()["url_analysis"]["url_count"] == 0

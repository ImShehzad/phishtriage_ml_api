import logging

from app.core.config import Settings
from app.schemas.analysis import (
    AttachmentAnalysisCapabilities,
    AttachmentFinding,
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    MLClassification,
)
from app.services.attachment_analysis import clamav_is_available
from app.services.header_analysis import analyze_headers
from app.services.model_service import ModelService
from app.services.url_analysis import analyze_urls


logger = logging.getLogger(__name__)
REVIEWABLE_EXTENSIONS = {
    ".bat", ".cmd", ".com", ".exe", ".hta", ".iso", ".jar",
    ".js", ".lnk", ".msi", ".ps1", ".scr", ".vbs",
}


def _attachment_findings(request: EmailAnalysisRequest) -> list[AttachmentFinding]:
    findings = []
    for attachment in request.attachments:
        filename = attachment.name.strip()
        extension = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        risky = extension in REVIEWABLE_EXTENSIONS
        findings.append(AttachmentFinding(
            filename=filename[:500],
            extension=extension,
            size=attachment.size,
            content_type=attachment.content_type[:200],
            status="review" if risky else "metadata_only",
            reasons=(
                ["File type can contain executable or active content; file contents were not scanned."]
                if risky
                else ["Only attachment metadata was available; file contents were not scanned."]
            ),
        ))
    return findings


def _combine_risk(
    prediction: str | None,
    decision_score: float | None,
    url_risk: str,
    has_risky_attachment: bool,
) -> tuple[str, str]:
    if prediction == "PHISHING":
        risk = (
            "HIGH"
            if url_risk == "HIGH" or (decision_score is not None and decision_score >= 2)
            else "MEDIUM"
        )
        return "suspicious", risk

    if prediction == "BENIGN":
        risk = (
            "MEDIUM"
            if url_risk == "HIGH" or (decision_score is not None and decision_score > -1)
            else "LOW"
        )
        if has_risky_attachment and risk == "LOW":
            risk = "MEDIUM"
        return ("review" if risk != "LOW" else "no_obvious_signals"), risk

    if url_risk == "HIGH":
        return "review", "HIGH"
    if url_risk == "MEDIUM" or has_risky_attachment:
        return "review", "MEDIUM"
    return "unknown", "UNKNOWN"


def analyze_email(
    request: EmailAnalysisRequest,
    model_service: ModelService | None,
    settings: Settings,
) -> EmailAnalysisResponse:
    text = f"{request.subject}\n{request.body}"
    urls = analyze_urls(text)
    headers = analyze_headers(request.headers, settings)
    attachments = _attachment_findings(request)
    limitations = list(headers.limitations)
    prediction = None
    decision_score = None
    ml_status = "not_available"

    if model_service is not None and model_service.loaded:
        try:
            prediction, decision_score = model_service.predict(request.subject, request.body)
            ml_status = "completed"
        except Exception:
            logger.exception("Email classification failed; message content was not logged.")
            limitations.append("The classifier could not process this message.")
    else:
        limitations.append("The classifier is unavailable because its required model artifacts did not load.")

    risky_attachment = any(item.status == "review" for item in attachments)
    scanner_configured = bool(settings.attachment_scanner_host)
    scanner_available = scanner_configured and clamav_is_available(
        settings.attachment_scanner_host,
        settings.attachment_scanner_port,
        settings.attachment_scanner_health_timeout_seconds,
    )
    verdict, risk_level = _combine_risk(
        prediction,
        decision_score,
        urls.overall_risk,
        risky_attachment,
    )
    status = (
        "partial"
        if ml_status != "completed" or headers.status != "completed"
        else "completed"
    )
    if verdict == "suspicious":
        summary = (
            "Overall assessment: suspicious based on the model classification and available message "
            "signals. The model classification is separate from this assessment."
        )
    elif verdict == "review":
        summary = (
            "Overall assessment: review recommended based on the available checks. "
            f"Model classification: {prediction or 'not available'}. "
            "Review URL and attachment metadata separately; attachment contents were not scanned."
        )
    elif verdict == "no_obvious_signals":
        assessment_basis = (
            "The assessment uses the completed model classification, URL heuristic checks, "
            "and available attachment metadata."
            if attachments
            else "The assessment uses the completed model classification and URL heuristic checks; "
            "attachment metadata was not available."
        )
        summary = (
            f"Model classification: {prediction}. Overall assessment: LOW. {assessment_basis} "
            "No strong threat indicators were found among the checks completed. "
            "This LOW assessment reflects available evidence; it is not a guarantee of safety "
            "and does not guarantee that the email is safe. "
            "Attachment contents were not scanned."
        )
    else:
        summary = (
            "Overall assessment is unavailable or incomplete. Review the available model "
            "classification separately and consider the limitations below."
        )
    if headers.analysis_quality:
        quality_codes = {warning.code for warning in headers.analysis_quality}
        if "NO_PARSEABLE_HEADERS" in quality_codes:
            quality_summary = (
                " Header-based checks were unavailable; review the analysis quality warnings below."
            )
        elif any(
            code.startswith("MALFORMED_") or code == "PARSER_LIMIT_REACHED"
            for code in quality_codes
        ):
            quality_summary = (
                " Some header fields could not be interpreted; review the parsing warnings below."
            )
        elif "MISSING_FROM" in quality_codes:
            quality_summary = (
                " Some identity fields were missing; review the analysis quality warnings below."
            )
        else:
            quality_summary = (
                " Some header fields were duplicated or inconsistent; "
                "review the analysis quality warnings below."
            )
        summary += quality_summary + (
            " Parsing warnings describe analysis quality and are not, by themselves, threat evidence."
        )

    checks_performed = ["URL extraction and heuristic inspection"]
    checks_not_performed = list(headers.limitations[:4])
    if ml_status == "completed":
        checks_performed.append("Message classification")
    else:
        checks_not_performed.append("Message classification was not completed.")
    if headers.headers_present:
        checks_performed.append("Available internet headers were parsed.")
    elif request.headers:
        checks_not_performed.append(
            "Supplied internet header data contained no parseable fields."
        )
    else:
        checks_not_performed.append(
            "Internet headers were not returned by Office.js; no header parsing was possible."
        )
    if attachments:
        checks_performed.append("Attachment metadata was reviewed; contents were not scanned.")
    else:
        checks_not_performed.append("Attachment metadata was not available.")
    checks_not_performed.extend([
        "URL reputation and destination content were not checked.",
        "Attachment contents were not downloaded or scanned.",
    ])
    checks_performed = list(dict.fromkeys(checks_performed))
    checks_not_performed = list(dict.fromkeys(checks_not_performed))
    return EmailAnalysisResponse(
        status=status,
        verdict=verdict,
        risk_level=risk_level,
        summary=summary,
        ml_classification=MLClassification(
            status=ml_status,
            prediction=prediction,
        ),
        url_analysis=urls,
        header_analysis=headers,
        sender_identity={
            **headers.normalized_identity.get("addresses", {}),
        },
        identity_comparisons=headers.identity_comparisons,
        analysis_quality=headers.analysis_quality,
        routing_indicators=headers.received_hops,
        attachment_findings=attachments,
        attachment_analysis_capabilities=AttachmentAnalysisCapabilities(
            enabled=bool(settings.attachment_analysis_token),
            scanner_configured=scanner_configured,
            scanner_available=scanner_available,
            scanner_provider="ClamAV" if scanner_configured else None,
            scanner_is_external=(
                scanner_configured and settings.attachment_scanner_is_external
            ),
            max_files=settings.attachment_max_files,
            max_file_bytes=settings.attachment_max_file_bytes,
            max_request_bytes=settings.attachment_max_request_bytes,
        ),
        limitations=list(dict.fromkeys(limitations + checks_not_performed)),
        checks_performed=checks_performed,
        checks_not_performed=checks_not_performed,
    )

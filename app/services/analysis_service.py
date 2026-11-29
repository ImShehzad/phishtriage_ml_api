import logging

from app.core.config import Settings
from app.schemas.analysis import (
    AttachmentFinding,
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    MLClassification,
)
from app.services.header_analysis import analyze_headers
from app.services.model_service import ModelService
from app.services.url_analysis import analyze_urls


logger = logging.getLogger(__name__)
RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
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
            status="review" if risky else "no_obvious_signal",
            reasons=(
                ["File type can contain executable or active content; file contents were not scanned."]
                if risky
                else ["Only Office.js attachment metadata was available; file contents were not scanned."]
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
        summary = "Review recommended: the classifier or other available signals indicate potential risk."
    elif verdict == "review":
        summary = "Review recommended based on the available classification, URL, and attachment signals."
    elif verdict == "no_obvious_signals":
        summary = "No major signals were identified by the available checks; this does not guarantee safety."
    else:
        summary = "A complete assessment was not available; review the reported limitations."

    limitations.append("Attachment contents were not downloaded or scanned.")
    limitations.append("URL reputation and destination content were not checked.")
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
            "office_sender": request.sender,
            **headers.normalized_identity.get("addresses", {}),
        },
        routing_indicators=headers.received_hops,
        attachment_findings=attachments,
        limitations=list(dict.fromkeys(limitations)),
    )

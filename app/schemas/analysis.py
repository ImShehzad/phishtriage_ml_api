from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


CheckStatus = Literal[
    "reported",
    "trusted_report",
    "independently_verified",
    "not_available",
    "unknown",
    "untrusted_report",
]


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AttachmentInput(APIModel):
    name: str = Field(default="", max_length=500)
    content_type: str = Field(default="", max_length=200)
    size: int = Field(default=0, ge=0, le=2_147_483_647)


class EmailAnalysisRequest(APIModel):
    subject: str = Field(default="", max_length=2_000)
    body: str = Field(default="", max_length=1_000_000)
    sender: str = Field(default="", max_length=500)
    headers: str = Field(default="", max_length=262_144)
    attachments: list[AttachmentInput] = Field(default_factory=list, max_length=100)


class HeaderAnalysisRequest(APIModel):
    headers: str = Field(..., max_length=262_144)


class Indicator(APIModel):
    code: str
    severity: Literal["info", "low", "medium", "high"]
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class AnalysisQualityWarning(APIModel):
    code: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class IdentityComparison(APIModel):
    name: Literal[
        "From vs Sender",
        "From vs Reply-To",
        "From vs Return-Path",
    ]
    state: Literal["Match", "Mismatch", "Not present", "Not comparable"]
    explanation: str
    from_domain: Optional[str] = None
    other_domain: Optional[str] = None
    comparison_basis: str = "Exact normalized mailbox; local-part case-sensitive, domain case-insensitive."


class ReportedMethod(APIModel):
    method: str
    method_version: Optional[str] = None
    result: str
    reason: Optional[str] = None
    properties: dict[str, str] = Field(default_factory=dict)
    status: CheckStatus
    report_state: Literal["parsed"] = "parsed"
    independently_verified: bool = False


class AuthenticationResult(APIModel):
    authserv_id: str
    status: CheckStatus
    source: str
    version: Optional[str] = None
    methods: list[ReportedMethod] = Field(default_factory=list)
    malformed: bool = False
    report_state: Literal["parsed"] = "parsed"
    independently_verified: bool = False


class SPFAnalysis(APIModel):
    status: CheckStatus
    result: str
    reported_results: list[dict[str, Any]] = Field(default_factory=list)
    received_spf: list[dict[str, Any]] = Field(default_factory=list)
    independently_verified: bool = False
    verification_status: Literal["not_performed", "independently_verified"] = "not_performed"


class DKIMSignature(APIModel):
    tags: dict[str, str] = Field(default_factory=dict)
    status: CheckStatus = "not_available"
    verification: str = "not_performed"
    limitations: list[str] = Field(default_factory=list)
    malformed: bool = False


class DKIMAnalysis(APIModel):
    status: CheckStatus
    signatures: list[DKIMSignature] = Field(default_factory=list)
    reported_results: list[dict[str, Any]] = Field(default_factory=list)
    independently_verified: bool = False
    verification_status: Literal["not_performed", "independently_verified"] = "not_performed"


class DMARCAnalysis(APIModel):
    status: CheckStatus
    result: str
    reported_results: list[dict[str, Any]] = Field(default_factory=list)
    policy: Optional[str] = None
    alignment: Optional[dict[str, Any]] = None
    independently_verified: bool = False
    verification_status: Literal["not_performed", "independently_verified"] = "not_performed"


class ARCAnalysis(APIModel):
    present: bool
    status: CheckStatus
    chain: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    independently_verified: bool = False
    verification_status: Literal["not_performed", "independently_verified"] = "not_performed"


class HeaderAnalysis(APIModel):
    status: Literal["completed", "partial", "failed"]
    headers_present: bool = False
    authentication_results: list[AuthenticationResult] = Field(default_factory=list)
    spf: SPFAnalysis
    dkim: DKIMAnalysis
    dmarc: DMARCAnalysis
    arc: ARCAnalysis
    normalized_identity: dict[str, Any] = Field(default_factory=dict)
    identity_comparisons: list[IdentityComparison] = Field(default_factory=list)
    addressing: dict[str, Any] = Field(default_factory=dict)
    message_metadata: dict[str, Any] = Field(default_factory=dict)
    received_hops: list[dict[str, Any]] = Field(default_factory=list)
    provider_signals: dict[str, Any] = Field(default_factory=dict)
    indicators: list[Indicator] = Field(default_factory=list)
    analysis_quality: list[AnalysisQualityWarning] = Field(default_factory=list)
    summary: str
    limitations: list[str] = Field(default_factory=list)


class URLFinding(APIModel):
    url: str
    domain: str = ""
    risk: Literal["HIGH", "MEDIUM", "LOW"]
    reasons: list[str] = Field(default_factory=list)


class URLAnalysis(APIModel):
    url_count: int
    overall_risk: Literal["HIGH", "MEDIUM", "LOW", "NONE"]
    urls: list[URLFinding] = Field(default_factory=list)


class MLClassification(APIModel):
    status: Literal["completed", "not_available"]
    prediction: Optional[Literal["PHISHING", "BENIGN"]] = None


class AttachmentFinding(APIModel):
    filename: str
    extension: str
    size: int
    content_type: str
    status: Literal["review", "metadata_only"]
    reasons: list[str] = Field(default_factory=list)


class AttachmentAnalysisCapabilities(APIModel):
    enabled: bool
    scanner_configured: bool
    scanner_available: bool
    scanner_provider: Optional[str] = None
    scanner_is_external: bool
    max_files: int
    max_file_bytes: int
    max_request_bytes: int


class AttachmentScanResult(APIModel):
    filename: str
    size: int
    declared_mime_type: str
    detected_file_type: str
    sha256: Optional[str] = None
    scan_status: Literal[
        "scanned",
        "not_scanned",
        "unsupported",
        "scan_failed",
        "pending",
    ]
    verdict: Literal[
        "malicious",
        "suspicious",
        "no_known_threat_detected",
        "unknown",
    ]
    scanner: Optional[str] = None
    scan_time_ms: Optional[int] = None
    findings: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    sent_to_external_provider: bool = False


class AttachmentAnalysisResponse(APIModel):
    results: list[AttachmentScanResult]


class EmailAnalysisResponse(APIModel):
    status: Literal["completed", "partial", "failed"]
    verdict: Literal["suspicious", "review", "no_obvious_signals", "unknown"]
    risk_level: Literal["HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    summary: str
    ml_classification: MLClassification
    url_analysis: URLAnalysis
    header_analysis: HeaderAnalysis
    sender_identity: dict[str, Any] = Field(default_factory=dict)
    identity_comparisons: list[IdentityComparison] = Field(default_factory=list)
    analysis_quality: list[AnalysisQualityWarning] = Field(default_factory=list)
    routing_indicators: list[dict[str, Any]] = Field(default_factory=list)
    attachment_findings: list[AttachmentFinding] = Field(default_factory=list)
    attachment_analysis_capabilities: AttachmentAnalysisCapabilities
    limitations: list[str] = Field(default_factory=list)
    checks_performed: list[str] = Field(default_factory=list)
    checks_not_performed: list[str] = Field(default_factory=list)


class HealthResponse(APIModel):
    status: Literal["healthy", "degraded"]
    model_loaded: bool
    scanner_configured: bool
    scanner_available: bool
    scanner_provider: Optional[str] = None


class CompatibilityPredictionResponse(APIModel):
    prediction: Literal["PHISHING", "BENIGN"]
    risk_level: Literal["HIGH", "MEDIUM", "LOW"]
    url_analysis: URLAnalysis

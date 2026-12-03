import os
from dataclasses import dataclass
from pathlib import Path


def _csv_setting(name: str, default: str = "") -> frozenset[str]:
    normalized = set()
    for raw_value in os.getenv(name, default).split(","):
        value = raw_value.strip().lower().rstrip(".")
        if not value:
            continue
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError(f"{name} contains an invalid internationalized host ID.") from error
        normalized.add(value)
    return frozenset(normalized)


def _bool_setting(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes"}


def _int_setting(name: str, default: int, minimum: int, maximum: int) -> int:
    value = os.getenv(name, str(default)).strip()
    try:
        parsed = int(value)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer.") from error
    if not minimum <= parsed <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return parsed


@dataclass(frozen=True)
class Settings:
    model_dir: Path
    cors_origins: tuple[str, ...]
    trusted_auth_servers: frozenset[str]
    trusted_receiving_hops: frozenset[str]
    auth_results_provenance_established: bool
    received_hops_provenance_established: bool
    microsoft_headers_provenance_established: bool
    attachment_analysis_token: str = ""
    attachment_max_files: int = 10
    attachment_max_file_bytes: int = 10_485_760
    attachment_max_request_bytes: int = 25_165_824
    attachment_request_timeout_seconds: int = 45
    attachment_rate_limit_count: int = 10
    attachment_rate_limit_window_seconds: int = 60
    attachment_scanner_host: str = ""
    attachment_scanner_port: int = 3310
    attachment_scanner_is_external: bool = False
    attachment_scanner_timeout_seconds: int = 15
    attachment_scanner_health_timeout_seconds: int = 2
    attachment_archive_max_files: int = 100
    attachment_archive_max_expanded_bytes: int = 50_000_000
    attachment_archive_max_depth: int = 3
    attachment_archive_timeout_seconds: int = 3


def get_settings() -> Settings:
    default_model_dir = Path(__file__).resolve().parents[2] / "models" / "phase2_ml_baselines"
    model_dir = Path(os.getenv("PHISHTRIAGE_MODEL_DIR", str(default_model_dir))).expanduser()
    cors_origins = tuple(
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "https://localhost:3000,http://localhost:3000",
        ).split(",")
        if origin.strip()
    )
    attachment_analysis_token = os.getenv("ATTACHMENT_ANALYSIS_TOKEN", "").strip()
    if attachment_analysis_token and len(attachment_analysis_token) < 32:
        raise ValueError("ATTACHMENT_ANALYSIS_TOKEN must contain at least 32 characters.")
    return Settings(
        model_dir=model_dir,
        cors_origins=cors_origins,
        trusted_auth_servers=_csv_setting("TRUSTED_AUTH_SERVERS"),
        trusted_receiving_hops=_csv_setting("TRUSTED_RECEIVING_HOPS"),
        auth_results_provenance_established=_bool_setting(
            "AUTH_RESULTS_PROVENANCE_ESTABLISHED"
        ),
        received_hops_provenance_established=_bool_setting(
            "RECEIVED_HOPS_PROVENANCE_ESTABLISHED"
        ),
        microsoft_headers_provenance_established=_bool_setting(
            "MICROSOFT_HEADERS_PROVENANCE_ESTABLISHED"
        ),
        attachment_analysis_token=attachment_analysis_token,
        attachment_max_files=_int_setting("ATTACHMENT_MAX_FILES", 10, 1, 25),
        attachment_max_file_bytes=_int_setting(
            "ATTACHMENT_MAX_FILE_BYTES", 10_485_760, 1, 52_428_800
        ),
        attachment_max_request_bytes=_int_setting(
            "ATTACHMENT_MAX_REQUEST_BYTES", 25_165_824, 1, 104_857_600
        ),
        attachment_request_timeout_seconds=_int_setting(
            "ATTACHMENT_REQUEST_TIMEOUT_SECONDS", 45, 1, 300
        ),
        attachment_rate_limit_count=_int_setting(
            "ATTACHMENT_RATE_LIMIT_COUNT", 10, 1, 1000
        ),
        attachment_rate_limit_window_seconds=_int_setting(
            "ATTACHMENT_RATE_LIMIT_WINDOW_SECONDS", 60, 1, 86_400
        ),
        attachment_scanner_host=os.getenv("CLAMAV_HOST", "").strip(),
        attachment_scanner_port=_int_setting("CLAMAV_PORT", 3310, 1, 65_535),
        attachment_scanner_is_external=_bool_setting("ATTACHMENT_SCANNER_IS_EXTERNAL"),
        attachment_scanner_timeout_seconds=_int_setting(
            "CLAMAV_TIMEOUT_SECONDS", 15, 1, 120
        ),
        attachment_scanner_health_timeout_seconds=_int_setting(
            "CLAMAV_HEALTH_TIMEOUT_SECONDS", 2, 1, 15
        ),
        attachment_archive_max_files=_int_setting(
            "ATTACHMENT_ARCHIVE_MAX_FILES", 100, 1, 10_000
        ),
        attachment_archive_max_expanded_bytes=_int_setting(
            "ATTACHMENT_ARCHIVE_MAX_EXPANDED_BYTES", 50_000_000, 1, 500_000_000
        ),
        attachment_archive_max_depth=_int_setting(
            "ATTACHMENT_ARCHIVE_MAX_DEPTH", 3, 0, 10
        ),
        attachment_archive_timeout_seconds=_int_setting(
            "ATTACHMENT_ARCHIVE_TIMEOUT_SECONDS", 3, 1, 60
        ),
    )

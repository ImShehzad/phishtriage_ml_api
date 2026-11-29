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


@dataclass(frozen=True)
class Settings:
    model_dir: Path
    cors_origins: tuple[str, ...]
    trusted_auth_servers: frozenset[str]
    trusted_receiving_hops: frozenset[str]
    auth_results_provenance_established: bool
    received_hops_provenance_established: bool
    microsoft_headers_provenance_established: bool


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
    )

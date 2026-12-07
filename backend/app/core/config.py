"""Environment-driven, secure-by-default application settings."""

from dataclasses import dataclass
from os import getenv
from pathlib import Path


BACKEND_DIR = Path(__file__).resolve().parents[2]


def _csv_setting(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(item.strip().rstrip("/") for item in getenv(name, default).split(",") if item.strip())


def _float_setting(name: str, default: float) -> float:
    try:
        return float(getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be a number.") from exc


def _int_setting(name: str, default: int) -> int:
    try:
        return int(getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc


@dataclass(frozen=True)
class Settings:
    app_name: str = "WebVulnScanner"
    database_url: str = getenv(
        "DATABASE_URL", f"sqlite:///{BACKEND_DIR / 'data' / 'webvulnscanner.db'}"
    )
    cors_origins: tuple[str, ...] = _csv_setting(
        "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    )
    local_lab_mode: bool = getenv("LOCAL_LAB_MODE", "false").lower() == "true"
    allowed_lab_targets: tuple[str, ...] = _csv_setting("ALLOWED_LAB_TARGETS")
    allowed_redirect_origins: tuple[str, ...] = _csv_setting("ALLOWED_REDIRECT_ORIGINS")
    local_registration_enabled: bool = getenv("LOCAL_REGISTRATION_ENABLED", "false").lower() == "true"
    local_registration_token: str = getenv("LOCAL_REGISTRATION_TOKEN", "")
    local_api_hosts: tuple[str, ...] = _csv_setting("LOCAL_API_HOSTS", "127.0.0.1:8000,localhost:8000,[::1]:8000")
    local_frontend_origins: tuple[str, ...] = _csv_setting("LOCAL_FRONTEND_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173")
    connect_timeout_seconds: float = 5.0
    read_timeout_seconds: float = 10.0
    max_response_header_bytes: int = 32_768
    max_response_bytes: int = 1_000_000
    max_redirects: int = 3
    requests_per_second: float = _float_setting("REQUESTS_PER_SECOND", 1.0)
    max_concurrent_requests: int = _int_setting("MAX_CONCURRENT_REQUESTS", 4)
    max_tracked_origins: int = _int_setting("MAX_TRACKED_ORIGINS", 1024)
    recon_max_pages: int = _int_setting("RECON_MAX_PAGES", 5)
    recon_max_links_per_page: int = _int_setting("RECON_MAX_LINKS_PER_PAGE", 50)
    recon_max_total_links: int = _int_setting("RECON_MAX_TOTAL_LINKS", 200)
    recon_max_depth: int = _int_setting("RECON_MAX_DEPTH", 1)
    recon_time_budget_seconds: float = _float_setting("RECON_TIME_BUDGET_SECONDS", 20.0)


settings = Settings()

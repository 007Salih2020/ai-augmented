"""Application configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _resolve_env_file() -> Path | None:
    explicit = os.getenv("ENV_FILE") or os.getenv("APP_ENV_FILE")
    if explicit:
        candidate = Path(explicit).expanduser()
        if not candidate.is_absolute():
            candidate = (PROJECT_ROOT / candidate).resolve()
        return candidate if candidate.exists() else None

    for candidate_name in (".env", ".env.local", ".env.dev", ".env.prod"):
        candidate = PROJECT_ROOT / candidate_name
        if candidate.exists():
            return candidate
    return None


ENV_FILE = _resolve_env_file()
if ENV_FILE is not None:
    load_dotenv(ENV_FILE)


def _first_env(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name)
        if value is not None and value.strip() != "":
            return value.strip()
    return default


def _get_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _get_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    return int(value)


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "local")
    log_level: str = os.getenv("LOG_LEVEL", "INFO")
    database_url: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(PROJECT_ROOT / 'data' / 'ai_augmented.db').resolve()}",
    )
    api_host: str = os.getenv("API_HOST", "0.0.0.0")
    api_port: int = _get_int("API_PORT", 8000)
    model_provider: str = _first_env("MODEL_PROVIDER", default="azure")

    azure_openai_endpoint: str = _first_env("AZURE_OPENAI_ENDPOINT")
    azure_openai_api_key: str = _first_env(
        "AZURE_OPENAI_API_KEY",
        "OPENAI_API_KEY",
    )
    azure_openai_api_version: str = _first_env(
        "AZURE_OPENAI_API_VERSION",
        "AZURE_API_VERSION",
        default="2024-10-21",
    )
    azure_openai_chat_deployment: str = _first_env(
        "AZURE_OPENAI_CHAT_DEPLOYMENT",
        "DEPLOYMENT_NAME_CHAT",
        "AZURE_OPENAI_DEPLOYMENT",
    )
    azure_openai_reasoning_deployment: str = _first_env(
        "AZURE_OPENAI_REASONING_DEPLOYMENT",
        "DEPLOYMENT_NAME_REASONING",
    )
    azure_openai_vision_deployment: str = _first_env(
        "AZURE_OPENAI_VISION_DEPLOYMENT",
        "DEPLOYMENT_NAME_VISION",
    )

    graph_base_url: str = os.getenv("GRAPH_BASE_URL", "https://graph.microsoft.com")
    graph_access_token: str = os.getenv("GRAPH_ACCESS_TOKEN", "")

    enable_vision_analysis: bool = _get_bool("ENABLE_VISION_ANALYSIS", False)
    enable_browser_analysis: bool = _get_bool("ENABLE_BROWSER_ANALYSIS", False)
    browser_analysis_mode: str = os.getenv("BROWSER_ANALYSIS_MODE", "stub")
    screenshot_output_dir: str = os.getenv(
        "SCREENSHOT_OUTPUT_DIR",
        str((PROJECT_ROOT / "data" / "screenshots").resolve()),
    )

    secret_redaction_enabled: bool = _get_bool("SECRET_REDACTION_ENABLED", True)
    save_raw_uploads: bool = _get_bool("SAVE_RAW_UPLOADS", False)
    max_upload_mb: int = _get_int("MAX_UPLOAD_MB", 10)
    request_timeout_seconds: int = _get_int("REQUEST_TIMEOUT_SECONDS", 30)
    streamlit_port: int = _get_int("STREAMLIT_PORT", 8504)

    streamlit_backend_url: str = os.getenv(
        "STREAMLIT_BACKEND_URL", f"http://127.0.0.1:{os.getenv('API_PORT', '8000')}"
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached application settings instance."""
    return Settings()

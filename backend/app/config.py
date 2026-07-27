from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_NAME: str = "AI-Powered Security Copilot"

    # Defaults to a local SQLite file for zero-setup local dev. Point this at
    # Postgres for production, e.g.:
    # postgresql+psycopg2://user:password@localhost:5432/security_copilot
    DATABASE_URL: str = "sqlite:///./security_copilot.db"

    ANTHROPIC_API_KEY: str | None = None
    ANTHROPIC_MODEL: str = "claude-opus-5"

    UPLOAD_DIR: Path = BASE_DIR / "uploads"
    REPORTS_DIR: Path = BASE_DIR / "reports"
    MAX_UPLOAD_SIZE_MB: int = 200

    ALLOWED_ORIGINS: list[str] = ["*"]

    GITHUB_CLONE_DEPTH: int = 1
    SCAN_MAX_FILE_SIZE_KB: int = 1024


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    settings.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return settings

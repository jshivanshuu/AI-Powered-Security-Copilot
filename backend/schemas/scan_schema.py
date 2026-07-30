from datetime import datetime

from pydantic import BaseModel, ConfigDict

from database.models import ScanStatus


class ScanCreate(BaseModel):
    auto_explain: bool = False


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    status: ScanStatus
    security_score: float | None
    risk_level: str | None
    files_scanned: int
    auto_explain: bool
    current_stage: str | None
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None


class ScanSummary(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    info: int


class RepositoryOverview(BaseModel):
    languages: list[str]
    frameworks: list[str]
    entry_points: list[str]
    config_files: list[str]
    dependency_files: list[str]
    project_structure: dict
    total_files: int
    lines_of_code: int
    secret_count: int
    dependency_count: int
    configuration_count: int

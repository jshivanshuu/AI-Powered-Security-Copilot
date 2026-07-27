from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from database.models import SourceType


class ProjectCreate(BaseModel):
    name: str
    description: str | None = None
    source_type: SourceType
    repo_url: str | None = None

    @field_validator("repo_url")
    @classmethod
    def repo_url_required_for_github(cls, v: str | None, info):
        if info.data.get("source_type") == SourceType.GITHUB and not v:
            raise ValueError("repo_url is required when source_type is 'github'")
        return v


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: str | None
    source_type: SourceType
    repo_url: str | None
    source_path: str | None
    created_at: datetime
    updated_at: datetime

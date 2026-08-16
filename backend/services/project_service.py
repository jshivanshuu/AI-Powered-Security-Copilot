from pathlib import Path

from fastapi import UploadFile
from sqlalchemy.orm import Session

from database.models import Project, SourceType
from utils.file_handler import save_upload
from utils.logger import get_logger

logger = get_logger(__name__)


def create_project(db: Session, name: str, description: str | None, source_type: SourceType, repo_url: str | None) -> Project:
    project = Project(
        name=name,
        description=description,
        source_type=source_type,
        repo_url=repo_url,
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    return project


def attach_upload(db: Session, project: Project, upload: UploadFile) -> Project:
    source_path: Path = save_upload(project.id, upload)
    project.source_path = str(source_path)
    db.commit()
    db.refresh(project)
    return project


def list_projects(db: Session) -> list[Project]:
    return db.query(Project).order_by(Project.created_at.desc()).all()


def get_project(db: Session, project_id: str) -> Project | None:
    return db.query(Project).filter(Project.id == project_id).first()


def delete_project(db: Session, project: Project) -> None:
    db.delete(project)
    db.commit()

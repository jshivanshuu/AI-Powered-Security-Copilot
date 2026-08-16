"""Owns temporary repository workspaces; analysis services only receive a Path."""
import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

from app.config import get_settings
from database.models import Project, Scan, SourceType, Workspace, WorkspaceStatus
from utils.file_handler import IGNORED_DIR_NAMES

settings = get_settings()


class WorkspaceError(Exception): pass


def _remove_noise(root: Path) -> None:
    for path in root.rglob("*"):
        if path.is_dir() and path.name in IGNORED_DIR_NAMES:
            shutil.rmtree(path, ignore_errors=True)


def acquire(db, scan: Scan, project: Project) -> tuple[Workspace, Path]:
    """Create an isolated UUID workspace and consume the staged upload or clone."""
    workspace_root = settings.WORKSPACES_DIR / str(uuid4())
    source = workspace_root / "source"
    workspace_root.mkdir(parents=True, exist_ok=False)
    workspace = Workspace(scan_id=scan.id, project_id=project.id, path=str(workspace_root), status=WorkspaceStatus.CREATED, expires_at=datetime.utcnow() + timedelta(hours=2))
    db.add(workspace); db.commit(); db.refresh(workspace)
    try:
        if project.source_type == SourceType.GITHUB:
            if not project.repo_url: raise WorkspaceError("GitHub repository URL is missing")
            result = subprocess.run(["git", "clone", "--depth", str(settings.GITHUB_CLONE_DEPTH), project.repo_url, str(source)], capture_output=True, text=True, timeout=300)
            if result.returncode != 0: raise WorkspaceError(result.stderr.strip() or "git clone failed")
        else:
            if not project.source_path or not Path(project.source_path).exists(): raise WorkspaceError("Uploaded source is unavailable")
            shutil.move(project.source_path, source)
            project.source_path = None  # source is no longer retained by the project
        _remove_noise(source)
        workspace.status = WorkspaceStatus.ACTIVE; db.commit()
        return workspace, source
    except Exception as exc:
        workspace.status = WorkspaceStatus.FAILED; workspace.error_message = str(exc); db.commit()
        cleanup(db, workspace)
        raise WorkspaceError(str(exc)) from exc


def cleanup(db, workspace: Workspace) -> None:
    """Best-effort cleanup; call from a scan job's finally block."""
    try:
        shutil.rmtree(Path(workspace.path), ignore_errors=True)
    finally:
        workspace.status = WorkspaceStatus.CLEANED
        workspace.cleaned_at = datetime.utcnow()
        db.commit()

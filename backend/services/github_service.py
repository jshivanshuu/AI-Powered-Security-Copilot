import shutil
import subprocess
from pathlib import Path
from uuid import uuid4

from app.config import get_settings
from utils.logger import get_logger

logger = get_logger(__name__)
settings = get_settings()


class GitCloneError(Exception):
    pass


def clone_repository(project_id: str, repo_url: str) -> Path:
    """Shallow-clone a public GitHub repository into an upload-scoped folder."""
    project_dir = settings.UPLOAD_DIR / project_id
    dest_dir = project_dir / "source"

    if dest_dir.exists():
        shutil.rmtree(dest_dir, ignore_errors=True)
    project_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        "git",
        "clone",
        "--depth",
        str(settings.GITHUB_CLONE_DEPTH),
        repo_url,
        str(dest_dir),
    ]

    logger.info("Cloning repository %s into %s", repo_url, dest_dir)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

    if result.returncode != 0:
        raise GitCloneError(result.stderr.strip() or "git clone failed")

    return dest_dir

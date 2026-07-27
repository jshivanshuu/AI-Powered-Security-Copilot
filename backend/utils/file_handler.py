import shutil
import zipfile
from pathlib import Path
from uuid import uuid4

from fastapi import UploadFile

from app.config import get_settings
from utils.logger import get_logger

logger = get_logger(__name__)
settings = get_settings()

IGNORED_DIR_NAMES = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".idea",
    ".vscode",
}

SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rb",
    ".php",
    ".c",
    ".cpp",
    ".cs",
    ".yml",
    ".yaml",
    ".json",
    ".env",
    ".sql",
    ".html",
}


def _safe_extract(zip_path: Path, dest_dir: Path) -> None:
    """Extract a zip file while guarding against zip-slip path traversal."""
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            target_path = (dest_dir / member).resolve()
            if not str(target_path).startswith(str(dest_dir.resolve())):
                logger.warning("Skipping unsafe zip entry: %s", member)
                continue
        zf.extractall(dest_dir)


def save_upload(project_id: str, upload: UploadFile) -> Path:
    """Save an uploaded project archive (zip) and extract it to a project-scoped folder."""
    project_dir = settings.UPLOAD_DIR / project_id
    project_dir.mkdir(parents=True, exist_ok=True)

    tmp_zip_path = project_dir / f"upload_{uuid4().hex}.zip"
    with tmp_zip_path.open("wb") as f:
        shutil.copyfileobj(upload.file, f)

    extract_dir = project_dir / "source"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)

    try:
        _safe_extract(tmp_zip_path, extract_dir)
    except zipfile.BadZipFile:
        # Not a zip — treat as a single source file upload.
        dest = extract_dir / (upload.filename or "uploaded_file")
        shutil.copy(tmp_zip_path, dest)
    finally:
        tmp_zip_path.unlink(missing_ok=True)

    return extract_dir


def list_source_files(root_dir: Path) -> list[Path]:
    """Recursively list source files under root_dir, skipping noisy/vendor directories."""
    files: list[Path] = []
    for path in root_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() not in SOURCE_EXTENSIONS and path.name != ".env":
            continue
        try:
            if path.stat().st_size > settings.SCAN_MAX_FILE_SIZE_KB * 1024:
                continue
        except OSError:
            continue
        files.append(path)
    return files


def cleanup_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)

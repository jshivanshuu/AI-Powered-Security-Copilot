"""Fast repository inventory used to select and contextualize security checks."""
import json
from pathlib import Path

from services.scanner_service import EXTENSION_LANGUAGE_MAP
from utils.file_handler import IGNORED_DIR_NAMES


DEPENDENCY_FILES = {"requirements.txt", "package.json", "pom.xml", "go.mod", "Pipfile.lock", "poetry.lock"}
CONFIG_NAMES = {".env", ".env.production", "settings.py", "application.yml", "application.yaml", "docker-compose.yml", "nginx.conf"}


def analyze_repository(root: Path) -> dict:
    files = [p for p in root.rglob("*") if p.is_file() and not any(part in IGNORED_DIR_NAMES for part in p.parts)]
    languages, frameworks, entries, configs, dependencies = set(), set(), [], [], []
    loc = 0
    for path in files:
        rel = str(path.relative_to(root))
        lang = EXTENSION_LANGUAGE_MAP.get(path.suffix.lower())
        if lang:
            languages.add(lang)
        if path.name in DEPENDENCY_FILES:
            dependencies.append(rel)
        if path.name in CONFIG_NAMES or path.suffix.lower() in {".yml", ".yaml", ".toml", ".ini"}:
            configs.append(rel)
        if path.name in {"main.py", "app.py", "manage.py", "server.js", "index.js", "main.go", "Application.java"}:
            entries.append(rel)
        try:
            loc += len(path.read_text(encoding="utf-8", errors="ignore").splitlines())
        except OSError:
            pass
    names = {p.name for p in files}
    if "package.json" in names: frameworks.add("Node.js")
    if "manage.py" in names: frameworks.add("Django")
    if "requirements.txt" in names and any(p.name in {"app.py", "main.py"} for p in files): frameworks.add("Python web application")
    if "pom.xml" in names: frameworks.add("Maven / Java")
    if "go.mod" in names: frameworks.add("Go modules")
    top = sorted({str(p.relative_to(root)).split("/")[0].split("\\")[0] for p in files})[:30]
    return {"languages": sorted(languages), "frameworks": sorted(frameworks), "entry_points": entries, "config_files": configs,
            "dependency_files": dependencies, "project_structure": {"top_level": top}, "total_files": len(files), "lines_of_code": loc}


def json_value(value):
    return json.dumps(value)

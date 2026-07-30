"""Repository Context Engine: builds a language-agnostic, persisted repository IR.

Python is parsed with the standard-library AST. Other supported source files receive
lightweight structural extraction; a Tree-sitter parser can be plugged in later without
changing the intermediate representation or database contract.
"""
import ast
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from database.models import (RepositoryConfiguration, RepositoryDependency, RepositoryFile,
                             RepositoryImport, RepositoryKnowledge, RepositoryRoute, RepositorySymbol, Vulnerability)
from database.models import RepositoryStatistics
from services.scanner_service import EXTENSION_LANGUAGE_MAP
from utils.file_handler import IGNORED_DIR_NAMES

MANIFESTS = {"requirements.txt": "pypi", "package.json": "npm", "pom.xml": "maven", "go.mod": "gomod"}
CONFIG_EXTENSIONS = {".env", ".yaml", ".yml", ".toml", ".ini", ".conf"}
FRAMEWORK_MARKERS = {"django": "Django", "flask": "Flask", "fastapi": "FastAPI", "express": "Express", "@nestjs": "NestJS", "spring-boot": "Spring Boot", "gin-gonic": "Gin"}


def _category(path: Path) -> str:
    value = str(path).lower().replace("\\", "/")
    for name, category in (("auth", "authentication"), ("middleware", "middleware"), ("route", "api"), ("controller", "api"), ("api", "api"), ("model", "database"), ("database", "database"), ("service", "services"), ("test", "tests")):
        if name in value:
            return category
    return "configuration" if path.suffix.lower() in CONFIG_EXTENSIONS or path.name.startswith(".") else "source"


def _safe_text(path: Path) -> str | None:
    try: return path.read_text(encoding="utf-8", errors="ignore")
    except OSError: return None


def _python_ir(text: str, rel: str) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    try: tree = ast.parse(text)
    except SyntaxError: return [], [], [], []
    symbols, imports, routes, configs = [], [], [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decorators = [ast.unparse(d) for d in node.decorator_list]
            calls = [ast.unparse(c.func) for c in ast.walk(node) if isinstance(c, ast.Call)]
            symbols.append({"kind": "function", "name": node.name, "qualified_name": node.name, "line": node.lineno, "metadata": {"parameters": [a.arg for a in node.args.args], "decorators": decorators, "calls": calls}})
            for d in decorators:
                match = re.search(r"\.(get|post|put|delete|patch|route)\(['\"]([^'\"]+)", d, re.I)
                if match: routes.append({"path": match.group(2), "methods": [match.group(1).upper()], "handler": node.name, "line": node.lineno})
        elif isinstance(node, ast.ClassDef):
            symbols.append({"kind": "class", "name": node.name, "qualified_name": node.name, "line": node.lineno, "metadata": {"bases": [ast.unparse(b) for b in node.bases], "decorators": [ast.unparse(d) for d in node.decorator_list]}})
        elif isinstance(node, ast.Import):
            for alias in node.names: imports.append({"module": alias.name, "symbols": [alias.asname or alias.name], "local": alias.name.startswith(".")})
        elif isinstance(node, ast.ImportFrom):
            imports.append({"module": node.module or "", "symbols": [a.name for a in node.names], "local": node.level > 0})
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper(): configs.append({"key": target.id, "type": type(node.value).__name__, "line": node.lineno})
    return symbols, imports, routes, configs


def _generic_imports(text: str) -> list[dict]:
    modules = re.findall(r"(?m)^\s*(?:import|from|require\()\s*['\"]?([@\w./-]+)", text)
    return [{"module": m, "symbols": [], "local": m.startswith(".")} for m in modules]


def _dependencies(path: Path, text: str) -> list[dict]:
    ecosystem = MANIFESTS.get(path.name)
    if not ecosystem: return []
    if path.name == "package.json":
        try:
            data = json.loads(text); packages = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            return [{"name": k, "version": str(v), "ecosystem": ecosystem} for k, v in packages.items()]
        except json.JSONDecodeError: return []
    if path.name == "requirements.txt":
        return [{"name": m.group(1), "version": m.group(2) or None, "ecosystem": ecosystem} for m in re.finditer(r"^\s*([\w.-]+)\s*(?:==|>=|~=)?\s*([^\s#]*)", text, re.M)]
    if path.name == "go.mod":
        return [{"name": m.group(1), "version": m.group(2), "ecosystem": ecosystem} for m in re.finditer(r"(?m)^\s*([\w./-]+)\s+(v\S+)", text)]
    return []


def build_and_store(db, scan_id: str, root: Path) -> dict:
    """Traverse once, persist normalized entities, and return the Knowledge Object."""
    file_rows, symbol_rows, import_rows, route_rows, dependency_rows, config_rows = [], [], [], [], [], []
    languages, frameworks, graph = Counter(), set(), {"nodes": [], "edges": []}
    for path in root.rglob("*"):
        if not path.is_file() or any(part in IGNORED_DIR_NAMES for part in path.parts): continue
        text = _safe_text(path)
        if text is None: continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        language = EXTENSION_LANGUAGE_MAP.get(path.suffix.lower())
        if language: languages[language] += 1
        file_rows.append(RepositoryFile(scan_id=scan_id, path=rel, language=language, category=_category(path), extension=path.suffix.lower(), lines_of_code=len(text.splitlines()), size_bytes=len(text.encode("utf-8")), content_hash=hashlib.sha256(text.encode("utf-8")).hexdigest()))
        graph["nodes"].append(rel)
        symbols, imports, routes, configs = _python_ir(text, rel) if path.suffix.lower() == ".py" else ([], _generic_imports(text), [], [])
        for item in symbols: symbol_rows.append(RepositorySymbol(scan_id=scan_id, file_path=rel, kind=item["kind"], name=item["name"], qualified_name=item["qualified_name"], line_number=item["line"], metadata_json=json.dumps(item["metadata"])))
        for item in imports:
            import_rows.append(RepositoryImport(scan_id=scan_id, file_path=rel, module=item["module"], symbols=json.dumps(item["symbols"]), is_local=item["local"]))
            if item["local"]: graph["edges"].append({"from": rel, "to": item["module"], "type": "imports"})
        for item in routes: route_rows.append(RepositoryRoute(scan_id=scan_id, file_path=rel, path=item["path"], methods=json.dumps(item["methods"]), handler=item["handler"], line_number=item["line"]))
        for item in configs: config_rows.append(RepositoryConfiguration(scan_id=scan_id, file_path=rel, key=item["key"], value_type=item["type"], line_number=item["line"]))
        if path.name in MANIFESTS:
            for item in _dependencies(path, text):
                dependency_rows.append(RepositoryDependency(scan_id=scan_id, manifest_path=rel, **item))
            for marker, framework in FRAMEWORK_MARKERS.items():
                if marker in text.lower(): frameworks.add(framework)
    db.add_all(file_rows + symbol_rows + import_rows + route_rows + dependency_rows + config_rows)
    knowledge = {"schema_version": "1.0", "scan_id": scan_id, "statistics": {"total_files": len(file_rows), "lines_of_code": sum(x.lines_of_code for x in file_rows), "repository_size_bytes": sum(x.size_bytes for x in file_rows), "language_distribution": dict(languages)}, "frameworks": sorted(frameworks), "graphs": {"import_graph": graph}, "entity_counts": {"files": len(file_rows), "symbols": len(symbol_rows), "imports": len(import_rows), "routes": len(route_rows), "dependencies": len(dependency_rows), "configurations": len(config_rows)}}
    db.add(RepositoryStatistics(scan_id=scan_id, total_files=knowledge["statistics"]["total_files"], lines_of_code=knowledge["statistics"]["lines_of_code"], repository_size_bytes=knowledge["statistics"]["repository_size_bytes"], language_distribution=json.dumps(knowledge["statistics"]["language_distribution"])))
    db.add(RepositoryKnowledge(scan_id=scan_id, knowledge_object=json.dumps(knowledge)))
    db.commit()
    return knowledge


def enrich_with_findings(db, scan_id: str) -> None:
    """Attach Phase 1/2 finding context without duplicating vulnerability records."""
    record = db.query(RepositoryKnowledge).filter(RepositoryKnowledge.scan_id == scan_id).first()
    if not record: return
    findings = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    knowledge = json.loads(record.knowledge_object)
    by_file = Counter(f.file_path for f in findings)
    knowledge["security_findings"] = {"total": len(findings), "by_file": dict(by_file), "items": [{"id": f.id, "rule_id": f.rule_id, "severity": f.severity.value, "file_path": f.file_path, "line_number": f.line_number, "risk_score": f.risk_score} for f in findings]}
    record.knowledge_object = json.dumps(knowledge)
    db.commit()

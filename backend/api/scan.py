import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from database.db import SessionLocal, get_db
from database.models import (ConfigurationFinding, DependencyFinding, Project, RepositoryMetadata,
                             RepositoryKnowledge, Scan, ScanStage, ScanStatus, SecretFinding, Vulnerability)
from schemas.scan_schema import RepositoryOverview, ScanCreate, ScanOut, ScanSummary
from services import repository_analysis_service, repository_context_service, scanner_service, scoring_service, specialist_scanner_service
from services import workspace_manager
from services.ai_service import AIServiceError, explain_vulnerability as ai_explain
from utils.file_handler import list_source_files
from utils.logger import get_logger

logger = get_logger(__name__)
settings = get_settings()
router = APIRouter(prefix="/api", tags=["scans"])


def _persist_findings(db, scan: Scan, findings: list[scanner_service.Finding]) -> list[Vulnerability]:
    """Insert and commit one engine's findings immediately, rather than
    waiting for every engine to finish, so a poller sees results accumulate
    over the course of the scan instead of all-at-once at the very end."""
    # Aggregator: normalize engine outputs, merge exact duplicates and assign durable IDs here.
    unique = {}
    for f in findings:
        unique.setdefault((f.rule_id, f.file_path, f.line_number), f)
    vulnerabilities = [
        Vulnerability(
            scan_id=scan.id,
            rule_id=f.rule_id,
            title=f.title,
            severity=f.severity,
            owasp_category=f.owasp_category,
            file_path=f.file_path,
            line_number=f.line_number,
            code_snippet=f.code_snippet,
            description=f.description,
            source=f.source,
        )
        for f in unique.values()
    ]
    if vulnerabilities:
        db.add_all(vulnerabilities)
        db.commit()
        for vuln in vulnerabilities:
            score, factors = _prioritize(vuln)
            vuln.risk_score, vuln.risk_factors = score, json.dumps(factors)
            detail = dict(scan_id=scan.id, finding_id=vuln.id, title=vuln.title, severity=vuln.severity,
                          file_path=vuln.file_path, line_number=vuln.line_number, details=vuln.description or "",
                          recommendation=vuln.description)
            if vuln.source == "secrets":
                db.add(SecretFinding(**detail, secret_type="credential", masked_value="[REDACTED]"))
            elif vuln.source == "dependencies":
                db.add(DependencyFinding(**detail, package_name=vuln.title.replace("Unpinned dependency: ", ""), manifest_path=vuln.file_path))
            elif vuln.source == "configuration":
                db.add(ConfigurationFinding(**detail, configuration_type="application"))
        db.commit()
    return vulnerabilities


def _prioritize(vuln: Vulnerability):
    base = {"critical": 90, "high": 70, "medium": 50, "low": 25, "info": 10}[vuln.severity.value]
    factors = ["severity"]
    if vuln.source == "secrets": base += 10; factors.append("credential exposure")
    if vuln.source == "dependencies": base += 5; factors.append("third-party component")
    if any(x in vuln.file_path.lower() for x in ("api", "route", "controller", "server")): base += 5; factors.append("internet-facing component")
    if any(x in vuln.title.lower() for x in ("auth", "jwt", "password", "secret")): base += 5; factors.append("authentication relevance")
    return min(base, 100), factors


def _run_scan_job(scan_id: str, project_id: str, auto_explain: bool) -> None:
    db = SessionLocal()
    workspace = None
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        project = db.query(Project).filter(Project.id == project_id).first()
        if not scan or not project:
            return

        scan.status = ScanStatus.RUNNING
        scan.current_stage = ScanStage.REPOSITORY_ANALYSIS.value
        db.commit()

        try:
            workspace, source_path = workspace_manager.acquire(db, scan, project)
            metadata = repository_analysis_service.analyze_repository(source_path)
            db.add(RepositoryMetadata(scan_id=scan.id, **{k: repository_analysis_service.json_value(v) for k, v in metadata.items() if k not in {"total_files", "lines_of_code"}}, total_files=metadata["total_files"], lines_of_code=metadata["lines_of_code"]))
            db.commit()
            repository_context_service.build_and_store(db, scan.id, source_path)
            files = list_source_files(source_path)
            scan.current_stage = ScanStage.PARALLEL_ANALYSIS.value
            db.commit()
            engines = [
                lambda: scanner_service.run_builtin_scan(source_path, files),
                lambda: scanner_service.run_bandit_scan(source_path, files),
                lambda: scanner_service.run_semgrep_scan(source_path, files),
                lambda: specialist_scanner_service.scan_secrets(source_path, metadata),
                lambda: specialist_scanner_service.scan_dependencies(source_path, metadata),
                lambda: specialist_scanner_service.scan_configuration(source_path, metadata),
            ]
            raw_findings = []
            with ThreadPoolExecutor(max_workers=6) as pool:
                for future in as_completed([pool.submit(engine) for engine in engines]):
                    raw_findings.extend(future.result())
            scan.current_stage = ScanStage.AGGREGATION.value
            db.commit()
            all_vulnerabilities = _persist_findings(db, scan, raw_findings)
            repository_context_service.enrich_with_findings(db, scan.id)

            scan.current_stage = ScanStage.SCORING.value
            db.commit()

            score = scoring_service.compute_security_score(all_vulnerabilities)
            scan.security_score = score
            scan.risk_level = scoring_service.risk_level_for_score(score)
            scan.files_scanned = len(files)
            db.commit()

            if auto_explain:
                scan.current_stage = ScanStage.AI_ANALYSIS.value
                db.commit()
                db.refresh(scan)
                for vuln in scan.vulnerabilities:
                    try:
                        result = ai_explain(db, vuln)
                        vuln.ai_explanation = result["explanation"]
                        vuln.ai_impact = result["impact"]
                        vuln.ai_attack_scenario = result["attack_scenario"]
                        vuln.ai_remediation_summary = result["remediation_summary"]
                        vuln.ai_remediation_code = result["remediation_code"]
                        vuln.ai_explained_at = datetime.utcnow()
                        db.commit()
                    except AIServiceError as exc:
                        logger.warning("Auto-explain skipped for %s: %s", vuln.id, exc)

            scan.current_stage = ScanStage.REPORT_READY.value
            scan.status = ScanStatus.COMPLETED
            scan.completed_at = datetime.utcnow()
            db.commit()
        except Exception as exc:  # noqa: BLE001 - surface any scan failure on the record
            logger.exception("Scan %s failed", scan_id)
            scan.status = ScanStatus.FAILED
            scan.error_message = str(exc)
            scan.completed_at = datetime.utcnow()
            db.commit()
    finally:
        if workspace:
            workspace_manager.cleanup(db, workspace)
        db.close()


@router.post("/projects/{project_id}/scan", response_model=ScanOut, status_code=202)
def trigger_scan(
    project_id: str,
    payload: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    if project.source_type.value == "upload" and not project.source_path:
        raise HTTPException(
            status_code=400,
            detail="Project has no source code yet — upload a file or provide a repo_url first",
        )

    scan = Scan(project_id=project.id, status=ScanStatus.PENDING, auto_explain=payload.auto_explain)
    db.add(scan)
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(_run_scan_job, scan.id, project.id, payload.auto_explain)
    return scan


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def list_scans(project_id: str, db: Session = Depends(get_db)):
    return (
        db.query(Scan)
        .filter(Scan.project_id == project_id)
        .order_by(Scan.started_at.desc())
        .all()
    )


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/scans/{scan_id}/summary", response_model=ScanSummary)
def get_scan_summary(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    counts = scoring_service.summarize_counts(scan.vulnerabilities)
    return ScanSummary(**counts)


@router.get("/scans/{scan_id}/overview", response_model=RepositoryOverview)
def get_repository_overview(scan_id: str, db: Session = Depends(get_db)):
    metadata = db.query(RepositoryMetadata).filter(RepositoryMetadata.scan_id == scan_id).first()
    if not metadata:
        raise HTTPException(status_code=404, detail="Repository analysis is not available yet")
    return RepositoryOverview(languages=json.loads(metadata.languages), frameworks=json.loads(metadata.frameworks),
        entry_points=json.loads(metadata.entry_points), config_files=json.loads(metadata.config_files), dependency_files=json.loads(metadata.dependency_files), project_structure=json.loads(metadata.project_structure), total_files=metadata.total_files, lines_of_code=metadata.lines_of_code,
        secret_count=db.query(SecretFinding).filter(SecretFinding.scan_id == scan_id).count(), dependency_count=db.query(DependencyFinding).filter(DependencyFinding.scan_id == scan_id).count(), configuration_count=db.query(ConfigurationFinding).filter(ConfigurationFinding.scan_id == scan_id).count())


@router.get("/scans/{scan_id}/knowledge")
def get_repository_knowledge(scan_id: str, db: Session = Depends(get_db)):
    """The canonical Repository Knowledge Object for RAG, AI, and MCP consumers."""
    knowledge = db.query(RepositoryKnowledge).filter(RepositoryKnowledge.scan_id == scan_id).first()
    if not knowledge:
        raise HTTPException(status_code=404, detail="Repository context is not available yet")
    return json.loads(knowledge.knowledge_object)


@router.get("/scans/{scan_id}/specialized-findings/{kind}")
def get_specialized_findings(scan_id: str, kind: str, db: Session = Depends(get_db)):
    models = {"secrets": SecretFinding, "dependencies": DependencyFinding, "configuration": ConfigurationFinding}
    model = models.get(kind)
    if not model:
        raise HTTPException(status_code=404, detail="Unknown assessment type")
    rows = db.query(model).filter(model.scan_id == scan_id).order_by(model.severity.desc()).all()
    return [{column.name: (getattr(row, column.name).value if hasattr(getattr(row, column.name), "value") else getattr(row, column.name)) for column in model.__table__.columns} for row in rows]


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(scan)
    db.commit()


@router.get("/scans/{scan_id}/report")
def download_scan_report(scan_id: str, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    report_path = settings.REPORTS_DIR / f"{scan_id}.json"
    metadata = db.query(RepositoryMetadata).filter(RepositoryMetadata.scan_id == scan_id).first()
    repository = None
    if metadata:
        repository = {
            "languages": json.loads(metadata.languages), "frameworks": json.loads(metadata.frameworks),
            "entry_points": json.loads(metadata.entry_points), "config_files": json.loads(metadata.config_files),
            "dependency_files": json.loads(metadata.dependency_files), "project_structure": json.loads(metadata.project_structure),
            "total_files": metadata.total_files, "lines_of_code": metadata.lines_of_code,
            "secret_count": db.query(SecretFinding).filter(SecretFinding.scan_id == scan_id).count(),
            "dependency_count": db.query(DependencyFinding).filter(DependencyFinding.scan_id == scan_id).count(),
            "configuration_count": db.query(ConfigurationFinding).filter(ConfigurationFinding.scan_id == scan_id).count(),
        }
    report = {
        "scan_id": scan.id,
        "project_id": scan.project_id,
        "status": scan.status.value,
        "security_score": scan.security_score,
        "risk_level": scan.risk_level,
        "files_scanned": scan.files_scanned,
        "started_at": scan.started_at.isoformat(),
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "summary": scoring_service.summarize_counts(scan.vulnerabilities),
        "repository": repository,
        "vulnerabilities": [
            {
                "id": v.id,
                "rule_id": v.rule_id,
                "title": v.title,
                "severity": v.severity.value,
                "owasp_category": v.owasp_category,
                "file_path": v.file_path,
                "line_number": v.line_number,
                "description": v.description,
                "ai_explanation": v.ai_explanation,
                "ai_remediation_summary": v.ai_remediation_summary,
            }
            for v in scan.vulnerabilities
        ],
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return FileResponse(
        path=report_path,
        media_type="application/json",
        filename=f"security-report-{scan_id}.json",
    )

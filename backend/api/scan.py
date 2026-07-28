import json
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from database.db import SessionLocal, get_db
from database.models import Project, Scan, ScanStage, ScanStatus, Vulnerability
from schemas.scan_schema import ScanCreate, ScanOut, ScanSummary
from services import scanner_service, scoring_service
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
        for f in findings
    ]
    if vulnerabilities:
        db.add_all(vulnerabilities)
        db.commit()
    return vulnerabilities


def _run_scan_job(scan_id: str, source_dir: str, auto_explain: bool) -> None:
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            return

        scan.status = ScanStatus.RUNNING
        scan.current_stage = ScanStage.STATIC_ANALYSIS.value
        db.commit()

        source_path = Path(source_dir)
        try:
            files = list_source_files(source_path)
            all_vulnerabilities: list[Vulnerability] = []
            all_vulnerabilities += _persist_findings(
                db, scan, scanner_service.run_builtin_scan(source_path, files)
            )
            all_vulnerabilities += _persist_findings(
                db, scan, scanner_service.run_bandit_scan(source_path, files)
            )
            all_vulnerabilities += _persist_findings(
                db, scan, scanner_service.run_semgrep_scan(source_path, files)
            )
        except Exception as exc:  # noqa: BLE001 - surface any scan failure on the record
            logger.exception("Scan %s failed", scan_id)
            scan.status = ScanStatus.FAILED
            scan.error_message = str(exc)
            scan.completed_at = datetime.utcnow()
            db.commit()
            return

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
    finally:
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
    if not project.source_path:
        raise HTTPException(
            status_code=400,
            detail="Project has no source code yet — upload a file or provide a repo_url first",
        )

    scan = Scan(project_id=project.id, status=ScanStatus.PENDING, auto_explain=payload.auto_explain)
    db.add(scan)
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(_run_scan_job, scan.id, project.source_path, payload.auto_explain)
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

import enum
import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, declared_attr, mapped_column, relationship

from database.db import Base


def _uuid() -> str:
    return str(uuid.uuid4())


class SourceType(str, enum.Enum):
    UPLOAD = "upload"
    GITHUB = "github"


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class WorkspaceStatus(str, enum.Enum):
    CREATED = "created"
    ACTIVE = "active"
    CLEANED = "cleaned"
    FAILED = "failed"


class ScanStage(str, enum.Enum):
    REPOSITORY_ANALYSIS = "repository_analysis"
    STATIC_ANALYSIS = "static_analysis"
    PARALLEL_ANALYSIS = "parallel_analysis"
    AGGREGATION = "aggregation"
    SCORING = "scoring"
    AI_ANALYSIS = "ai_analysis"
    REPORT_READY = "report_ready"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_type: Mapped[SourceType] = mapped_column(Enum(SourceType), nullable=False)
    repo_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    source_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id"), nullable=False
    )
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus), default=ScanStatus.PENDING, nullable=False
    )
    security_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0)
    auto_explain: Mapped[bool] = mapped_column(Boolean, default=False)
    current_stage: Mapped[str | None] = mapped_column(String(32), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    project: Mapped["Project"] = relationship(back_populates="scans")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    repository_metadata: Mapped["RepositoryMetadata | None"] = relationship(back_populates="scan", cascade="all, delete-orphan", uselist=False)
    secrets: Mapped[list["SecretFinding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    dependencies: Mapped[list["DependencyFinding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    configuration_issues: Mapped[list["ConfigurationFinding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    workspace: Mapped["Workspace | None"] = relationship(back_populates="scan", cascade="all, delete-orphan", uselist=False)


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), unique=True, nullable=False)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id"), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    status: Mapped[WorkspaceStatus] = mapped_column(Enum(WorkspaceStatus), default=WorkspaceStatus.CREATED, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cleaned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    scan: Mapped["Scan"] = relationship(back_populates="workspace")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    owasp_category: Mapped[str | None] = mapped_column(String(128), nullable=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    line_number: Mapped[int] = mapped_column(Integer, default=0)
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="builtin")
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_factors: Mapped[str | None] = mapped_column(Text, nullable=True)

    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_attack_scenario: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_remediation_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_remediation_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_explained_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    scan: Mapped["Scan"] = relationship(back_populates="vulnerabilities")


class RepositoryMetadata(Base):
    __tablename__ = "repository_metadata"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), unique=True, nullable=False)
    languages: Mapped[str] = mapped_column(Text, default="[]")
    frameworks: Mapped[str] = mapped_column(Text, default="[]")
    entry_points: Mapped[str] = mapped_column(Text, default="[]")
    config_files: Mapped[str] = mapped_column(Text, default="[]")
    dependency_files: Mapped[str] = mapped_column(Text, default="[]")
    project_structure: Mapped[str] = mapped_column(Text, default="{}")
    total_files: Mapped[int] = mapped_column(Integer, default=0)
    lines_of_code: Mapped[int] = mapped_column(Integer, default=0)
    scan: Mapped["Scan"] = relationship(back_populates="repository_metadata")


class RepositoryFile(Base):
    __tablename__ = "repository_files"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    language: Mapped[str | None] = mapped_column(String(64), nullable=True)
    category: Mapped[str] = mapped_column(String(64), default="source")
    extension: Mapped[str] = mapped_column(String(32), default="")
    lines_of_code: Mapped[int] = mapped_column(Integer, default=0)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    content_hash: Mapped[str] = mapped_column(String(64), default="")


class RepositorySymbol(Base):
    """Language-agnostic function/class/method intermediate representation."""
    __tablename__ = "repository_symbols"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    qualified_name: Mapped[str] = mapped_column(String(512), default="")
    line_number: Mapped[int] = mapped_column(Integer, default=0)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")


class RepositoryImport(Base):
    __tablename__ = "repository_imports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    module: Mapped[str] = mapped_column(String(512), nullable=False)
    symbols: Mapped[str] = mapped_column(Text, default="[]")
    is_local: Mapped[bool] = mapped_column(Boolean, default=False)


class RepositoryRoute(Base):
    __tablename__ = "repository_routes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    path: Mapped[str] = mapped_column(String(512), nullable=False)
    methods: Mapped[str] = mapped_column(Text, default="[]")
    handler: Mapped[str | None] = mapped_column(String(255), nullable=True)
    line_number: Mapped[int] = mapped_column(Integer, default=0)


class RepositoryDependency(Base):
    __tablename__ = "repository_dependencies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False, index=True)
    manifest_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ecosystem: Mapped[str] = mapped_column(String(64), default="unknown")


class RepositoryConfiguration(Base):
    __tablename__ = "repository_configurations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    key: Mapped[str] = mapped_column(String(255), nullable=False)
    value_type: Mapped[str] = mapped_column(String(64), default="string")
    line_number: Mapped[int] = mapped_column(Integer, default=0)


class RepositoryKnowledge(Base):
    __tablename__ = "repository_knowledge"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), unique=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), default="1.0")
    knowledge_object: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class RepositoryStatistics(Base):
    __tablename__ = "repository_statistics"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), unique=True, nullable=False)
    total_files: Mapped[int] = mapped_column(Integer, default=0)
    lines_of_code: Mapped[int] = mapped_column(Integer, default=0)
    repository_size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    language_distribution: Mapped[str] = mapped_column(Text, default="{}")


class _SpecializedFinding:
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    @declared_attr
    def scan_id(cls) -> Mapped[str]:
        return mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    @declared_attr
    def finding_id(cls) -> Mapped[str | None]:
        return mapped_column(String(36), ForeignKey("vulnerabilities.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), default="")
    line_number: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)


class SecretFinding(Base, _SpecializedFinding):
    __tablename__ = "secret_findings"
    secret_type: Mapped[str] = mapped_column(String(64), default="credential")
    masked_value: Mapped[str] = mapped_column(String(128), default="")
    scan: Mapped["Scan"] = relationship(back_populates="secrets")


class DependencyFinding(Base, _SpecializedFinding):
    __tablename__ = "dependency_findings"
    package_name: Mapped[str] = mapped_column(String(255), default="")
    installed_version: Mapped[str] = mapped_column(String(128), default="")
    secure_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    manifest_path: Mapped[str] = mapped_column(String(1024), default="")
    scan: Mapped["Scan"] = relationship(back_populates="dependencies")


class ConfigurationFinding(Base, _SpecializedFinding):
    __tablename__ = "configuration_findings"
    configuration_type: Mapped[str] = mapped_column(String(64), default="configuration")
    scan: Mapped["Scan"] = relationship(back_populates="configuration_issues")


class AIExplanationCache(Base):
    """Explanations keyed by (rule_id, code_hash) so identical findings — the
    same rule matching the same code, whether in one file or a hundred, in
    this scan or a later one — are explained by the model once."""

    __tablename__ = "ai_explanation_cache"
    __table_args__ = (UniqueConstraint("rule_id", "code_hash", name="uq_explanation_cache_rule_code"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    attack_scenario: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_summary: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_code: Mapped[str] = mapped_column(Text, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

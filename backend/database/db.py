from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import get_settings

settings = get_settings()

_connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True, connect_args=_connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def init_db() -> None:
    from database import models  # noqa: F401  (ensures models are registered)

    Base.metadata.create_all(bind=engine)

    # create_all() only creates missing tables, not missing columns on
    # existing ones. For local SQLite dev DBs (no migration framework here)
    # best-effort patch newly added columns in place so an existing dev DB
    # keeps working without being deleted.
    if settings.DATABASE_URL.startswith("sqlite"):
        with engine.connect() as conn:
            for stmt in (
                "ALTER TABLE scans ADD COLUMN auto_explain BOOLEAN DEFAULT 0",
                "ALTER TABLE scans ADD COLUMN current_stage VARCHAR(32)",
                "ALTER TABLE vulnerabilities ADD COLUMN risk_score FLOAT",
                "ALTER TABLE vulnerabilities ADD COLUMN risk_factors TEXT",
            ):
                try:
                    conn.exec_driver_sql(stmt)
                    conn.commit()
                except Exception:  # noqa: BLE001 - column already exists
                    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

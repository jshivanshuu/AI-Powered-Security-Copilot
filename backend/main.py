from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import project, scan, vulnerability
from app.config import get_settings
from database.db import init_db
from utils.logger import get_logger

settings = get_settings()
logger = get_logger(__name__)

app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Static analysis + LLM-powered vulnerability explanation, risk "
        "assessment, and remediation for uploaded projects and GitHub repos."
    ),
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(project.router)
app.include_router(scan.router)
app.include_router(vulnerability.router)


@app.on_event("startup")
def on_startup() -> None:
    logger.info("Starting %s", settings.APP_NAME)
    init_db()


@app.get("/", tags=["health"])
def root():
    return {"status": "ok", "service": settings.APP_NAME}


@app.get("/health", tags=["health"])
def health():
    return {"status": "healthy"}

"""FastAPI application entrypoint."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.dashboard import router as dashboard_router
from app.api.email_triage import router as email_triage_router
from app.api.finding_triage import router as finding_triage_router
from app.api.health import router as health_router
from app.api.reports import router as reports_router
from app.config import get_settings
from app.db import Base, engine
from app.logging_config import configure_logging, reset_correlation_id, set_correlation_id


settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="AI-Augmented Phishing & SOC Triage Assistant",
    version="0.1.0",
    description="Human-in-the-loop AI triage for phishing submissions and security findings.",
)


@app.get("/")
def root() -> dict:
    return {
        "service": "AI-Augmented Phishing & SOC Triage Assistant API",
        "status": "ok",
        "message": "This is the backend API. The Streamlit web app runs on a separate port.",
        "ui_url": f"http://127.0.0.1:{settings.streamlit_port}",
        "health_url": "/health",
        "dashboard_summary_url": "/dashboard/summary",
        "reports_url": "/api/v1/reports",
        "docs_url": "/docs",
    }


@app.on_event("startup")
def on_startup() -> None:
    Base.metadata.create_all(bind=engine)
    logger.info("Application startup complete")


@app.middleware("http")
async def add_correlation_id(request: Request, call_next):
    correlation_id = request.headers.get("x-request-id", str(uuid4()))
    token = set_correlation_id(correlation_id)
    request.state.correlation_id = correlation_id
    try:
        response = await call_next(request)
    finally:
        reset_correlation_id(token)
    response.headers["x-request-id"] = correlation_id
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled exception while processing request")
    correlation_id = getattr(request.state, "correlation_id", "unknown")
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "correlation_id": correlation_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )


app.include_router(health_router)
app.include_router(dashboard_router)
app.include_router(email_triage_router)
app.include_router(finding_triage_router)
app.include_router(reports_router)

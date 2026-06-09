"""Endpoints for phishing triage."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from app.config import Settings
from app.dependencies import get_phishing_triage_service, get_settings_dependency
from app.schemas import EmailGraphRequest, EmailPasteRequest, EmailReportResponse
from app.services.phishing_triage_service import PhishingTriageService


router = APIRouter(prefix="/api/v1/email-triage", tags=["email-triage"])


def _validate_upload_size(content: bytes, settings: Settings) -> None:
    max_bytes = settings.max_upload_mb * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Upload exceeds configured limit of {settings.max_upload_mb} MB.",
        )


@router.post("/paste", response_model=EmailReportResponse)
def triage_pasted_email(
    payload: EmailPasteRequest,
    request: Request,
    triage_service: PhishingTriageService = Depends(get_phishing_triage_service),
) -> EmailReportResponse:
    return triage_service.triage_raw_email(
        raw_email=payload.raw_email,
        correlation_id=request.state.correlation_id,
        source_type="paste",
        graph_message_id=payload.graph_message_id,
        analyze_urls=payload.analyze_urls,
    )


@router.post("/upload", response_model=EmailReportResponse)
async def triage_uploaded_email(
    request: Request,
    file: UploadFile = File(...),
    analyze_urls: bool = Form(False),
    settings: Settings = Depends(get_settings_dependency),
    triage_service: PhishingTriageService = Depends(get_phishing_triage_service),
) -> EmailReportResponse:
    if not file.filename:
        raise HTTPException(status_code=400, detail="Uploaded file is missing a filename.")
    content = await file.read()
    _validate_upload_size(content, settings)
    return triage_service.triage_eml_upload(
        raw_email_bytes=content,
        filename=file.filename,
        correlation_id=request.state.correlation_id,
        analyze_urls=analyze_urls,
    )


@router.post("/graph-message", response_model=EmailReportResponse)
def triage_graph_message(
    payload: EmailGraphRequest,
    request: Request,
    triage_service: PhishingTriageService = Depends(get_phishing_triage_service),
) -> EmailReportResponse:
    try:
        return triage_service.triage_graph_message(
            graph_message_id=payload.graph_message_id,
            correlation_id=request.state.correlation_id,
            analyze_urls=payload.analyze_urls,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

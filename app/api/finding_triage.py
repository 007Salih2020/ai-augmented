"""Endpoints for security findings triage."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile

from app.config import Settings
from app.dependencies import get_finding_triage_service, get_settings_dependency
from app.schemas import FindingsUploadResponse
from app.services.finding_triage_service import FindingTriageService


router = APIRouter(prefix="/api/v1/findings-triage", tags=["finding-triage"])


@router.post("/upload", response_model=FindingsUploadResponse)
async def upload_findings(
    request: Request,
    file: UploadFile = File(...),
    settings: Settings = Depends(get_settings_dependency),
    triage_service: FindingTriageService = Depends(get_finding_triage_service),
) -> FindingsUploadResponse:
    if not file.filename:
        raise HTTPException(status_code=400, detail="Uploaded file is missing a filename.")
    content = await file.read()
    max_bytes = settings.max_upload_mb * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Upload exceeds configured limit of {settings.max_upload_mb} MB.",
        )
    try:
        return triage_service.triage_upload(
            content=content,
            filename=file.filename,
            correlation_id=request.state.correlation_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

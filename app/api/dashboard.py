"""Lightweight backend dashboard endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db_session
from app.models import AuditLog, EmailTriageReport, FindingTriageReport


router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db_session)) -> dict:
    email_report_count = db.scalar(select(func.count()).select_from(EmailTriageReport)) or 0
    finding_report_count = (
        db.scalar(select(func.count()).select_from(FindingTriageReport)) or 0
    )
    audit_log_count = db.scalar(select(func.count()).select_from(AuditLog)) or 0

    latest_email_report_id = db.scalar(
        select(EmailTriageReport.id).order_by(EmailTriageReport.created_at.desc()).limit(1)
    )
    latest_finding_report_id = db.scalar(
        select(FindingTriageReport.id)
        .order_by(FindingTriageReport.created_at.desc())
        .limit(1)
    )

    return {
        "status": "ok",
        "email_report_count": email_report_count,
        "finding_report_count": finding_report_count,
        "audit_log_count": audit_log_count,
        "latest_email_report_id": latest_email_report_id,
        "latest_finding_report_id": latest_finding_report_id,
    }

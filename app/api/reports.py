"""Endpoints for retrieving saved reports."""

from __future__ import annotations

from itertools import chain

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.db import get_db_session
from app.models import EmailTriageReport, FindingTriageReport
from app.schemas import AuthResultsView, ReportDetailResponse, ReportListItem
from app.services.header_parser import parse_authentication_results
from app.services.report_builder import to_email_report_response, to_finding_report_response


router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


@router.get("", response_model=list[ReportListItem])
def list_reports(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db_session),
) -> list[ReportListItem]:
    email_reports = db.scalars(
        select(EmailTriageReport)
        .options(joinedload(EmailTriageReport.submission))
        .order_by(EmailTriageReport.created_at.desc())
        .limit(limit)
    ).all()
    finding_reports = db.scalars(
        select(FindingTriageReport)
        .options(joinedload(FindingTriageReport.finding_record))
        .order_by(FindingTriageReport.created_at.desc())
        .limit(limit)
    ).all()

    items = [
        ReportListItem(
            id=report.id,
            kind="email",
            title=report.submission.subject or "Untitled email report",
            subtitle=report.submission.sender,
            status=report.verdict,
            created_at=report.created_at,
        )
        for report in email_reports
    ]
    items.extend(
        ReportListItem(
            id=report.id,
            kind="finding",
            title=report.finding_record.title,
            subtitle=report.finding_record.source_tool,
            status=report.suggested_priority,
            created_at=report.created_at,
        )
        for report in finding_reports
    )
    sorted_items = sorted(
        chain(items),
        key=lambda item: item.created_at,
        reverse=True,
    )
    return sorted_items[:limit]


@router.get("/{report_id}", response_model=ReportDetailResponse)
def get_report(report_id: str, db: Session = Depends(get_db_session)) -> ReportDetailResponse:
    email_report = db.scalar(
        select(EmailTriageReport)
        .options(joinedload(EmailTriageReport.submission))
        .where(EmailTriageReport.id == report_id)
    )
    if email_report:
        auth_results = parse_authentication_results(
            email_report.submission.headers_json.get("Authentication-Results")
        )
        return ReportDetailResponse(
            kind="email",
            email_report=to_email_report_response(
                email_report.submission,
                email_report,
                AuthResultsView(
                    spf_result=auth_results.spf_result,
                    dkim_result=auth_results.dkim_result,
                    dmarc_result=auth_results.dmarc_result,
                    auth_summary=auth_results.auth_summary,
                ),
            ),
        )

    finding_report = db.scalar(
        select(FindingTriageReport)
        .options(joinedload(FindingTriageReport.finding_record))
        .where(FindingTriageReport.id == report_id)
    )
    if finding_report:
        return ReportDetailResponse(
            kind="finding",
            finding_report=to_finding_report_response(
                finding_report.finding_record,
                finding_report,
            ),
        )

    raise HTTPException(status_code=404, detail="Report not found.")

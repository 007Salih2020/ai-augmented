"""Database models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid4())


class EmailSubmission(Base):
    __tablename__ = "email_submissions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    graph_message_id: Mapped[str | None] = mapped_column(String(255))
    sender: Mapped[str | None] = mapped_column(String(255))
    reply_to: Mapped[str | None] = mapped_column(String(255))
    subject: Mapped[str | None] = mapped_column(String(500))
    headers_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    body_text: Mapped[str | None] = mapped_column(Text)
    raw_upload_path: Mapped[str | None] = mapped_column(String(1024))
    extracted_urls: Mapped[list[str]] = mapped_column(JSON, default=list)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    triage_reports: Mapped[list["EmailTriageReport"]] = relationship(
        back_populates="submission", cascade="all, delete-orphan"
    )


class EmailTriageReport(Base):
    __tablename__ = "email_triage_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    submission_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("email_submissions.id"), nullable=False
    )
    phishing_score: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    verdict: Mapped[str] = mapped_column(String(64), nullable=False)
    urgency_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    credential_harvest_likelihood: Mapped[str] = mapped_column(
        String(32), nullable=False
    )
    brand_impersonation: Mapped[bool] = mapped_column(Boolean, default=False)
    business_email_compromise_signals: Mapped[bool] = mapped_column(
        Boolean, default=False
    )
    malware_or_attachment_lure_signals: Mapped[bool] = mapped_column(
        Boolean, default=False
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    analyst_recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    url_analysis_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    ai_raw_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    submission: Mapped[EmailSubmission] = relationship(back_populates="triage_reports")


class FindingRecord(Base):
    __tablename__ = "finding_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    batch_id: Mapped[str] = mapped_column(String(36), nullable=False)
    source_tool: Mapped[str] = mapped_column(String(100), nullable=False)
    source_id: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    asset: Mapped[str | None] = mapped_column(String(255))
    asset_type: Mapped[str | None] = mapped_column(String(100))
    file_path: Mapped[str | None] = mapped_column(String(1024))
    rule_id: Mapped[str | None] = mapped_column(String(255))
    category: Mapped[str | None] = mapped_column(String(100))
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    detected_at: Mapped[str | None] = mapped_column(String(64))
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    triage_reports: Mapped[list["FindingTriageReport"]] = relationship(
        back_populates="finding_record", cascade="all, delete-orphan"
    )


class FindingTriageReport(Base):
    __tablename__ = "finding_triage_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    finding_record_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("finding_records.id"), nullable=False
    )
    plain_english_summary: Mapped[str] = mapped_column(Text, nullable=False)
    likely_impact: Mapped[str] = mapped_column(Text, nullable=False)
    suggested_priority: Mapped[str] = mapped_column(String(32), nullable=False)
    possible_false_positive: Mapped[bool] = mapped_column(Boolean, default=False)
    remediation_steps_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    duplicate_cluster_key: Mapped[str] = mapped_column(String(255), nullable=False)
    draft_ticket: Mapped[str] = mapped_column(Text, nullable=False)
    ai_raw_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    finding_record: Mapped[FindingRecord] = relationship(back_populates="triage_reports")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

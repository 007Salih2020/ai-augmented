"""Pydantic schemas used by the API and service layers."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    app_env: str
    timestamp: datetime


class AuthResultsView(BaseModel):
    spf_result: str = "unknown"
    dkim_result: str = "unknown"
    dmarc_result: str = "unknown"
    auth_summary: str = "No authentication results found."


class BrowserAnalysisView(BaseModel):
    url: str
    final_url: str | None = None
    page_title: str | None = None
    screenshot_path: str | None = None
    screenshot_taken: bool = False
    notes: str | None = None


class EmailPasteRequest(BaseModel):
    raw_email: str = Field(..., min_length=1)
    graph_message_id: str | None = None
    analyze_urls: bool = False


class EmailGraphRequest(BaseModel):
    graph_message_id: str = Field(..., min_length=1)
    analyze_urls: bool = False


class EmailTriageAIResult(BaseModel):
    phishing_score: int = Field(..., ge=0, le=100)
    confidence: str
    verdict: str
    urgency_detected: bool
    credential_harvest_likelihood: str
    brand_impersonation: bool
    business_email_compromise_signals: bool
    malware_or_attachment_lure_signals: bool
    summary: str
    analyst_recommendation: str
    evidence: list[str]


class EmailReportResponse(BaseModel):
    report_id: str
    submission_id: str
    source_type: str
    subject: str | None = None
    sender: str | None = None
    reply_to: str | None = None
    extracted_urls: list[str]
    auth_results: AuthResultsView
    triage: EmailTriageAIResult
    url_analyses: list[BrowserAnalysisView]
    report_markdown: str
    correlation_id: str
    created_at: datetime


class NormalizedFinding(BaseModel):
    source_tool: str
    source_id: str
    title: str
    description: str
    severity: str
    asset: str | None = None
    asset_type: str | None = None
    file_path: str | None = None
    rule_id: str | None = None
    category: str | None = None
    raw_payload: dict = Field(default_factory=dict)
    detected_at: str | None = None


class FindingTriageAIResult(BaseModel):
    plain_english_summary: str
    likely_impact: str
    suggested_priority: str
    possible_false_positive: bool
    remediation_steps: list[str]
    duplicate_cluster_key: str
    draft_ticket: str


class FindingReportResponse(BaseModel):
    report_id: str
    finding_record_id: str
    batch_id: str
    finding: NormalizedFinding
    triage: FindingTriageAIResult
    report_markdown: str
    correlation_id: str
    created_at: datetime


class FindingsUploadResponse(BaseModel):
    batch_id: str
    normalized_count: int
    reports: list[FindingReportResponse]


class ReportListItem(BaseModel):
    id: str
    kind: str
    title: str
    subtitle: str | None = None
    status: str | None = None
    created_at: datetime


class ReportDetailResponse(BaseModel):
    kind: str
    email_report: EmailReportResponse | None = None
    finding_report: FindingReportResponse | None = None


class EmailSubmissionRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source_type: str
    sender: str | None
    reply_to: str | None
    subject: str | None
    headers_json: dict
    body_text: str | None
    extracted_urls: list[str]
    correlation_id: str
    created_at: datetime

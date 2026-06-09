"""Helpers for turning models into analyst-friendly reports."""

from __future__ import annotations

from app.models import EmailSubmission, EmailTriageReport, FindingRecord, FindingTriageReport
from app.schemas import (
    AuthResultsView,
    BrowserAnalysisView,
    EmailReportResponse,
    EmailTriageAIResult,
    FindingReportResponse,
    FindingTriageAIResult,
    NormalizedFinding,
)


def build_email_report_markdown(
    *,
    submission: EmailSubmission,
    auth_results: AuthResultsView,
    triage: EmailTriageAIResult,
    url_analyses: list[BrowserAnalysisView],
) -> str:
    url_lines = "\n".join(f"- {item.url}" for item in url_analyses) or "- No URL analysis requested"
    evidence_lines = "\n".join(f"- {item}" for item in triage.evidence) or "- No evidence captured"
    return f"""# Email Triage Report

## Summary
- Subject: {submission.subject or "Unknown"}
- Sender: {submission.sender or "Unknown"}
- Reply-To: {submission.reply_to or "Unknown"}
- Verdict: {triage.verdict}
- Score: {triage.phishing_score}/100
- Confidence: {triage.confidence}

## Authentication
- SPF: {auth_results.spf_result}
- DKIM: {auth_results.dkim_result}
- DMARC: {auth_results.dmarc_result}
- Summary: {auth_results.auth_summary}

## AI Summary
{triage.summary}

## Analyst Recommendation
{triage.analyst_recommendation}

## Evidence
{evidence_lines}

## URL Observations
{url_lines}
"""


def build_finding_report_markdown(
    *,
    finding: NormalizedFinding,
    triage: FindingTriageAIResult,
) -> str:
    remediation = "\n".join(f"- {step}" for step in triage.remediation_steps) or "- None provided"
    return f"""# Finding Triage Report

## Finding
- Title: {finding.title}
- Source Tool: {finding.source_tool}
- Severity: {finding.severity}
- Asset: {finding.asset or "Unknown"}
- File Path: {finding.file_path or "N/A"}

## Plain English Summary
{triage.plain_english_summary}

## Likely Impact
{triage.likely_impact}

## Suggested Priority
{triage.suggested_priority}

## Possible False Positive
{"Yes" if triage.possible_false_positive else "No"}

## Remediation Steps
{remediation}

## Draft Ticket
{triage.draft_ticket}
"""


def to_email_report_response(
    submission: EmailSubmission,
    report: EmailTriageReport,
    auth_results: AuthResultsView,
) -> EmailReportResponse:
    return EmailReportResponse(
        report_id=report.id,
        submission_id=submission.id,
        source_type=submission.source_type,
        subject=submission.subject,
        sender=submission.sender,
        reply_to=submission.reply_to,
        extracted_urls=submission.extracted_urls or [],
        auth_results=auth_results,
        triage=EmailTriageAIResult.model_validate(report.ai_raw_json),
        url_analyses=[
            BrowserAnalysisView.model_validate(item) for item in report.url_analysis_json or []
        ],
        report_markdown=report.report_markdown,
        correlation_id=submission.correlation_id,
        created_at=report.created_at,
    )


def to_finding_report_response(
    finding_record: FindingRecord,
    report: FindingTriageReport,
) -> FindingReportResponse:
    return FindingReportResponse(
        report_id=report.id,
        finding_record_id=finding_record.id,
        batch_id=finding_record.batch_id,
        finding=NormalizedFinding(
            source_tool=finding_record.source_tool,
            source_id=finding_record.source_id,
            title=finding_record.title,
            description=finding_record.description,
            severity=finding_record.severity,
            asset=finding_record.asset,
            asset_type=finding_record.asset_type,
            file_path=finding_record.file_path,
            rule_id=finding_record.rule_id,
            category=finding_record.category,
            raw_payload=finding_record.raw_payload,
            detected_at=finding_record.detected_at,
        ),
        triage=FindingTriageAIResult.model_validate(report.ai_raw_json),
        report_markdown=report.report_markdown,
        correlation_id=finding_record.correlation_id,
        created_at=report.created_at,
    )

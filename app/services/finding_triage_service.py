"""Security findings triage orchestration."""

from __future__ import annotations

import json
import logging
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from app.config import PROJECT_ROOT, Settings
from app.models import AuditLog, FindingRecord, FindingTriageReport
from app.schemas import (
    FindingReportResponse,
    FindingsUploadResponse,
    FindingTriageAIResult,
    NormalizedFinding,
)
from app.services.finding_normalizer import normalize_findings_upload
from app.services.openai_client import AzureOpenAIClient, AzureOpenAIError
from app.services.prompt_guard import bound_untrusted_text
from app.services.redaction import redact_json
from app.services.report_builder import build_finding_report_markdown, to_finding_report_response


logger = logging.getLogger(__name__)


FINDING_TRIAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "plain_english_summary": {"type": "string"},
        "likely_impact": {"type": "string"},
        "suggested_priority": {"type": "string"},
        "possible_false_positive": {"type": "boolean"},
        "remediation_steps": {"type": "array", "items": {"type": "string"}},
        "duplicate_cluster_key": {"type": "string"},
        "draft_ticket": {"type": "string"},
    },
    "required": [
        "plain_english_summary",
        "likely_impact",
        "suggested_priority",
        "possible_false_positive",
        "remediation_steps",
        "duplicate_cluster_key",
        "draft_ticket",
    ],
}


class FindingTriageService:
    """Create triage reports for normalized security findings."""

    def __init__(
        self,
        *,
        db: Session,
        settings: Settings,
        openai_client: AzureOpenAIClient,
    ) -> None:
        self.db = db
        self.settings = settings
        self.openai_client = openai_client
        self.prompt_dir = PROJECT_ROOT / "app" / "prompts"

    def triage_upload(
        self,
        *,
        content: bytes,
        filename: str,
        correlation_id: str,
    ) -> FindingsUploadResponse:
        normalized_findings = normalize_findings_upload(content, filename)
        batch_id = str(uuid4())
        responses: list[FindingReportResponse] = []

        for finding in normalized_findings:
            record = FindingRecord(
                batch_id=batch_id,
                source_tool=finding.source_tool,
                source_id=finding.source_id,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                asset=finding.asset,
                asset_type=finding.asset_type,
                file_path=finding.file_path,
                rule_id=finding.rule_id,
                category=finding.category,
                raw_payload=finding.raw_payload,
                detected_at=finding.detected_at,
                correlation_id=correlation_id,
            )
            self.db.add(record)
            self.db.flush()

            triage = self._call_ai(finding)
            report_markdown = build_finding_report_markdown(finding=finding, triage=triage)

            report = FindingTriageReport(
                finding_record_id=record.id,
                plain_english_summary=triage.plain_english_summary,
                likely_impact=triage.likely_impact,
                suggested_priority=triage.suggested_priority,
                possible_false_positive=triage.possible_false_positive,
                remediation_steps_json=triage.remediation_steps,
                duplicate_cluster_key=triage.duplicate_cluster_key,
                draft_ticket=triage.draft_ticket,
                ai_raw_json=triage.model_dump(),
                report_markdown=report_markdown,
            )
            self.db.add(report)
            self.db.flush()
            self.db.add(
                AuditLog(
                    event_type="finding_triage_created",
                    entity_type="finding_triage_report",
                    entity_id=report.id,
                    correlation_id=correlation_id,
                    event_metadata={
                        "source_tool": finding.source_tool,
                        "severity": finding.severity,
                        "batch_id": batch_id,
                    },
                )
            )
            responses.append(to_finding_report_response(record, report))

        self.db.commit()
        return FindingsUploadResponse(
            batch_id=batch_id,
            normalized_count=len(normalized_findings),
            reports=responses,
        )

    def _call_ai(self, finding: NormalizedFinding) -> FindingTriageAIResult:
        if not self.openai_client.is_configured():
            return self._local_triage(finding)

        system_prompt = (self.prompt_dir / "findings_system.txt").read_text()
        user_template = (self.prompt_dir / "findings_user_template.txt").read_text()
        payload = {
            "finding": finding.model_dump(),
            "bounded_raw_payload": bound_untrusted_text(
                redact_json(finding.raw_payload, redact_emails=False)
                if self.settings.secret_redaction_enabled
                else json.dumps(finding.raw_payload, indent=2)
            ),
        }
        user_prompt = user_template.format(evidence_json=json.dumps(payload, indent=2))
        try:
            result = self.openai_client.chat_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                json_schema_name="finding_triage",
                json_schema=FINDING_TRIAGE_SCHEMA,
            )
        except AzureOpenAIError as exc:
            logger.warning("Falling back to local finding triage: %s", exc)
            return self._local_triage(finding)
        return FindingTriageAIResult.model_validate(result)

    def _local_triage(self, finding: NormalizedFinding) -> FindingTriageAIResult:
        priority = "P3"
        if finding.severity == "critical":
            priority = "P1"
        elif finding.severity == "high":
            priority = "P2"

        duplicate_cluster_key = "|".join(
            filter(None, [finding.source_tool, finding.rule_id or finding.title, finding.asset or finding.file_path])
        )
        return FindingTriageAIResult(
            plain_english_summary=(
                "Local heuristic triage was used because Azure OpenAI is not configured. "
                f"This {finding.severity} finding from {finding.source_tool} affects "
                f"{finding.asset or finding.file_path or 'an unknown asset'}."
            ),
            likely_impact=(
                "If valid, the finding may weaken confidentiality, integrity, or "
                "availability depending on the affected component and exposure."
            ),
            suggested_priority=priority,
            possible_false_positive=finding.severity in {"low", "informational"},
            remediation_steps=[
                "Validate the finding against the affected asset or code location.",
                "Confirm exploitability and business context with the owning team.",
                "Track remediation in the ticketing workflow; do not auto-close.",
            ],
            duplicate_cluster_key=duplicate_cluster_key or finding.source_id,
            draft_ticket=(
                f"Investigate {finding.title} on {finding.asset or finding.file_path or 'the reported asset'} "
                f"from {finding.source_tool}. Confirm validity, assess exposure, and remediate."
            ),
        )

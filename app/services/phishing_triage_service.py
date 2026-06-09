"""Email phishing triage orchestration."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.config import PROJECT_ROOT, Settings
from app.models import AuditLog, EmailSubmission, EmailTriageReport
from app.schemas import (
    AuthResultsView,
    BrowserAnalysisView,
    EmailReportResponse,
    EmailTriageAIResult,
)
from app.services.browser_analysis import BrowserAnalysisResult, BrowserAnalyzer
from app.services.email_parser import ParsedEmail, parse_email_bytes, parse_raw_email_text
from app.services.graph_client import GraphClient
from app.services.header_parser import parse_authentication_results
from app.services.openai_client import AzureOpenAIClient, AzureOpenAIError
from app.services.prompt_guard import bound_untrusted_text
from app.services.redaction import redact_json, redact_text
from app.services.report_builder import build_email_report_markdown, to_email_report_response


logger = logging.getLogger(__name__)


EMAIL_TRIAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "phishing_score": {"type": "integer"},
        "confidence": {"type": "string"},
        "verdict": {"type": "string"},
        "urgency_detected": {"type": "boolean"},
        "credential_harvest_likelihood": {"type": "string"},
        "brand_impersonation": {"type": "boolean"},
        "business_email_compromise_signals": {"type": "boolean"},
        "malware_or_attachment_lure_signals": {"type": "boolean"},
        "summary": {"type": "string"},
        "analyst_recommendation": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "phishing_score",
        "confidence",
        "verdict",
        "urgency_detected",
        "credential_harvest_likelihood",
        "brand_impersonation",
        "business_email_compromise_signals",
        "malware_or_attachment_lure_signals",
        "summary",
        "analyst_recommendation",
        "evidence",
    ],
}


VISION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "visual_risk_summary": {"type": "string"},
        "suspicious_elements": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["visual_risk_summary", "suspicious_elements"],
}


class PhishingTriageService:
    """Create persisted phishing triage reports."""

    def __init__(
        self,
        *,
        db: Session,
        settings: Settings,
        openai_client: AzureOpenAIClient,
        graph_client: GraphClient,
        browser_analyzer: BrowserAnalyzer,
    ) -> None:
        self.db = db
        self.settings = settings
        self.openai_client = openai_client
        self.graph_client = graph_client
        self.browser_analyzer = browser_analyzer
        self.prompt_dir = PROJECT_ROOT / "app" / "prompts"

    def triage_raw_email(
        self,
        *,
        raw_email: str,
        correlation_id: str,
        source_type: str = "paste",
        graph_message_id: str | None = None,
        analyze_urls: bool = False,
        upload_filename: str | None = None,
    ) -> EmailReportResponse:
        parsed_email = parse_raw_email_text(raw_email)
        raw_upload_path = None
        if upload_filename and self.settings.save_raw_uploads:
            raw_upload_path = self._save_raw_upload(raw_email.encode("utf-8"), upload_filename)
        return self._triage_parsed_email(
            parsed_email=parsed_email,
            correlation_id=correlation_id,
            source_type=source_type,
            graph_message_id=graph_message_id,
            raw_upload_path=raw_upload_path,
            analyze_urls=analyze_urls,
        )

    def triage_eml_upload(
        self,
        *,
        raw_email_bytes: bytes,
        filename: str,
        correlation_id: str,
        analyze_urls: bool = False,
    ) -> EmailReportResponse:
        parsed_email = parse_email_bytes(raw_email_bytes)
        raw_upload_path = None
        if self.settings.save_raw_uploads:
            raw_upload_path = self._save_raw_upload(raw_email_bytes, filename)
        return self._triage_parsed_email(
            parsed_email=parsed_email,
            correlation_id=correlation_id,
            source_type="upload",
            raw_upload_path=raw_upload_path,
            analyze_urls=analyze_urls,
        )

    def triage_graph_message(
        self,
        *,
        graph_message_id: str,
        correlation_id: str,
        analyze_urls: bool = False,
    ) -> EmailReportResponse:
        message = self.graph_client.get_message(graph_message_id)
        pseudo_raw = self._graph_message_to_raw_email(message)
        parsed_email = parse_raw_email_text(pseudo_raw)
        return self._triage_parsed_email(
            parsed_email=parsed_email,
            correlation_id=correlation_id,
            source_type="graph_message",
            graph_message_id=graph_message_id,
            analyze_urls=analyze_urls,
        )

    def _triage_parsed_email(
        self,
        *,
        parsed_email: ParsedEmail,
        correlation_id: str,
        source_type: str,
        graph_message_id: str | None = None,
        raw_upload_path: str | None = None,
        analyze_urls: bool = False,
    ) -> EmailReportResponse:
        auth_results = parse_authentication_results(parsed_email.authentication_results)
        url_analyses = self._run_url_analysis(
            parsed_email.extracted_urls, analyze_urls=analyze_urls, correlation_id=correlation_id
        )

        triage = self._call_ai(parsed_email, auth_results=auth_results, url_analyses=url_analyses)
        if self.settings.enable_vision_analysis:
            triage = self._enrich_with_vision_evidence(triage, url_analyses)

        submission = EmailSubmission(
            source_type=source_type,
            graph_message_id=graph_message_id,
            sender=parsed_email.sender,
            reply_to=parsed_email.reply_to,
            subject=parsed_email.subject,
            headers_json=parsed_email.headers,
            body_text=parsed_email.body_text,
            raw_upload_path=raw_upload_path,
            extracted_urls=parsed_email.extracted_urls,
            correlation_id=correlation_id,
        )
        self.db.add(submission)
        self.db.flush()

        auth_view = AuthResultsView(
            spf_result=auth_results.spf_result,
            dkim_result=auth_results.dkim_result,
            dmarc_result=auth_results.dmarc_result,
            auth_summary=auth_results.auth_summary,
        )
        url_views = [BrowserAnalysisView.model_validate(item.to_dict()) for item in url_analyses]
        report_markdown = build_email_report_markdown(
            submission=submission,
            auth_results=auth_view,
            triage=triage,
            url_analyses=url_views,
        )

        report = EmailTriageReport(
            submission_id=submission.id,
            phishing_score=triage.phishing_score,
            confidence=triage.confidence,
            verdict=triage.verdict,
            urgency_detected=triage.urgency_detected,
            credential_harvest_likelihood=triage.credential_harvest_likelihood,
            brand_impersonation=triage.brand_impersonation,
            business_email_compromise_signals=triage.business_email_compromise_signals,
            malware_or_attachment_lure_signals=triage.malware_or_attachment_lure_signals,
            summary=triage.summary,
            analyst_recommendation=triage.analyst_recommendation,
            evidence_json=triage.evidence,
            url_analysis_json=[item.model_dump() for item in url_views],
            ai_raw_json=triage.model_dump(),
            report_markdown=report_markdown,
        )
        self.db.add(report)
        self.db.flush()
        self.db.add(
            AuditLog(
                event_type="email_triage_created",
                entity_type="email_triage_report",
                entity_id=report.id,
                correlation_id=correlation_id,
                event_metadata={
                    "source_type": source_type,
                    "graph_message_id": graph_message_id,
                    "url_count": len(parsed_email.extracted_urls),
                },
            )
        )
        self.db.commit()
        self.db.refresh(report)

        return to_email_report_response(submission, report, auth_view)

    def _run_url_analysis(
        self,
        urls: list[str],
        *,
        analyze_urls: bool,
        correlation_id: str,
    ) -> list[BrowserAnalysisResult]:
        if not urls or not analyze_urls:
            return []
        results: list[BrowserAnalysisResult] = []
        for url in urls[:3]:
            results.append(self.browser_analyzer.analyze(url=url, correlation_id=correlation_id))
        return results

    def _call_ai(
        self,
        parsed_email: ParsedEmail,
        *,
        auth_results,
        url_analyses: list[BrowserAnalysisResult],
    ) -> EmailTriageAIResult:
        if not self.openai_client.is_configured():
            return self._local_triage(parsed_email, auth_results)

        system_prompt = (self.prompt_dir / "phishing_system.txt").read_text()
        user_template = (self.prompt_dir / "phishing_user_template.txt").read_text()
        evidence_payload = {
            "sender": parsed_email.sender,
            "sender_display_name": parsed_email.sender_display_name,
            "reply_to": parsed_email.reply_to,
            "subject": parsed_email.subject,
            "auth_results": {
                "spf": auth_results.spf_result,
                "dkim": auth_results.dkim_result,
                "dmarc": auth_results.dmarc_result,
            },
            "extracted_urls": parsed_email.extracted_urls,
            "url_observations": [item.to_dict() for item in url_analyses],
            "body_text": bound_untrusted_text(
                redact_text(parsed_email.body_text, redact_emails=False)
                if self.settings.secret_redaction_enabled
                else parsed_email.body_text
            ),
            "headers": json.loads(
                redact_json(parsed_email.headers, redact_emails=False)
                if self.settings.secret_redaction_enabled
                else json.dumps(parsed_email.headers)
            ),
        }
        user_prompt = user_template.format(evidence_json=json.dumps(evidence_payload, indent=2))
        try:
            result = self.openai_client.chat_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                json_schema_name="phishing_triage",
                json_schema=EMAIL_TRIAGE_SCHEMA,
            )
        except AzureOpenAIError as exc:
            logger.warning("Falling back to local email triage: %s", exc)
            return self._local_triage(parsed_email, auth_results)
        return EmailTriageAIResult.model_validate(result)

    def _enrich_with_vision_evidence(
        self,
        triage: EmailTriageAIResult,
        url_analyses: list[BrowserAnalysisResult],
    ) -> EmailTriageAIResult:
        if not self.openai_client.is_configured():
            return triage
        screenshot_analysis = next(
            (
                item
                for item in url_analyses
                if item.screenshot_path and Path(item.screenshot_path).exists()
            ),
            None,
        )
        if screenshot_analysis is None:
            return triage

        try:
            vision_result = self.openai_client.chat_json_with_image(
                system_prompt="Assess a login page screenshot for phishing indicators.",
                user_prompt=(
                    "Return a concise JSON summary of suspicious visual indicators. "
                    "Do not speculate beyond what is visible."
                ),
                image_path=screenshot_analysis.screenshot_path,
                deployment=self.settings.azure_openai_vision_deployment,
                json_schema_name="phishing_vision",
                json_schema=VISION_SCHEMA,
            )
        except AzureOpenAIError as exc:
            logger.warning("Vision analysis skipped: %s", exc)
            return triage

        enriched_evidence = list(triage.evidence)
        enriched_evidence.extend(vision_result.get("suspicious_elements", []))
        if summary := vision_result.get("visual_risk_summary"):
            enriched_evidence.append(f"Vision summary: {summary}")
        return triage.model_copy(update={"evidence": enriched_evidence})

    def _local_triage(self, parsed_email: ParsedEmail, auth_results) -> EmailTriageAIResult:
        subject = (parsed_email.subject or "").lower()
        body = parsed_email.body_text.lower()
        score = 20
        evidence: list[str] = []

        urgency_terms = ["urgent", "immediately", "suspend", "verify", "password", "invoice"]
        if any(term in subject or term in body for term in urgency_terms):
            score += 30
            evidence.append("Urgency or account-action language detected.")

        if parsed_email.reply_to and parsed_email.sender and parsed_email.reply_to != parsed_email.sender:
            score += 20
            evidence.append("Reply-To differs from the sender address.")

        if parsed_email.extracted_urls:
            score += 15
            evidence.append("Email contains one or more URLs.")

        if auth_results.spf_result in {"fail", "softfail"} or auth_results.dmarc_result == "fail":
            score += 20
            evidence.append("Sender authentication checks did not pass.")

        verdict = "likely_legitimate"
        confidence = "medium"
        credential_likelihood = "low"
        if score >= 70:
            verdict = "likely_phishing"
            confidence = "high"
            credential_likelihood = "high"
        elif score >= 45:
            verdict = "suspicious"
            confidence = "medium"
            credential_likelihood = "medium"

        if not evidence:
            evidence.append("No major phishing indicators detected by local heuristic.")

        return EmailTriageAIResult(
            phishing_score=min(score, 100),
            confidence=confidence,
            verdict=verdict,
            urgency_detected=any(term in subject or term in body for term in urgency_terms),
            credential_harvest_likelihood=credential_likelihood,
            brand_impersonation=any(brand in body for brand in ["microsoft", "paypal", "bank", "vpn"]),
            business_email_compromise_signals="wire transfer" in body or "gift card" in body,
            malware_or_attachment_lure_signals="attachment" in body or ".zip" in body,
            summary=(
                "Local heuristic triage was used because Azure OpenAI is not configured. "
                f"The message appears {verdict.replace('_', ' ')} based on headers, "
                "URL presence, and urgency language."
            ),
            analyst_recommendation=(
                "Verify sender legitimacy, inspect URLs in an isolated environment, and "
                "confirm with the user before taking action."
            ),
            evidence=evidence,
        )

    def _save_raw_upload(self, content: bytes, filename: str) -> str:
        upload_dir = PROJECT_ROOT / "data" / "uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)
        destination = upload_dir / Path(filename).name
        destination.write_bytes(content)
        return str(destination)

    @staticmethod
    def _graph_message_to_raw_email(message: dict[str, Any]) -> str:
        header_lines = []
        for header in message.get("internetMessageHeaders", []):
            name = header.get("name")
            value = header.get("value")
            if name and value:
                header_lines.append(f"{name}: {value}")

        sender = message.get("from", {}).get("emailAddress", {}).get("address")
        reply_to_items = message.get("replyTo", [])
        reply_to = None
        if reply_to_items:
            reply_to = reply_to_items[0].get("emailAddress", {}).get("address")

        if sender and not any(line.startswith("From:") for line in header_lines):
            header_lines.append(f"From: {sender}")
        if reply_to and not any(line.startswith("Reply-To:") for line in header_lines):
            header_lines.append(f"Reply-To: {reply_to}")
        if message.get("subject") and not any(line.startswith("Subject:") for line in header_lines):
            header_lines.append(f"Subject: {message['subject']}")

        return "\n".join(header_lines) + "\n\n" + message.get("bodyPreview", "")

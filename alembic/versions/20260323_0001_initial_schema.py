"""Initial schema."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20260323_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_submissions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("graph_message_id", sa.String(length=255), nullable=True),
        sa.Column("sender", sa.String(length=255), nullable=True),
        sa.Column("reply_to", sa.String(length=255), nullable=True),
        sa.Column("subject", sa.String(length=500), nullable=True),
        sa.Column("headers_json", sa.JSON(), nullable=False),
        sa.Column("body_text", sa.Text(), nullable=True),
        sa.Column("raw_upload_path", sa.String(length=1024), nullable=True),
        sa.Column("extracted_urls", sa.JSON(), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "finding_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("batch_id", sa.String(length=36), nullable=False),
        sa.Column("source_tool", sa.String(length=100), nullable=False),
        sa.Column("source_id", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("asset", sa.String(length=255), nullable=True),
        sa.Column("asset_type", sa.String(length=100), nullable=True),
        sa.Column("file_path", sa.String(length=1024), nullable=True),
        sa.Column("rule_id", sa.String(length=255), nullable=True),
        sa.Column("category", sa.String(length=100), nullable=True),
        sa.Column("raw_payload", sa.JSON(), nullable=False),
        sa.Column("detected_at", sa.String(length=64), nullable=True),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("entity_type", sa.String(length=100), nullable=False),
        sa.Column("entity_id", sa.String(length=36), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("event_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "email_triage_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("submission_id", sa.String(length=36), nullable=False),
        sa.Column("phishing_score", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.String(length=32), nullable=False),
        sa.Column("verdict", sa.String(length=64), nullable=False),
        sa.Column("urgency_detected", sa.Boolean(), nullable=False),
        sa.Column("credential_harvest_likelihood", sa.String(length=32), nullable=False),
        sa.Column("brand_impersonation", sa.Boolean(), nullable=False),
        sa.Column("business_email_compromise_signals", sa.Boolean(), nullable=False),
        sa.Column("malware_or_attachment_lure_signals", sa.Boolean(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("analyst_recommendation", sa.Text(), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("url_analysis_json", sa.JSON(), nullable=False),
        sa.Column("ai_raw_json", sa.JSON(), nullable=False),
        sa.Column("report_markdown", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["submission_id"], ["email_submissions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "finding_triage_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_record_id", sa.String(length=36), nullable=False),
        sa.Column("plain_english_summary", sa.Text(), nullable=False),
        sa.Column("likely_impact", sa.Text(), nullable=False),
        sa.Column("suggested_priority", sa.String(length=32), nullable=False),
        sa.Column("possible_false_positive", sa.Boolean(), nullable=False),
        sa.Column("remediation_steps_json", sa.JSON(), nullable=False),
        sa.Column("duplicate_cluster_key", sa.String(length=255), nullable=False),
        sa.Column("draft_ticket", sa.Text(), nullable=False),
        sa.Column("ai_raw_json", sa.JSON(), nullable=False),
        sa.Column("report_markdown", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_record_id"], ["finding_records.id"]),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("finding_triage_reports")
    op.drop_table("email_triage_reports")
    op.drop_table("audit_logs")
    op.drop_table("finding_records")
    op.drop_table("email_submissions")

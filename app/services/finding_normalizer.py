"""Normalize heterogeneous findings input into a common schema."""

from __future__ import annotations

import io
import json
from typing import Any

import pandas as pd

from app.schemas import NormalizedFinding


FIELD_ALIASES: dict[str, list[str]] = {
    "source_tool": ["source_tool", "tool", "scanner", "provider", "source"],
    "source_id": ["source_id", "id", "finding_id", "alert_id", "number"],
    "title": ["title", "name", "alert", "rule_name"],
    "description": ["description", "message", "details", "summary"],
    "severity": ["severity", "level", "priority"],
    "asset": ["asset", "resource", "repository", "host", "repo"],
    "asset_type": ["asset_type", "resource_type", "type"],
    "file_path": ["file_path", "path", "filename", "location"],
    "rule_id": ["rule_id", "rule", "ruleid", "rule_id/name"],
    "category": ["category", "kind", "alert_type"],
    "detected_at": ["detected_at", "created_at", "timestamp", "first_seen"],
}

SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "low": "low",
    "informational": "informational",
    "note": "informational",
    "error": "high",
}


def _pick(record: dict[str, Any], field: str) -> Any:
    for alias in FIELD_ALIASES[field]:
        if alias in record and record[alias] not in (None, ""):
            return record[alias]
    return None


def _normalize_severity(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    return SEVERITY_MAP.get(text, text or "unknown")


def _source_hint_from_filename(filename: str) -> str:
    lower = filename.lower()
    if "github" in lower or "sarif" in lower:
        return "github_advanced_security"
    if "defender" in lower:
        return "microsoft_defender"
    if "iac" in lower or "terraform" in lower:
        return "iac_scanner"
    return "generic"


def normalize_findings_upload(content: bytes, filename: str) -> list[NormalizedFinding]:
    """Normalize CSV or JSON findings into a consistent schema."""
    if filename.lower().endswith(".csv"):
        frame = pd.read_csv(io.BytesIO(content)).fillna("")
        return [
            _normalize_record(row.to_dict(), _source_hint_from_filename(filename), index)
            for index, (_, row) in enumerate(frame.iterrows(), start=1)
        ]

    payload = json.loads(content.decode("utf-8"))
    if isinstance(payload, dict) and "runs" in payload:
        return _normalize_sarif(payload)
    if isinstance(payload, dict):
        for key in ("findings", "value", "items", "alerts"):
            if isinstance(payload.get(key), list):
                return [
                    _normalize_record(item, _source_hint_from_filename(filename), index)
                    for index, item in enumerate(payload[key], start=1)
                ]
        return [_normalize_record(payload, _source_hint_from_filename(filename), 1)]
    if isinstance(payload, list):
        return [
            _normalize_record(item, _source_hint_from_filename(filename), index)
            for index, item in enumerate(payload, start=1)
        ]
    raise ValueError("Unsupported findings payload format.")


def _normalize_sarif(payload: dict[str, Any]) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    for run in payload.get("runs", []):
        tool_name = (
            run.get("tool", {}).get("driver", {}).get("name", "github_advanced_security")
        )
        for index, item in enumerate(run.get("results", []), start=1):
            locations = item.get("locations", [])
            artifact_uri = None
            if locations:
                artifact_uri = (
                    locations[0]
                    .get("physicalLocation", {})
                    .get("artifactLocation", {})
                    .get("uri")
                )
            results.append(
                NormalizedFinding(
                    source_tool=tool_name,
                    source_id=str(item.get("ruleId") or f"sarif-{index}"),
                    title=item.get("message", {}).get("text", "Untitled finding"),
                    description=item.get("message", {}).get("text", ""),
                    severity=_normalize_severity(item.get("level")),
                    asset=artifact_uri,
                    asset_type="code",
                    file_path=artifact_uri,
                    rule_id=item.get("ruleId"),
                    category="code_scanning",
                    raw_payload=item,
                    detected_at=None,
                )
            )
    return results


def _normalize_record(
    record: dict[str, Any],
    source_hint: str,
    index: int,
) -> NormalizedFinding:
    source_tool = str(_pick(record, "source_tool") or source_hint)
    source_id = str(_pick(record, "source_id") or f"{source_tool}-{index}")
    title = str(_pick(record, "title") or "Untitled finding")
    description = str(_pick(record, "description") or "")
    severity = _normalize_severity(_pick(record, "severity"))

    return NormalizedFinding(
        source_tool=source_tool,
        source_id=source_id,
        title=title,
        description=description,
        severity=severity,
        asset=_pick(record, "asset"),
        asset_type=_pick(record, "asset_type"),
        file_path=_pick(record, "file_path"),
        rule_id=_pick(record, "rule_id"),
        category=_pick(record, "category"),
        raw_payload=record,
        detected_at=_pick(record, "detected_at"),
    )

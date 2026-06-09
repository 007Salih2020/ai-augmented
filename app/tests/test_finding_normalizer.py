from app.services.finding_normalizer import normalize_findings_upload


def test_normalize_findings_upload_from_csv() -> None:
    csv_content = b"""tool,id,title,message,severity,resource,resource_type,path,rule,kind,created_at
Defender,DEF-1,VM exposed,Management port open,High,vm-prod,virtual_machine,vm01,NSG-3389,network,2026-03-21T12:00:00Z
"""

    findings = normalize_findings_upload(csv_content, "defender_findings.csv")

    assert len(findings) == 1
    finding = findings[0]
    assert finding.source_tool == "Defender"
    assert finding.source_id == "DEF-1"
    assert finding.severity == "high"
    assert finding.asset == "vm-prod"
    assert finding.file_path == "vm01"

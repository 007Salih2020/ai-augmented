from app.services.header_parser import parse_authentication_results


def test_parse_authentication_results_derives_spf_dkim_dmarc() -> None:
    headers = [
        "mx.example; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com",
        "mx.example; dmarc=fail action=quarantine header.from=example.com",
    ]

    parsed = parse_authentication_results(headers)

    assert parsed.spf_result == "pass"
    assert parsed.dkim_result == "pass"
    assert parsed.dmarc_result == "fail"
    assert "DMARC=fail" in parsed.auth_summary

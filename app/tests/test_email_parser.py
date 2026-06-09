from app.services.email_parser import parse_raw_email_text


def test_parse_raw_email_extracts_headers_and_urls() -> None:
    raw_email = """From: Example Bank <alerts@example-bank.test>
Reply-To: attacker@evil.test
Subject: Verify account immediately
Authentication-Results: mx.example; spf=pass smtp.mailfrom=example-bank.test; dkim=fail header.d=evil.test; dmarc=fail action=quarantine
Content-Type: text/plain; charset="utf-8"

Click here: https://login.evil.test/reset
"""

    parsed = parse_raw_email_text(raw_email)

    assert parsed.sender == "alerts@example-bank.test"
    assert parsed.reply_to == "attacker@evil.test"
    assert parsed.subject == "Verify account immediately"
    assert parsed.extracted_urls == ["https://login.evil.test/reset"]
    assert parsed.authentication_results

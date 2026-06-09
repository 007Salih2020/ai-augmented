from app.services.redaction import redact_object, redact_text


def test_redact_text_masks_tokens_and_emails() -> None:
    text = (
        "Bearer abcdefghijklmnopqrstuvwxyz0123456789 token=supersecret "
        "contact admin@example.com"
    )

    redacted = redact_text(text)

    assert "<REDACTED_TOKEN>" in redacted
    assert "token=<REDACTED_SECRET>" in redacted
    assert "<redacted>@example.com" in redacted


def test_redact_object_walks_nested_payloads() -> None:
    payload = {
        "password": "letmein",
        "nested": ["user@example.com", {"api_key": "1234567890abcdef1234567890abcdef"}],
    }

    redacted = redact_object(payload)

    assert redacted["password"] == "<REDACTED_SECRET>"
    assert redacted["nested"][0] == "<redacted>@example.com"
    assert redacted["nested"][1]["api_key"] == "<REDACTED_SECRET>"

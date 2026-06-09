"""Email parsing helpers for raw pasted content and .eml uploads."""

from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.utils import parseaddr

from app.services.url_extractor import extract_urls


@dataclass(slots=True)
class ParsedEmail:
    sender: str | None
    sender_display_name: str | None
    reply_to: str | None
    subject: str | None
    body_text: str
    headers: dict[str, list[str]]
    authentication_results: list[str]
    extracted_urls: list[str]


def _decode_header_value(value: str | None) -> str | None:
    if value is None:
        return None
    return str(make_header(decode_header(value))).strip()


def _extract_body(message) -> str:
    text_parts: list[str] = []
    html_parts: list[str] = []

    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace").strip()
            if content_type == "text/plain" and decoded:
                text_parts.append(decoded)
            elif content_type == "text/html" and decoded:
                html_parts.append(decoded)
    else:
        payload = message.get_payload(decode=True)
        if payload is None:
            text = message.get_payload()
            return str(text).strip()
        charset = message.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace").strip()

    if text_parts:
        return "\n\n".join(text_parts)
    if html_parts:
        html_text = "\n\n".join(html_parts)
        return (
            html_text.replace("<br>", "\n")
            .replace("<br/>", "\n")
            .replace("<br />", "\n")
            .replace("</p>", "\n")
        )
    return ""


def parse_email_bytes(raw_email: bytes) -> ParsedEmail:
    """Parse raw RFC822 email bytes into a normalized structure."""
    message = BytesParser(policy=policy.default).parsebytes(raw_email)
    sender_name, sender_address = parseaddr(str(message.get("From", "")))
    _, reply_to = parseaddr(str(message.get("Reply-To", "")))
    subject = _decode_header_value(message.get("Subject"))
    headers = {key: [str(value) for value in message.get_all(key, [])] for key in message.keys()}
    authentication_results = [str(value) for value in message.get_all("Authentication-Results", [])]
    body_text = _extract_body(message)
    extracted_urls = extract_urls(body_text)

    return ParsedEmail(
        sender=sender_address or None,
        sender_display_name=sender_name or None,
        reply_to=reply_to or None,
        subject=subject,
        body_text=body_text,
        headers=headers,
        authentication_results=authentication_results,
        extracted_urls=extracted_urls,
    )


def parse_raw_email_text(raw_email: str) -> ParsedEmail:
    """Parse a raw pasted email string."""
    return parse_email_bytes(raw_email.encode("utf-8", errors="replace"))

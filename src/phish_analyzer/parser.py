from __future__ import annotations

import re
from email import policy
from email.errors import MessageError
from email.message import EmailMessage
from email.parser import BytesParser
from itertools import islice
from pathlib import Path

from .models import Attachment, ParsedEmail

MAX_EMAIL_BYTES = 20 * 1024 * 1024
MAX_PARTS = 250
MAX_HEADERS = 500
MAX_HEADER_CHARS = 4096
MAX_BODY_CHARS = 2_000_000
SAFE_ERRORS = (MessageError, ValueError, TypeError, IndexError, AttributeError, LookupError)

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_LINEBREAKS = re.compile(r"\s*[\r\n]+\s*")


class EmailTooLargeError(ValueError):
    pass


def clean_header_value(value: str, limit: int = MAX_HEADER_CHARS) -> str:
    flat = _LINEBREAKS.sub(" ", value)
    return _CONTROL.sub("", flat).strip()[:limit]


def read_email_file(path: Path, max_bytes: int = MAX_EMAIL_BYTES) -> bytes:
    with path.open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise EmailTooLargeError(f"{path.name} is larger than the {max_bytes} byte limit")
    return raw


def parse_email(raw: bytes, max_bytes: int = MAX_EMAIL_BYTES) -> ParsedEmail:
    if len(raw) > max_bytes:
        raise EmailTooLargeError(f"message is larger than the {max_bytes} byte limit")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    parsed = ParsedEmail(headers=_collect_headers(message))
    parsed.defects.extend(type(defect).__name__ for defect in message.defects)
    text_parts: list[str] = []
    html_parts: list[str] = []
    for index, part in enumerate(message.walk()):
        if index >= MAX_PARTS:
            parsed.truncated_parts = True
            break
        if index:
            parsed.defects.extend(type(defect).__name__ for defect in part.defects)
        if part.is_multipart():
            continue
        filename = _filename(part)
        content_type = part.get_content_type()
        disposition = part.get_content_disposition()
        if disposition == "attachment" or filename or not content_type.startswith("text/"):
            parsed.attachments.append(
                Attachment(filename=filename, declared_type=content_type, data=_payload_bytes(part))
            )
        elif content_type == "text/html":
            html_parts.append(_text(part))
        else:
            text_parts.append(_text(part))
    parsed.text_body = "\n".join(text_parts)[:MAX_BODY_CHARS]
    parsed.html_body = "\n".join(html_parts)[:MAX_BODY_CHARS]
    return parsed


def _collect_headers(message: EmailMessage) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for name, raw_value in islice(message.raw_items(), MAX_HEADERS):
        try:
            value = str(message.policy.header_fetch_parse(name, raw_value))
        except SAFE_ERRORS:
            value = str(raw_value)
        headers.append((clean_header_value(name, 200), clean_header_value(value)))
    return headers


def _filename(part: EmailMessage) -> str:
    try:
        name = part.get_filename() or ""
    except SAFE_ERRORS:
        return ""
    return re.sub(r"[\x00-\x1f\x7f]", "", str(name))[:255]


def _payload_bytes(part: EmailMessage) -> bytes:
    try:
        payload = part.get_payload(decode=True)
    except SAFE_ERRORS:
        payload = None
    if isinstance(payload, bytes):
        return payload
    raw = part.get_payload()
    return raw.encode("utf-8", "replace") if isinstance(raw, str) else b""


def _text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
    except SAFE_ERRORS:
        content = None
    if isinstance(content, str):
        return content[:MAX_BODY_CHARS]
    return _payload_bytes(part).decode("utf-8", "replace")[:MAX_BODY_CHARS]

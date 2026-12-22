from __future__ import annotations

import socket
import urllib.request
from email.message import EmailMessage
from pathlib import Path

import pytest

from phish_analyzer.brands import BrandMatcher, load_brands

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise RuntimeError("network access is disabled in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)


@pytest.fixture
def matcher() -> BrandMatcher:
    return BrandMatcher(load_brands())


@pytest.fixture
def samples() -> Path:
    return SAMPLES


def build_eml(
    sender: str = "Alice <alice@example.com>",
    to: str = "bob@example.org",
    subject: str = "hello",
    text: str | None = "plain body",
    html: str | None = None,
    headers: dict[str, str] | None = None,
    attachments: list[tuple[str, bytes, str]] | None = None,
    auth: str | None = "mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; "
    "dmarc=pass header.from=example.com",
    message_id: str | None = "<abc123@example.com>",
) -> bytes:
    message = EmailMessage()
    if auth:
        message["Authentication-Results"] = auth
    message["From"] = sender
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = "Mon, 14 Dec 2026 10:00:00 +0300"
    if message_id:
        message["Message-ID"] = message_id
    for key, value in (headers or {}).items():
        message[key] = value
    if text is not None:
        message.set_content(text)
    if html is not None:
        if text is None:
            message.set_content(html, subtype="html")
        else:
            message.add_alternative(html, subtype="html")
    for filename, data, mime in attachments or []:
        maintype, subtype = mime.split("/", 1)
        message.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return bytes(message)


@pytest.fixture
def eml():
    return build_eml

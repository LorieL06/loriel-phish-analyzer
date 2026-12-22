from __future__ import annotations

import pytest

from phish_analyzer.parser import (
    MAX_PARTS,
    EmailTooLargeError,
    clean_header_value,
    parse_email,
    read_email_file,
)


def test_text_html_and_attachment_are_split(eml):
    raw = eml(html="<p>hi there</p>", attachments=[("a.txt", b"abc", "text/plain")])
    parsed = parse_email(raw)
    assert "plain body" in parsed.text_body
    assert "hi there" in parsed.html_body
    assert [item.filename for item in parsed.attachments] == ["a.txt"]
    assert parsed.attachments[0].size == 3


def test_encoded_headers_are_decoded(eml):
    raw = eml(subject="Hesabınız askıya alındı", sender='"Güvenlik Ekibi" <g@example.com>')
    parsed = parse_email(raw)
    assert parsed.header("subject") == "Hesabınız askıya alındı"
    assert "Güvenlik" in parsed.header("From")


def test_header_lookup_is_case_insensitive_and_collects_all(eml):
    raw = eml(headers={"Received": "from a by b; Mon, 14 Dec 2026 10:00:00 +0300"})
    parsed = parse_email(raw)
    assert parsed.header("received").startswith("from a")
    assert len(parsed.header_all("RECEIVED")) == 1
    assert parsed.header("x-missing") == ""


def test_clean_header_value_removes_line_breaks_and_controls():
    assert clean_header_value("a\r\n\tb\x00c\x1b") == "a bc"
    assert len(clean_header_value("x" * 10000)) == 4096


def test_oversized_bytes_are_rejected():
    with pytest.raises(EmailTooLargeError):
        parse_email(b"x" * 101, max_bytes=100)


def test_read_email_file_limit(tmp_path):
    path = tmp_path / "big.eml"
    path.write_bytes(b"a" * 50)
    assert read_email_file(path, 50) == b"a" * 50
    with pytest.raises(EmailTooLargeError):
        read_email_file(path, 49)


def test_garbage_input_does_not_crash():
    parsed = parse_email(b"\x00\xff\xfe not an email at all \r\n\r\n\x00")
    assert isinstance(parsed.text_body, str)


def test_broken_base64_and_unknown_charset_are_tolerated():
    raw = (
        b"From: a@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: text/plain; charset="x-unknown-charset"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n!!!not base64###\r\n"
    )
    parsed = parse_email(raw)
    assert isinstance(parsed.text_body, str)


def test_missing_multipart_boundary_is_recorded_as_defect():
    raw = b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed\r\n\r\nbody\r\n"
    parsed = parse_email(raw)
    assert parsed.defects


def test_non_text_part_without_filename_is_an_attachment():
    raw = (
        b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
        b"--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        b"TVqQAA==\r\n--b--\r\n"
    )
    parsed = parse_email(raw)
    assert parsed.attachments[0].filename == ""
    assert parsed.attachments[0].data.startswith(b"MZ")


def test_too_many_parts_is_truncated():
    parts = b"".join(b"--b\r\nContent-Type: text/plain\r\n\r\npart\r\n" for _ in range(MAX_PARTS + 5))
    raw = b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
    parsed = parse_email(raw + parts + b"--b--\r\n")
    assert parsed.truncated_parts


def test_header_injection_is_flattened():
    raw = b"From: a@example.com\r\nSubject: hello\r\n bcc: victim@example.net\r\n\r\nbody"
    parsed = parse_email(raw)
    assert "\n" not in parsed.header("Subject")
    assert parsed.header("Bcc") == ""


def test_filename_control_characters_are_removed():
    raw = (
        b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
        b'--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename="a\x07b.txt"\r\n\r\n'
        b"x\r\n--b--\r\n"
    )
    parsed = parse_email(raw)
    assert parsed.attachments[0].filename == "ab.txt"


class Exploding:
    def __init__(self, payload=None):
        self.payload = payload
        self.policy = self

    def header_fetch_parse(self, name, value):
        raise ValueError("boom")

    def raw_items(self):
        return iter([("Subject", "raw\r\n value")])

    def get_filename(self):
        raise ValueError("boom")

    def get_content(self):
        raise LookupError("unknown charset")

    def get_payload(self, decode=False):
        if decode:
            raise ValueError("boom")
        return self.payload


def test_library_errors_fall_back_to_raw_values():
    from phish_analyzer import parser

    assert parser._collect_headers(Exploding()) == [("Subject", "raw value")]
    assert parser._filename(Exploding()) == ""
    assert parser._payload_bytes(Exploding("text payload")) == b"text payload"
    assert parser._payload_bytes(Exploding(["not", "text"])) == b""
    assert parser._text(Exploding("fallback")) == "fallback"

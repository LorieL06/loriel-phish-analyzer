from __future__ import annotations

import io
import zipfile

import pytest

from phish_analyzer.attachments import analyze_attachment, detect_kind, extensions, file_hashes
from phish_analyzer.models import Attachment

NOTE = b"harmless dummy bytes for tests\n"


def make_zip(members: dict[str, bytes], encrypted_flag: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data)
    raw = bytearray(buffer.getvalue())
    if encrypted_flag:
        for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            position = raw.find(signature)
            raw[position + offset] |= 0x1
    return bytes(raw)


def rules(name, data, mime="application/octet-stream", known=frozenset()):
    report = analyze_attachment(Attachment(name, mime, data), known)
    return report, {finding.rule for finding in report.findings}


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"%PDF-1.7\n" + NOTE, "pdf"),
        (b"MZ" + NOTE, "pe"),
        (b"\x7fELF" + NOTE, "elf"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + NOTE, "ole2"),
        (b"Rar!\x1a\x07\x00" + NOTE, "rar"),
        (b"7z\xbc\xaf\x27\x1c" + NOTE, "7z"),
        (b"\x1f\x8b\x08" + NOTE, "gzip"),
        (b"MSCF" + NOTE, "cab"),
        (b"\x89PNG\r\n\x1a\n" + NOTE, "png"),
        (b"\xff\xd8\xff\xe0" + NOTE, "jpeg"),
        (b"GIF89a" + NOTE, "gif"),
        (b"{\\rtf1 " + NOTE, "rtf"),
        (b"L\x00\x00\x00\x01\x14\x02\x00" + NOTE, "lnk"),
        (b"#!/bin/sh\n" + NOTE, "script"),
        (b"  <!DOCTYPE html><html>", "html"),
        (b"plain ascii text\n", "text"),
        (b"\x00\x01\x02\x03\xfe", "unknown"),
        (b"", "empty"),
        (bytes(0x8001) + b"CD001" + bytes(10), "iso"),
    ],
)
def test_detect_kind(data, kind):
    assert detect_kind(data) == kind


def test_detect_ooxml_types():
    assert detect_kind(make_zip({"[Content_Types].xml": b"x", "word/document.xml": b"x"})) == "ooxml-word"
    assert detect_kind(make_zip({"[Content_Types].xml": b"x", "xl/workbook.xml": b"x"})) == "ooxml-excel"
    assert (
        detect_kind(make_zip({"[Content_Types].xml": b"x", "ppt/presentation.xml": b"x"}))
        == "ooxml-powerpoint"
    )
    assert detect_kind(make_zip({"[Content_Types].xml": b"x"})) == "zip"
    assert detect_kind(make_zip({"a.txt": b"x"})) == "zip"
    assert detect_kind(b"PK\x03\x04truncated") == "zip"


def test_extensions():
    assert extensions("Fatura.PDF.exe") == ["pdf", "exe"]
    assert extensions("C:\\Users\\x\\a.tar.gz") == ["tar", "gz"]
    assert extensions("noext") == []
    assert extensions("report.pdf .exe") == ["pdf", "exe"]


def test_hashes():
    sha256, sha1, md5 = file_hashes(b"abc")
    assert sha256.startswith("ba7816bf")
    assert sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert md5 == "900150983cd24fb0d6963f7d28e17f72"


def test_double_extension_executable():
    report, found = rules("Fatura.pdf.exe", b"MZ" + NOTE, "application/pdf")
    assert {"ATT-001", "ATT-002", "ATT-005"} <= found
    assert report.detected_kind == "pe"
    assert report.to_dict()["sha256"] == report.sha256


def test_extension_content_mismatch():
    _, found = rules("invoice.pdf", b"MZ" + NOTE, "application/pdf")
    assert {"ATT-006", "ATT-005"} <= found


def test_macro_and_vba_project():
    data = make_zip({"[Content_Types].xml": b"x", "word/document.xml": b"x", "word/vbaProject.bin": NOTE})
    _, found = rules("plan.docm", data, "application/vnd.ms-word.document.macroEnabled.12")
    assert {"ATT-003", "ATT-012"} <= found


def test_archive_with_executable_inside_and_encryption():
    report, found = rules(
        "files.zip", make_zip({"invoice.pdf.scr": NOTE}, encrypted_flag=True), "application/zip"
    )
    assert {"ATT-004", "ATT-007", "ATT-009"} <= found
    assert report.archive_members == ["invoice.pdf.scr"]
    assert report.encrypted_archive


def test_html_attachment():
    _, found = rules("secure_message.html", b"<html><form></form></html>", "text/html")
    assert "ATT-008" in found
    assert "ATT-005" not in found


def test_rtlo_filename():
    _, found = rules("invoice\u202efdp.exe", b"MZ" + NOTE)
    assert "ATT-011" in found


def test_declared_type_mismatch_for_documents():
    _, found = rules("photo.png", b"%PDF-1.4" + NOTE, "image/png")
    assert {"ATT-005", "ATT-006"} <= found


def test_clean_pdf_has_no_findings():
    report, found = rules("report.pdf", b"%PDF-1.7\n" + NOTE, "application/pdf")
    assert found == set()
    assert report.filename == "report.pdf"


def test_unnamed_attachment():
    report, _ = rules("", b"%PDF-1.7", "application/pdf")
    assert report.filename == "(unnamed)"


def test_known_bad_hash_list():
    sha256, _, md5 = file_hashes(NOTE)
    _, found = rules("note.txt", NOTE, "text/plain", frozenset({md5}))
    assert "ATT-010" in found
    _, found = rules("note.txt", NOTE, "text/plain", frozenset({sha256}))
    assert "ATT-010" in found

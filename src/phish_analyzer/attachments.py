from __future__ import annotations

import hashlib
import io
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .models import Attachment, Finding

EXECUTABLE_EXTENSIONS = frozenset(
    {
        "exe",
        "scr",
        "com",
        "pif",
        "bat",
        "cmd",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "hta",
        "ps1",
        "msi",
        "jar",
        "lnk",
        "dll",
        "cpl",
        "reg",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "appx",
        "msix",
        "chm",
    }
)
MACRO_EXTENSIONS = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm", "sldm"})
ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "gz", "tgz", "tar", "cab", "ace", "arj", "bz2", "xz"})
DOCUMENT_EXTENSIONS = frozenset(
    {
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "rtf",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "csv",
        "odt",
        "html",
        "htm",
        "xml",
        "mp3",
        "mp4",
    }
)
HTML_EXTENSIONS = frozenset({"html", "htm", "shtml", "xhtml", "svg"})
INVISIBLE_FILENAME_CHARS = ("\u202e", "\u202d", "\u200b", "\u200e", "\u200f", "\u2066", "\u2067", "\u2068")
MAX_ZIP_MEMBERS = 500

KIND_EXTENSIONS = {
    "pdf": {"pdf"},
    "zip": {"zip"},
    "ooxml-word": {"docx", "docm", "dotx", "dotm"},
    "ooxml-excel": {"xlsx", "xlsm", "xltx", "xltm", "xlam"},
    "ooxml-powerpoint": {"pptx", "pptm", "ppsx", "ppsm", "potx", "potm"},
    "ole2": {"doc", "xls", "ppt", "msg", "dot", "xlt", "pps", "msi"},
    "pe": {"exe", "dll", "scr", "com", "cpl", "sys", "pif"},
    "elf": {"elf", "so", "bin"},
    "rar": {"rar"},
    "7z": {"7z"},
    "gzip": {"gz", "tgz"},
    "cab": {"cab"},
    "png": {"png"},
    "jpeg": {"jpg", "jpeg"},
    "gif": {"gif"},
    "rtf": {"rtf", "doc"},
    "html": {"html", "htm", "shtml", "xhtml"},
    "iso": {"iso", "img"},
    "lnk": {"lnk"},
    "script": {"sh", "py", "pl", "rb"},
}
DECLARED_KINDS = {
    "application/pdf": {"pdf"},
    "application/zip": {"zip", "ooxml-word", "ooxml-excel", "ooxml-powerpoint"},
    "application/x-zip-compressed": {"zip"},
    "application/msword": {"ole2", "rtf"},
    "application/vnd.ms-excel": {"ole2"},
    "application/vnd.ms-powerpoint": {"ole2"},
    "application/rtf": {"rtf"},
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {"ooxml-word"},
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {"ooxml-excel"},
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": {"ooxml-powerpoint"},
    "application/x-rar-compressed": {"rar"},
    "application/vnd.rar": {"rar"},
    "application/x-7z-compressed": {"7z"},
    "application/gzip": {"gzip"},
    "image/png": {"png"},
    "image/jpeg": {"jpeg"},
    "image/gif": {"gif"},
    "text/plain": {"text", "empty"},
    "text/html": {"html", "text"},
}
DANGEROUS_KINDS = frozenset({"pe", "elf", "lnk", "iso", "script"})

_SIGNATURES = (
    (b"%PDF-", "pdf"),
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"MSCF", "cab"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"{\\rtf", "rtf"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (b"#!", "script"),
)


@dataclass
class AttachmentReport:
    filename: str
    declared_type: str
    size: int
    detected_kind: str
    sha256: str
    sha1: str
    md5: str
    archive_members: list[str] = field(default_factory=list)
    encrypted_archive: bool = False
    vt: dict | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "declared_type": self.declared_type,
            "size": self.size,
            "detected_type": self.detected_kind,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "archive_members": self.archive_members,
            "encrypted_archive": self.encrypted_archive,
            "virustotal": self.vt,
            "rules": [finding.rule for finding in self.findings],
        }


def detect_kind(data: bytes) -> str:
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return _zip_kind(data)
    for signature, kind in _SIGNATURES:
        if data.startswith(signature):
            return kind
    if len(data) > 0x8005 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    head = data[:512].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<svg")):
        return "html"
    if not data:
        return "empty"
    sample = data[:2048]
    if all(byte in b"\t\r\n" or 32 <= byte < 127 for byte in sample):
        return "text"
    return "unknown"


def _zip_names(data: bytes) -> tuple[list[str], bool]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()[:MAX_ZIP_MEMBERS]
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError):
        return [], False
    return [info.filename for info in infos], any(info.flag_bits & 0x1 for info in infos)


def _zip_kind(data: bytes) -> str:
    names, _ = _zip_names(data)
    lowered = [name.lower() for name in names]
    if "[content_types].xml" in lowered:
        if any(name.startswith("word/") for name in lowered):
            return "ooxml-word"
        if any(name.startswith("xl/") for name in lowered):
            return "ooxml-excel"
        if any(name.startswith("ppt/") for name in lowered):
            return "ooxml-powerpoint"
    return "zip"


def extensions(filename: str) -> list[str]:
    name = PurePosixPath(filename.replace("\\", "/")).name.lower().strip()
    parts = [part.strip() for part in name.split(".")[1:]]
    return [part for part in parts if part and len(part) <= 6]


def file_hashes(data: bytes) -> tuple[str, str, str]:
    return (
        hashlib.sha256(data).hexdigest(),
        hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        hashlib.md5(data, usedforsecurity=False).hexdigest(),
    )


def analyze_attachment(attachment: Attachment, known_bad: frozenset[str] = frozenset()) -> AttachmentReport:
    sha256, sha1, md5 = file_hashes(attachment.data)
    report = AttachmentReport(
        filename=attachment.filename or "(unnamed)",
        declared_type=attachment.declared_type,
        size=attachment.size,
        detected_kind=detect_kind(attachment.data),
        sha256=sha256,
        sha1=sha1,
        md5=md5,
    )
    if report.detected_kind in {"zip", "ooxml-word", "ooxml-excel", "ooxml-powerpoint"}:
        report.archive_members, report.encrypted_archive = _zip_names(attachment.data)
    report.findings.extend(_name_findings(report))
    report.findings.extend(_content_findings(report))
    if {sha256, sha1, md5} & known_bad:
        report.findings.append(
            Finding("ATT-010", "attachment", 50, "Hash is on the local blocklist", report.filename, sha256)
        )
    return report


def _name_findings(report: AttachmentReport) -> list[Finding]:
    findings: list[Finding] = []
    name = report.filename
    exts = extensions(name)
    last = exts[-1] if exts else ""
    if any(char in name for char in INVISIBLE_FILENAME_CHARS):
        findings.append(
            Finding("ATT-011", "attachment", 30, "Filename hides characters (RTLO or zero width)", repr(name))
        )
    if (
        len(exts) >= 2
        and last in EXECUTABLE_EXTENSIONS | MACRO_EXTENSIONS
        and exts[-2] in DOCUMENT_EXTENSIONS
    ):
        findings.append(Finding("ATT-001", "attachment", 30, "Double extension hides the real type", name))
    if last in EXECUTABLE_EXTENSIONS:
        findings.append(Finding("ATT-002", "attachment", 25, f"Executable or script extension .{last}", name))
    if last in MACRO_EXTENSIONS:
        findings.append(Finding("ATT-003", "attachment", 20, f"Macro enabled Office file .{last}", name))
    if last in ARCHIVE_EXTENSIONS:
        findings.append(Finding("ATT-004", "attachment", 5, f"Archive attachment .{last}", name))
    if last in HTML_EXTENSIONS:
        findings.append(
            Finding("ATT-008", "attachment", 15, "HTML or SVG attachment (smuggling, fake login)", name)
        )
    return findings


def _content_findings(report: AttachmentReport) -> list[Finding]:
    findings: list[Finding] = []
    kind = report.detected_kind
    exts = extensions(report.filename)
    last = exts[-1] if exts else ""
    expected = KIND_EXTENSIONS.get(kind)
    if expected and last and last not in expected:
        findings.append(
            Finding(
                "ATT-006",
                "attachment",
                20 if kind in DANGEROUS_KINDS else 10,
                "File extension does not match file content",
                f"{report.filename}: extension .{last}, content {kind}",
                report.sha256,
            )
        )
    declared = report.declared_type.lower()
    allowed = DECLARED_KINDS.get(declared)
    mime_mismatch = allowed is not None and kind not in allowed and kind != "empty"
    if kind in DANGEROUS_KINDS and not any(
        word in declared for word in ("octet-stream", "x-ms", "executable")
    ):
        mime_mismatch = True
    if mime_mismatch:
        findings.append(
            Finding(
                "ATT-005",
                "attachment",
                15,
                "Declared MIME type does not match file content",
                f"declared {report.declared_type}, content {kind}",
                report.sha256,
            )
        )
    if report.encrypted_archive:
        findings.append(
            Finding("ATT-007", "attachment", 15, "Password protected archive", report.filename, report.sha256)
        )
    inner = [
        member
        for member in report.archive_members
        if (extensions(member) or [""])[-1] in EXECUTABLE_EXTENSIONS | MACRO_EXTENSIONS
    ]
    if inner:
        findings.append(
            Finding(
                "ATT-009",
                "attachment",
                25,
                "Archive contains executable content",
                ", ".join(inner[:5]),
                report.sha256,
            )
        )
    if any(name.lower().endswith("vbaproject.bin") for name in report.archive_members):
        findings.append(
            Finding("ATT-012", "attachment", 20, "Office document contains VBA macros", report.filename)
        )
    return findings

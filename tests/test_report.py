from __future__ import annotations

from phish_analyzer.analyzer import analyze_bytes
from phish_analyzer.report import md_cell, render_markdown, render_text


def test_md_cell_escapes_and_truncates():
    assert md_cell("a|b\nc`d") == "a\\|b c'd"
    assert md_cell("x" * 300, 10) == "xxxxxxx..."
    assert md_cell("") == "-"
    assert md_cell("A <a@b.example> & c") == "A &lt;a@b.example&gt; &amp; c"
    assert md_cell("http://x/?a=1&b=<2>", code=True) == "http://x/?a=1&b=<2>"


def test_markdown_report_sections(samples):
    result = analyze_bytes((samples / "fake_invoice_double_ext.eml").read_bytes(), "invoice.eml")
    report = render_markdown(result)
    for heading in (
        "# Phishing triage: invoice.eml",
        "## Contributing factors",
        "## Authentication",
        "## Received chain",
        "## URLs",
        "## Attachments",
        "## IOCs to block",
        "## Recommended actions",
    ):
        assert heading in report
    assert "LIKELY PHISHING" in report
    assert "Fatura_2026-1187.pdf.exe" in report
    assert "No URLs found." in report


def test_markdown_report_defangs_everything(samples):
    report = render_markdown(
        analyze_bytes((samples / "credential_phish_lookalike.eml").read_bytes(), "c.eml")
    )
    assert "http://secure" not in report
    assert "hxxp://secure[.]akbannk[.]example[.]net" in report
    assert "203[.]0[.]113[.]45" in report


def test_markdown_for_minimal_message():
    result = analyze_bytes(b"From: a@example.com\r\nMessage-ID: <1@example.com>\r\n\r\nhi", "min.eml")
    report = render_markdown(result)
    assert "No Received headers." in report
    assert "No attachments." in report
    assert "None flagged." in report


def test_markdown_without_findings(eml):
    report = render_markdown(analyze_bytes(eml(), "ok.eml"))
    assert "No rule fired." in report
    assert "CLEAN" in report


def test_header_injection_cannot_break_tables():
    raw = b"From: a@example.com\r\nSubject: x | y\r\n | injected | row |\r\n\r\nbody"
    report = render_markdown(analyze_bytes(raw, "inj.eml"))
    subject_line = next(line for line in report.splitlines() if line.startswith("| Subject"))
    assert subject_line.count(" | ") == 1


def test_text_report(samples):
    text = render_text(analyze_bytes((samples / "bec_reply_to.eml").read_bytes(), "bec.eml"))
    assert "likely phishing" in text
    assert "HDR-001" in text

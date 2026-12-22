from __future__ import annotations

from phish_analyzer.addresses import Address, parse_address
from phish_analyzer.headers import analyze_headers, message_id_domain
from phish_analyzer.parser import parse_email


def rules(summary):
    return {finding.rule for finding in summary.findings}


def test_parse_address_variants():
    assert parse_address('"PayPal" <a@example.com>') == Address("PayPal", "a@example.com")
    assert parse_address("<bounce@example.net>").domain == "example.net"
    assert parse_address("plain@example.org").address == "plain@example.org"
    assert parse_address('"x <y@evil.example>" <z@example.com>').address == "z@example.com"
    assert parse_address("") == Address()
    assert parse_address("not an address").domain == ""
    assert str(Address("", "a@b.example")) == "a@b.example"
    assert str(Address("A", "a@b.example")) == "A <a@b.example>"


def test_clean_message_has_no_header_findings(eml, matcher):
    summary = analyze_headers(parse_email(eml()), matcher)
    assert summary.findings == []
    assert summary.sender.domain == "example.com"
    assert summary.to_dict()["subject"] == "hello"


def test_reply_to_and_return_path_mismatch(eml, matcher):
    raw = eml(headers={"Reply-To": "boss@example.net", "Return-Path": "<x@example.org>"})
    summary = analyze_headers(parse_email(raw), matcher)
    assert {"HDR-001", "HDR-002"} <= rules(summary)


def test_same_organization_subdomains_do_not_fire(eml, matcher):
    raw = eml(headers={"Reply-To": "help@support.example.com", "Return-Path": "<b@bounce.example.com>"})
    assert not {"HDR-001", "HDR-002"} & rules(analyze_headers(parse_email(raw), matcher))


def test_display_name_with_other_address(eml, matcher):
    raw = eml(sender='"security@paypal.com" <x@evil.example.net>')
    found = rules(analyze_headers(parse_email(raw), matcher))
    assert "HDR-003" in found
    assert "HDR-004" in found


def test_display_name_with_same_address_is_fine(eml, matcher):
    raw = eml(sender='"alice@example.com" <alice@example.com>')
    assert "HDR-003" not in rules(analyze_headers(parse_email(raw), matcher))


def test_brand_display_from_official_domain_is_fine(eml, matcher):
    raw = eml(sender="PayPal <service@paypal.com>")
    assert "HDR-004" not in rules(analyze_headers(parse_email(raw), matcher))


def test_lookalike_sender_domain(eml, matcher):
    raw = eml(sender="Bilgi <info@ziraatbnk.example.net>")
    assert "HDR-009" in rules(analyze_headers(parse_email(raw), matcher))


def test_message_id_mismatch_and_missing(eml, matcher):
    found = rules(analyze_headers(parse_email(eml(message_id="<1@mailer.example.org>")), matcher))
    assert "HDR-005" in found
    found = rules(analyze_headers(parse_email(eml(message_id=None)), matcher))
    assert "HDR-006" in found


def test_message_id_domain():
    assert message_id_domain("<abc@Mail.Example.com>") == "mail.example.com"
    assert message_id_domain("no-at-sign") == ""


def test_suspicious_mailer(eml, matcher):
    raw = eml(headers={"X-Mailer": "PHPMailer 5.2.0"})
    assert "HDR-007" in rules(analyze_headers(parse_email(raw), matcher))
    raw = eml(headers={"X-Mailer": "Microsoft Outlook 16.0"})
    assert "HDR-007" not in rules(analyze_headers(parse_email(raw), matcher))


def test_missing_from(matcher):
    raw = b"To: a@example.com\r\nSubject: x\r\n\r\nbody"
    assert rules(analyze_headers(parse_email(raw), matcher)) == {"HDR-008", "HDR-006"}


def test_multiple_from_headers(matcher):
    raw = b"From: a@example.com\r\nFrom: b@example.com\r\nMessage-ID: <1@example.com>\r\n\r\nbody"
    assert "HDR-010" in rules(analyze_headers(parse_email(raw), matcher))

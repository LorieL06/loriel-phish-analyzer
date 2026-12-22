from __future__ import annotations

import pytest

from phish_analyzer.domains import (
    defang_domain,
    defang_text,
    defang_url,
    is_internal_ip,
    is_obfuscated_ip,
    parse_ip,
    registrable_domain,
    same_organization,
    split_suffix,
    top_level_domain,
)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("www.example.com", "example.com"),
        ("a.b.garanti.com.tr", "garanti.com.tr"),
        ("turkiye.gov.tr", "turkiye.gov.tr"),
        ("Example.COM.", "example.com"),
        ("localhost", "localhost"),
        ("192.0.2.1", "192.0.2.1"),
        ("", ""),
        ("com.tr", "com.tr"),
    ],
)
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


def test_split_suffix_and_tld():
    assert split_suffix("mail.example.co.uk") == (["mail", "example"], ["co", "uk"])
    assert top_level_domain("x.example.zip") == "zip"
    assert top_level_domain("single") == ""


def test_same_organization():
    assert same_organization("mail.example.com", "example.com")
    assert not same_organization("example.com", "example.net")
    assert not same_organization("", "example.com")


def test_ip_helpers():
    assert parse_ip("[2001:db8::1]") is not None
    assert parse_ip("example.com") is None
    assert is_internal_ip(parse_ip("10.1.2.3"))
    assert is_internal_ip(parse_ip("224.0.0.1"))
    assert is_internal_ip(parse_ip("fe80::1"))
    assert not is_internal_ip(parse_ip("203.0.113.9"))


@pytest.mark.parametrize("host", ["3232235777", "0xc0a80001", "0300.0250.0.1", "192.168.1"])
def test_obfuscated_ip(host):
    assert is_obfuscated_ip(host)


def test_normal_hosts_are_not_obfuscated_ips():
    assert not is_obfuscated_ip("example.com")
    assert not is_obfuscated_ip("192.0.2.1")


def test_defang():
    assert defang_url("https://a.example.com/x.php?y=1.2") == "hxxps://a[.]example[.]com/x.php?y=1.2"
    assert defang_url("http://user@a.example.com") == "hxxp://user[@]a[.]example[.]com"
    assert defang_url("ftp://a.example.com") == "fxp://a[.]example[.]com"
    assert defang_url("example.com") == "example[.]com"
    assert defang_domain("a@b.example") == "a[@]b[.]example"


def test_defang_text():
    assert defang_text("PHPMailer (https://a.example.com/x)") == "PHPMailer (hxxps://a[.]example[.]com/x)"
    assert defang_text("no links here 1.2.3") == "no links here 1.2.3"

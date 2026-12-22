from __future__ import annotations

from phish_analyzer.html_scan import scan_html
from phish_analyzer.urls import (
    UrlInfo,
    analyze_url,
    collect_urls,
    display_host,
    extract_text_urls,
    host_of,
    mixed_script_label,
    normalize_url,
    to_ascii_host,
    to_unicode_host,
)


def rules_for(url, matcher, source="text", display=""):
    info = analyze_url(UrlInfo(url=url, source=source, display_text=display), matcher)
    return {finding.rule for finding in info.findings}


def test_extract_text_urls_strips_punctuation_and_refangs():
    text = "see https://a.example.com/x. and (www.b.example.net) or hxxps://c[.]example[.]org/y!"
    assert extract_text_urls(text) == [
        "https://a.example.com/x",
        "http://www.b.example.net",
        "https://c.example.org/y",
    ]


def test_extract_text_urls_dedupes():
    assert extract_text_urls("https://a.example.com https://a.example.com") == ["https://a.example.com"]


def test_normalize_url_length_cap():
    assert len(normalize_url("https://a.example.com/" + "x" * 5000)) == 2048


def test_host_helpers():
    assert host_of("https://User@Host.Example.com:8443/p") == "host.example.com"
    assert host_of("http://[::1") == ""
    assert to_ascii_host("p\u0430ypal.example.com").startswith("xn--")
    assert to_ascii_host("bad..\u0430") == "bad..\u0430"
    assert to_unicode_host("xn--pypal-4ve.example.com") == "p\u0430ypal.example.com"
    assert mixed_script_label("p\u0430ypal.example.com") == "p\u0430ypal"
    assert mixed_script_label("example.com") == ""
    assert display_host("Visit www.akbank.com/giris today") == "www.akbank.com"
    assert display_host("Click here") == ""


def test_clean_url_has_no_findings(matcher):
    assert rules_for("https://www.example.com/blog/post", matcher) == set()


def test_ip_literal_and_obfuscated(matcher):
    assert "URL-001" in rules_for("http://203.0.113.10/login", matcher)
    assert "URL-001" in rules_for("http://3405803786/", matcher)


def test_shortener_and_tld(matcher):
    assert "URL-002" in rules_for("https://bit.ly/abc", matcher)
    assert "URL-003" in rules_for("https://promo.example.zip/x", matcher)


def test_punycode_homograph(matcher):
    found = rules_for("https://xn--pypal-4ve.example.com/signin", matcher)
    assert {"URL-004", "URL-005", "URL-013", "URL-008"} <= found


def test_unicode_host_in_text_is_converted(matcher):
    info = analyze_url(UrlInfo(url="https://p\u0430ypal.example.com/", source="text"), matcher)
    assert info.host.startswith("xn--")
    assert "URL-005" in {item.rule for item in info.findings}


def test_lookalike_and_brand_in_subdomain(matcher):
    assert "URL-006" in rules_for("http://secure.akbannk.example.net/", matcher)
    assert "URL-007" in rules_for("http://garanti.com.tr.verify.example.net/", matcher)


def test_credential_words_skip_official_domains(matcher):
    assert "URL-008" in rules_for("https://files.example.net/hesap/guncelle", matcher)
    assert "URL-008" not in rules_for("https://www.akbank.com/giris", matcher)


def test_display_text_mismatch(matcher):
    found = rules_for(
        "http://evil.example.net/x", matcher, source="html-anchor", display="https://www.akbank.com"
    )
    assert "URL-009" in found
    same = rules_for("https://www.example.com/x", matcher, source="html-anchor", display="www.example.com")
    assert "URL-009" not in same
    assert "URL-009" in rules_for(
        "http://203.0.113.4/", matcher, source="html-anchor", display="www.example.com"
    )


def test_userinfo_trick(matcher):
    assert "URL-010" in rules_for("https://www.garantibbva.com.tr@login.example.net/", matcher)


def test_form_and_script_schemes(matcher):
    assert "URL-011" in rules_for("https://collect.example.net/post", matcher, source="html-form")
    assert rules_for("javascript:alert(1)", matcher) == {"URL-012"}
    assert rules_for("data:text/html;base64,AAAA", matcher) == {"URL-012"}


def test_invalid_url_is_tolerated(matcher):
    info = analyze_url(UrlInfo(url="http://[::1", source="text"), matcher)
    assert info.host == ""
    assert info.findings == []
    assert "url" in info.to_dict()


def test_collect_urls_from_html_and_text():
    html = scan_html(
        '<a href="https://a.example.com">A</a><a href="  ">empty</a>'
        '<form action="https://f.example.net/p"></form><form action=""></form>'
        "<p>also https://t.example.org/</p>"
    )
    items = collect_urls("text link https://x.example.com/ and https://a.example.com", html)
    sources = [(item.url, item.source) for item in items]
    assert ("https://a.example.com", "html-anchor") in sources
    assert ("https://f.example.net/p", "html-form") in sources
    assert ("https://t.example.org/", "html-text") in sources
    assert ("https://x.example.com/", "text") in sources


def test_collect_urls_limit():
    text = " ".join(f"https://h{i}.example.com/" for i in range(400))
    assert len(collect_urls(text, None)) == 300

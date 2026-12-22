from __future__ import annotations

from phish_analyzer.body import body_findings, match_keywords
from phish_analyzer.html_scan import scan_html


def test_turkish_keywords_with_suffixes():
    found = match_keywords(
        "ACİL: Hesabınızı doğrulayın, aksi halde hesabınız askıya alınacak. Fatura ektedir."
    )
    assert "urgency" in found
    assert "credential" in found
    assert "payment" in found


def test_english_keywords():
    found = match_keywords("URGENT: verify your account within 24 hours. Wire transfer details attached.")
    assert set(found) == {"urgency", "credential", "payment"}


def test_short_words_need_full_boundaries():
    assert "payment" not in match_keywords("the left side was deftly handled")
    assert "payment" in match_keywords("EFT ile gönderin")


def test_clean_text_has_no_findings():
    assert body_findings("Thanks for the meeting notes, see you Monday.", None) == []


def test_body_rules():
    html = scan_html(
        '<p>Merhaba</p><span style="display:none">gizli metin</span><script>x()</script>'
        '<iframe src="https://a.example.net"></iframe><meta http-equiv="refresh" content="1;url=https://b.example.net">'
    )
    rules = {item.rule for item in body_findings("a\u200bb\u200bc\u200bd", html)}
    assert {"BODY-004", "BODY-005", "BODY-006", "BODY-007", "BODY-008"} <= rules


def test_zero_width_inside_hidden_html_counts():
    html = scan_html('<div style="display:none">\u200b\u200b\u200b</div>')
    rules = {item.rule for item in body_findings("", html)}
    assert "BODY-004" in rules


def test_keyword_evidence_is_listed():
    findings = body_findings("Please send the invoice and IBAN today", None)
    assert findings[0].rule == "BODY-003"
    assert "invoice" in findings[0].evidence

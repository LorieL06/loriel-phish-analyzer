from __future__ import annotations

from phish_analyzer.html_scan import MAX_LINKS, scan_html


def test_links_forms_images_and_text():
    scan = scan_html(
        "<html><head><title>t</title><style>p{}</style></head><body>"
        '<a href="https://a.example.com/x">Click <b>here</b></a>'
        '<form action="https://b.example.net/post"><input name="p"></form>'
        '<img src="https://c.example.org/p.gif"><p>Visible &amp; text</p></body></html>'
    )
    assert scan.links == [("https://a.example.com/x", "Click here")]
    assert scan.form_actions == ["https://b.example.net/post"]
    assert scan.images == ["https://c.example.org/p.gif"]
    assert "Visible & text" in scan.visible_text
    assert "p{}" not in scan.visible_text


def test_hidden_text_styles():
    scan = scan_html(
        '<div style="display:none">one</div><span style="font-size:0px;">two</span>'
        '<p hidden>three</p><div style="visibility: hidden"><b>four</b></div>'
        '<div style="opacity:0">five</div><p style="font-size:0.9em">shown</p>'
    )
    assert scan.hidden_text == "one two three four five"
    assert scan.visible_text == "shown"


def test_scripts_iframes_and_refresh_are_counted():
    scan = scan_html(
        '<meta http-equiv="refresh" content="0;url=https://x.example.net">'
        "<script>alert(1)</script><iframe src='https://y.example.net'></iframe>"
    )
    assert scan.scripts == 1
    assert scan.iframes == 1
    assert scan.meta_refresh.startswith("0;url=")
    assert "alert" not in scan.visible_text


def test_unclosed_anchor_and_stray_end_tags():
    scan = scan_html('</div></span><a href="https://z.example.com">dangling')
    assert scan.links == [("https://z.example.com", "dangling")]


def test_link_limit():
    html = "".join(f'<a href="https://e.example.com/{i}">x</a>' for i in range(MAX_LINKS + 20))
    assert len(scan_html(html).links) == MAX_LINKS


def test_malformed_markup_does_not_raise():
    scan = scan_html("<<<a href=>>></a><!-- unterminated <![CDATA[ x")
    assert isinstance(scan.visible_text, str)

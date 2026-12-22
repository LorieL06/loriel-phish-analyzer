from __future__ import annotations

from phish_analyzer.received import build_chain, origin_ip, parse_received, parse_timestamp, received_findings

TOP = (
    "from mx1.example.org (mx1.example.org [198.51.100.10]) by inbox.example.org with LMTP id 1; "
    "Tue, 15 Dec 2026 10:00:10 +0300"
)
BOTTOM = (
    "from mail.example.net (unknown [203.0.113.45]) by mx1.example.org (Postfix) with ESMTPS id 2; "
    "Tue, 15 Dec 2026 10:00:05 +0300"
)


def test_parse_single_hop():
    hop = parse_received(BOTTOM)
    assert hop.from_host == "mail.example.net"
    assert hop.by_host == "mx1.example.org"
    assert hop.protocol == "ESMTPS"
    assert hop.ip == "203.0.113.45"
    assert hop.timestamp.isoformat() == "2026-12-15T10:00:05+03:00"


def test_parse_ipv6_and_bare_ipv4():
    assert (
        parse_received("from a ([IPv6:2001:db8::5]) by b; Tue, 15 Dec 2026 10:00:05 +0000").ip
        == "2001:db8::5"
    )
    assert parse_received("from a 192.0.2.7 by b").ip == "192.0.2.7"
    assert parse_received("from a [999.1.1.1] by b").ip == ""


def test_hop_without_date():
    hop = parse_received("from a by b with SMTP")
    assert hop.timestamp is None
    assert hop.to_dict()["timestamp"] is None


def test_chain_is_oldest_first_with_delays():
    hops = build_chain([TOP, BOTTOM])
    assert [hop.from_host for hop in hops] == ["mail.example.net", "mx1.example.org"]
    assert hops[0].delay_seconds is None
    assert hops[1].delay_seconds == 5
    assert origin_ip(hops) == "203.0.113.45"
    assert received_findings(hops) == []


def test_origin_ip_skips_internal():
    hops = build_chain(["from a (a [203.0.113.9]) by b; x", "from c (c [10.0.0.5]) by a; y"])
    assert origin_ip(hops) == "203.0.113.9"
    assert origin_ip(build_chain(["from c (c [10.0.0.5]) by a"])) == ""


def test_long_delay_and_backwards_clock():
    late = "from x by y; Tue, 15 Dec 2026 14:00:00 +0300"
    early = "from w by x; Tue, 15 Dec 2026 10:00:00 +0300"
    assert [item.rule for item in received_findings(build_chain([late, early]))] == ["RCV-001"]
    assert [item.rule for item in received_findings(build_chain([early, late]))] == ["RCV-002"]


def test_parse_timestamp_edge_cases():
    assert parse_timestamp("garbage") is None
    assert parse_timestamp("Tue, 15 Dec 2026 10:00:00 -0000").tzinfo is not None
    assert parse_timestamp("Tue, 15 Dec 2026 10:00:00").tzinfo is not None

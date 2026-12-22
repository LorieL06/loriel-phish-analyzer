from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime

from phish_analyzer.iocs import (
    Ioc,
    dedupe,
    stix_escape,
    stix_pattern,
    stix_timestamp,
    to_csv,
    to_json,
    to_stix_bundle,
)

STIX_ID = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
STIX_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

SAMPLE = [
    Ioc("url", "http://evil.example.net/a'b", "link", True),
    Ioc("domain-name", "evil.example.net", "URL host", True),
    Ioc("ipv4-addr", "203.0.113.7", "hop", True),
    Ioc("ipv6-addr", "2001:db8::1", "hop", True),
    Ioc("email-addr", "x@evil.example.net", "From", True),
    Ioc("sha256", "a" * 64, "attachment", True),
    Ioc("sha1", "b" * 40, "attachment", True),
    Ioc("md5", "c" * 32, "attachment", True),
    Ioc("domain-name", "www.example.com", "URL host", False),
]


def test_defanged_values():
    assert SAMPLE[0].defanged == "hxxp://evil[.]example[.]net/a'b"
    assert SAMPLE[4].defanged == "x[@]evil[.]example[.]net"
    assert SAMPLE[5].defanged == "a" * 64


def test_dedupe_merges_flags():
    merged = dedupe(
        [Ioc("domain-name", "A.example.com", "x"), Ioc("domain-name", "a.example.com", "y", True)]
    )
    assert len(merged) == 1
    assert merged[0].flagged
    assert dedupe([Ioc("url", "http://a/X", "x"), Ioc("url", "http://a/x", "x")]) != []


def test_csv_export_is_defanged_and_formula_safe():
    rows = list(csv.reader(io.StringIO(to_csv([*SAMPLE, Ioc("domain-name", "=cmd.example", "-x")]))))
    assert rows[0] == ["type", "value_defanged", "flagged", "context"]
    assert rows[1][1] == "hxxp://evil[.]example[.]net/a'b"
    assert rows[-1][1].startswith("'=")
    assert rows[-1][3] == "'-x"


def test_json_export():
    data = json.loads(to_json(SAMPLE))
    assert data[1] == {
        "type": "domain-name",
        "value": "evil[.]example[.]net",
        "context": "URL host",
        "flagged": True,
    }


def test_stix_helpers():
    assert stix_escape("a'b\\c") == "a\\'b\\\\c"
    assert stix_pattern(SAMPLE[0]) == "[url:value = 'http://evil.example.net/a\\'b']"
    assert stix_pattern(SAMPLE[5]) == f"[file:hashes.'SHA-256' = '{'a' * 64}']"
    assert stix_pattern(SAMPLE[7]) == f"[file:hashes.MD5 = '{'c' * 32}']"
    assert stix_timestamp(datetime(2026, 12, 22, 9, 30, 1, 123456, tzinfo=UTC)) == "2026-12-22T09:30:01.123Z"


def test_stix_bundle_structure():
    bundle = to_stix_bundle(SAMPLE, "likely_phishing", "sample.eml", now=datetime(2026, 12, 22, tzinfo=UTC))
    assert bundle["type"] == "bundle"
    assert STIX_ID.match(bundle["id"])
    assert "spec_version" not in bundle
    kinds = [item["type"] for item in bundle["objects"]]
    assert kinds.count("identity") == 1
    assert kinds.count("indicator") == 8
    assert kinds.count("report") == 1
    identity = bundle["objects"][0]
    ids = {item["id"] for item in bundle["objects"]}
    for item in bundle["objects"]:
        assert STIX_ID.match(item["id"])
        assert item["id"].startswith(item["type"] + "--")
        assert item["spec_version"] == "2.1"
        assert STIX_TIME.match(item["created"])
        assert STIX_TIME.match(item["modified"])
        if item["type"] == "indicator":
            assert item["pattern_type"] == "stix"
            assert item["indicator_types"] == ["malicious-activity"]
            assert item["created_by_ref"] == identity["id"]
            assert item["pattern"].startswith("[") and item["pattern"].endswith("]")
            assert STIX_TIME.match(item["valid_from"])
    report = bundle["objects"][-1]
    assert report["object_refs"]
    assert set(report["object_refs"]) <= ids
    json.dumps(bundle)


def test_stix_bundle_ids_are_stable_for_indicators():
    first = to_stix_bundle(SAMPLE[:1], "suspicious", "a")
    second = to_stix_bundle(SAMPLE[:1], "suspicious", "a")
    assert first["objects"][1]["id"] == second["objects"][1]["id"]
    assert first["objects"][1]["indicator_types"] == ["anomalous-activity"]


def test_stix_bundle_without_flagged_iocs_has_no_report():
    bundle = to_stix_bundle([SAMPLE[-1]], "clean", "newsletter.eml")
    assert [item["type"] for item in bundle["objects"]] == ["identity"]
    everything = to_stix_bundle([SAMPLE[-1]], "clean", "newsletter.eml", only_flagged=False)
    assert [item["type"] for item in everything["objects"]] == ["identity", "indicator", "report"]

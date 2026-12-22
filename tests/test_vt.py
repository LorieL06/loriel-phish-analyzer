from __future__ import annotations

import io
import json
import urllib.error

from phish_analyzer.vt import FILE_ENDPOINT, VtClient

SHA = "a" * 64


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_returning(payload, calls=None):
    def opener(request, timeout):
        if calls is not None:
            calls.append((request.full_url, request.get_header("X-apikey"), timeout))
        return FakeResponse(json.dumps(payload).encode())

    return opener


def opener_raising(error):
    def opener(request, timeout):
        raise error

    return opener


def test_found_result_and_request_shape():
    calls = []
    payload = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 0}}}
    }
    client = VtClient("k3y", opener=opener_returning(payload, calls))
    result = client.lookup(SHA.upper())
    assert result.status == "found"
    assert result.malicious == 7
    assert result.suspicious == 1
    assert calls == [(FILE_ENDPOINT + SHA, "k3y", 10.0)]
    assert result.to_dict()["status"] == "found"


def test_not_found_and_http_errors():
    not_found = urllib.error.HTTPError(FILE_ENDPOINT, 404, "nf", {}, None)
    assert VtClient("k", opener=opener_raising(not_found)).lookup(SHA).status == "not_found"
    limited = urllib.error.HTTPError(FILE_ENDPOINT, 429, "slow", {}, None)
    result = VtClient("k", opener=opener_raising(limited)).lookup(SHA)
    assert (result.status, result.message) == ("error", "HTTP 429")


def test_network_error_and_bad_json():
    result = VtClient("k", opener=opener_raising(urllib.error.URLError("down"))).lookup(SHA)
    assert result.status == "error"

    def bad_json(request, timeout):
        return FakeResponse(b"not json")

    assert VtClient("k", opener=bad_json).lookup(SHA).status == "error"


def test_unexpected_payload_shape():
    result = VtClient(
        "k", opener=opener_returning({"data": {"attributes": {"last_analysis_stats": []}}})
    ).lookup(SHA)
    assert result.status == "found"
    assert result.malicious == 0


def test_invalid_hash_never_calls_out():
    calls = []
    client = VtClient("k", opener=opener_returning({}, calls))
    assert client.lookup("../../etc").status == "error"
    assert calls == []


def test_lookup_limit():
    client = VtClient("k", opener=opener_returning({}), limit=1)
    assert client.lookup(SHA).status == "found"
    assert client.lookup(SHA).status == "skipped"

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from phish_analyzer import __version__
from phish_analyzer.cli import expand_inputs, main, read_hash_list


def test_text_output_for_folder(samples, capsys):
    assert main(["analyze", str(samples)]) == 0
    out = capsys.readouterr().out
    assert out.count("verdict :") == 5


def test_json_single_and_many(samples, capsys):
    main(["analyze", str(samples / "bec_reply_to.eml"), "-f", "json"])
    single = json.loads(capsys.readouterr().out)
    assert single["verdict"] == "likely_phishing"
    main(["analyze", str(samples / "bec_reply_to.eml"), str(samples / "benign_newsletter.eml"), "-f", "json"])
    assert len(json.loads(capsys.readouterr().out)) == 2


def test_markdown_to_file_and_exports(samples, tmp_path):
    out = tmp_path / "triage.md"
    csv_path = tmp_path / "iocs.csv"
    json_path = tmp_path / "iocs.json"
    stix_path = tmp_path / "bundle.json"
    code = main(
        [
            "analyze",
            str(samples / "idn_homograph.eml"),
            str(samples / "benign_newsletter.eml"),
            "-f",
            "markdown",
            "-o",
            str(out),
            "--iocs-csv",
            str(csv_path),
            "--iocs-json",
            str(json_path),
            "--stix",
            str(stix_path),
        ]
    )
    assert code == 0
    assert out.read_text(encoding="utf-8").count("# Phishing triage:") == 2
    assert csv_path.read_text(encoding="utf-8").startswith("type,value_defanged")
    assert json.loads(json_path.read_text(encoding="utf-8"))
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    assert bundle["type"] == "bundle"
    assert any(item["type"] == "indicator" for item in bundle["objects"])
    report = next(item for item in bundle["objects"] if item["type"] == "report")
    assert report["name"] == "Phishing triage: 2 messages"


def test_fail_on_threshold(samples):
    assert main(["analyze", str(samples / "bec_reply_to.eml"), "--fail-on", "suspicious"]) == 1
    assert main(["analyze", str(samples / "benign_newsletter.eml"), "--fail-on", "suspicious"]) == 0
    assert main(["analyze", str(samples / "bec_reply_to.eml"), "--fail-on", "likely_phishing"]) == 1


def test_missing_file_and_empty_folder(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "nope.eml")]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["analyze", str(tmp_path)]) == 2


def test_partial_failure_still_reports(samples, tmp_path, capsys):
    code = main(["analyze", str(samples / "bec_reply_to.eml"), str(tmp_path / "missing.eml")])
    assert code == 2
    assert "verdict :" in capsys.readouterr().out


def test_oversized_file_is_refused(tmp_path, capsys):
    big = tmp_path / "big.eml"
    big.write_bytes(b"From: a@example.com\r\n\r\n" + b"x" * 2_000_000)
    assert main(["analyze", str(big), "--max-size-mb", "1"]) == 2
    assert "limit" in capsys.readouterr().err


def test_stdin_input(monkeypatch, capsys, eml):
    class FakeStdin:
        def __init__(self, data):
            import io

            self.buffer = io.BytesIO(data)

    monkeypatch.setattr(sys, "stdin", FakeStdin(eml()))
    assert main(["analyze", "-"]) == 0
    assert "<stdin>" in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", FakeStdin(b"x" * 3000))
    assert main(["analyze", "-", "--max-size-mb", "0.001"]) == 2


def test_custom_brands_and_hash_list(tmp_path, capsys, eml):
    brands = tmp_path / "brands.json"
    brands.write_text(json.dumps({"brands": [{"name": "Contoso", "domains": ["contoso.example"]}]}))
    hashes = tmp_path / "bad.txt"
    from phish_analyzer.attachments import file_hashes

    sha256 = file_hashes(b"payload bytes")[0]
    hashes.write_text(f"# local list\n\n{sha256.upper()}  sample\n", encoding="utf-8")
    message = tmp_path / "m.eml"
    message.write_bytes(
        eml(
            text="see https://contos0.example.net/",
            attachments=[("a.bin", b"payload bytes", "application/octet-stream")],
        )
    )
    main(["analyze", str(message), "--brands", str(brands), "--hash-list", str(hashes), "-f", "json"])
    rules = {item["rule"] for item in json.loads(capsys.readouterr().out)["findings"]}
    assert {"URL-006", "ATT-010"} <= rules


def test_read_hash_list(tmp_path):
    path = tmp_path / "h.txt"
    path.write_text("# c\nABC def\n\nfff\n")
    assert read_hash_list(path) == frozenset({"abc", "fff"})


def test_expand_inputs(samples):
    files = expand_inputs([str(samples), "-"])
    assert files[-1] == "-"
    assert len(files) == 6


def test_vt_flag_without_key_warns(samples, monkeypatch, capsys):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    assert main(["analyze", str(samples / "fake_invoice_double_ext.eml"), "--vt"]) == 0
    assert "VT_API_KEY" in capsys.readouterr().err


def test_vt_flag_with_key_uses_mocked_client(samples, monkeypatch, capsys):
    import urllib.error

    from phish_analyzer import cli
    from phish_analyzer.vt import VtClient

    seen = []

    def not_found(request, timeout):
        seen.append(request.get_header("X-apikey"))
        raise urllib.error.HTTPError(request.full_url, 404, "nf", {}, None)

    monkeypatch.setenv("VT_API_KEY", "dummy-key")
    monkeypatch.setattr(cli, "VtClient", lambda key: VtClient(key, opener=not_found))
    assert main(["analyze", str(samples / "fake_invoice_double_ext.eml"), "--vt", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["attachments"][0]["virustotal"]["status"] == "not_found"
    assert seen == ["dummy-key", "dummy-key"]


def test_brands_and_defang_commands(capsys):
    assert main(["brands"]) == 0
    assert "Akbank" in capsys.readouterr().out
    assert main(["defang", "https://evil.example.net/x"]) == 0
    assert capsys.readouterr().out.strip() == "hxxps://evil[.]example[.]net/x"


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_module_entry_point(samples):
    completed = subprocess.run(
        [sys.executable, "-m", "phish_analyzer", "analyze", str(samples / "benign_newsletter.eml")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "clean" in completed.stdout


def test_runpy_main(monkeypatch, samples):
    import runpy

    monkeypatch.setattr(sys, "argv", ["phish-analyzer", "defang", "a.example.com"])
    with pytest.raises(SystemExit) as stop:
        runpy.run_module("phish_analyzer", run_name="__main__")
    assert stop.value.code == 0

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .analyzer import AnalysisResult, analyze_bytes
from .brands import BrandMatcher, load_brands
from .domains import defang_url
from .iocs import dedupe, to_csv, to_json, to_stix_bundle
from .parser import EmailTooLargeError, read_email_file
from .report import render_markdown, render_text
from .scoring import VERDICT_ORDER, at_least
from .vt import API_KEY_ENV, VtClient

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phish-analyzer",
        description="Offline triage for suspicious emails (.eml).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    analyze = commands.add_parser("analyze", help="analyze one or more .eml files or folders")
    analyze.add_argument("inputs", nargs="+", help=".eml file, folder of .eml files, or - for stdin")
    analyze.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")
    analyze.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    analyze.add_argument("--iocs-csv", type=Path, help="export IOCs as CSV")
    analyze.add_argument("--iocs-json", type=Path, help="export IOCs as JSON")
    analyze.add_argument("--stix", type=Path, help="export flagged IOCs as a STIX 2.1 bundle")
    analyze.add_argument("--brands", type=Path, help="JSON file with protected brands and domains")
    analyze.add_argument("--hash-list", type=Path, help="local file of known bad hashes, one per line")
    analyze.add_argument(
        "--vt", action="store_true", help=f"look up attachment hashes on VirusTotal ({API_KEY_ENV})"
    )
    analyze.add_argument("--max-size-mb", type=float, default=20.0, help="refuse messages larger than this")
    analyze.add_argument(
        "--fail-on",
        choices=("never", *VERDICT_ORDER[1:]),
        default="never",
        help="exit with code 1 when a message reaches this verdict",
    )

    brands = commands.add_parser("brands", help="list protected brands")
    brands.add_argument("--brands", type=Path, help="JSON file with protected brands and domains")

    defang = commands.add_parser("defang", help="defang URLs or domains for safe sharing")
    defang.add_argument("values", nargs="+")
    return parser


def expand_inputs(values: list[str]) -> list[str]:
    expanded: list[str] = []
    for value in values:
        path = Path(value)
        if value != "-" and path.is_dir():
            expanded.extend(str(item) for item in sorted(path.glob("*.eml")))
        else:
            expanded.append(value)
    return expanded


def read_hash_list(path: Path) -> frozenset[str]:
    hashes = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.strip().lower()
        if value and not value.startswith("#"):
            hashes.add(value.split()[0])
    return frozenset(hashes)


def _read_input(value: str, max_bytes: int) -> bytes:
    if value == "-":
        raw = sys.stdin.buffer.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise EmailTooLargeError(f"stdin is larger than the {max_bytes} byte limit")
        return raw
    return read_email_file(Path(value), max_bytes)


def _write(text: str, target: Path | None) -> None:
    if target is None:
        sys.stdout.write(text)
    else:
        target.write_text(text, encoding="utf-8")


def _render(results: list[AnalysisResult], fmt: str) -> str:
    if fmt == "json":
        payload = [item.to_dict() for item in results]
        return json.dumps(payload[0] if len(payload) == 1 else payload, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return "\n---\n\n".join(render_markdown(item) for item in results)
    return "\n".join(render_text(item) for item in results)


def run_analyze(args: argparse.Namespace) -> int:
    matcher = BrandMatcher(load_brands(args.brands)) if args.brands else None
    known_bad = read_hash_list(args.hash_list) if args.hash_list else frozenset()
    vt_client = None
    if args.vt:
        key = os.environ.get(API_KEY_ENV, "").strip()
        if key:
            vt_client = VtClient(key)
        else:
            print(f"warning: --vt given but {API_KEY_ENV} is not set, skipping lookups", file=sys.stderr)
    max_bytes = int(args.max_size_mb * 1024 * 1024)
    inputs = expand_inputs(args.inputs)
    if not inputs:
        print("error: no .eml files found", file=sys.stderr)
        return EXIT_ERROR
    results: list[AnalysisResult] = []
    failed = False
    for value in inputs:
        try:
            raw = _read_input(value, max_bytes)
        except (OSError, EmailTooLargeError) as error:
            print(f"error: {value}: {error}", file=sys.stderr)
            failed = True
            continue
        name = "<stdin>" if value == "-" else Path(value).name
        results.append(analyze_bytes(raw, name, matcher, known_bad, vt_client, max_bytes))
    if not results:
        return EXIT_ERROR
    _write(_render(results, args.format), args.output)
    iocs = dedupe([ioc for item in results for ioc in item.iocs])
    if args.iocs_csv:
        args.iocs_csv.write_text(to_csv(iocs), encoding="utf-8")
    if args.iocs_json:
        args.iocs_json.write_text(to_json(iocs) + "\n", encoding="utf-8")
    if args.stix:
        worst = max((item.verdict for item in results), key=VERDICT_ORDER.index)
        title = results[0].source if len(results) == 1 else f"{len(results)} messages"
        bundle = to_stix_bundle(iocs, worst, title)
        args.stix.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if failed:
        return EXIT_ERROR
    if args.fail_on != "never" and any(at_least(item.verdict, args.fail_on) for item in results):
        return EXIT_THRESHOLD
    return EXIT_OK


def run_brands(args: argparse.Namespace) -> int:
    for brand in load_brands(args.brands):
        print(f"{brand.name:<16} domains: {', '.join(brand.domains)}  keywords: {', '.join(brand.keywords)}")
    return EXIT_OK


def run_defang(args: argparse.Namespace) -> int:
    for value in args.values:
        print(defang_url(value.strip()))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {"analyze": run_analyze, "brands": run_brands, "defang": run_defang}
    return handlers[args.command](args)

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .brands import BrandMatcher, decode_label
from .domains import (
    SHORTENERS,
    SUSPICIOUS_TLDS,
    defang_url,
    is_obfuscated_ip,
    normalize_host,
    parse_ip,
    registrable_domain,
    top_level_domain,
)
from .html_scan import HtmlScan
from .models import Finding

MAX_URLS = 300
MAX_URL_LENGTH = 2048

CREDENTIAL_PATH_WORDS = (
    "login",
    "signin",
    "sign-in",
    "logon",
    "verify",
    "verification",
    "account",
    "password",
    "passwd",
    "webscr",
    "secure",
    "update",
    "wallet",
    "unlock",
    "giris",
    "dogrula",
    "sifre",
    "hesap",
    "guncelle",
    "onay",
)

_TEXT_URL = re.compile(
    r"(?:\b(?:https?|hxxps?|ftp)://|\bwww\.)(?:\[\.\]|\[:\]|[^\s<>\"'`{}|\\^\[\]])+", re.IGNORECASE
)
_HOST_IN_TEXT = re.compile(r"(?:[a-z]+://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.IGNORECASE)
_TRAILING = ".,;:!?)]'\">"
_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN")


@dataclass
class UrlInfo:
    url: str
    source: str
    display_text: str = ""
    host: str = ""
    unicode_host: str = ""
    findings: list[Finding] = field(default_factory=list)

    @property
    def defanged(self) -> str:
        return defang_url(self.url)

    def to_dict(self) -> dict:
        return {
            "url": self.defanged,
            "source": self.source,
            "host": self.host,
            "unicode_host": self.unicode_host,
            "display_text": self.display_text,
            "rules": [finding.rule for finding in self.findings],
        }


def normalize_url(raw: str) -> str:
    url = raw.strip().rstrip(_TRAILING)[:MAX_URL_LENGTH]
    url = re.sub(r"^hxxp", "http", url, flags=re.IGNORECASE)
    url = url.replace("[.]", ".").replace("[:]", ":")
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def extract_text_urls(text: str) -> list[str]:
    found: list[str] = []
    for match in _TEXT_URL.finditer(text):
        url = normalize_url(match.group(0))
        if url not in found:
            found.append(url)
        if len(found) >= MAX_URLS:
            break
    return found


def host_of(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return normalize_host(host)


def to_ascii_host(host: str) -> str:
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def to_unicode_host(host: str) -> str:
    return ".".join(decode_label(label) for label in host.split("."))


def mixed_script_label(host: str) -> str:
    for label in host.split("."):
        scripts = set()
        for char in label:
            if char.isalpha():
                name = unicodedata.name(char, "")
                scripts.update(script for script in _SCRIPTS if name.startswith(script))
        if len(scripts) > 1:
            return label
    return ""


def display_host(text: str) -> str:
    match = _HOST_IN_TEXT.search(text.strip())
    return normalize_host(match.group(1)) if match else ""


def collect_urls(text_body: str, html: HtmlScan | None) -> list[UrlInfo]:
    items: list[UrlInfo] = []
    seen: set[tuple[str, str]] = set()

    def add(url: str, source: str, display: str = "") -> None:
        key = (url, display)
        if key in seen or len(items) >= MAX_URLS:
            return
        seen.add(key)
        items.append(UrlInfo(url=url, source=source, display_text=display[:200]))

    if html:
        for href, text in html.links:
            if href.strip():
                add(normalize_url(href), "html-anchor", text)
        for action in html.form_actions:
            if action.strip():
                add(normalize_url(action), "html-form")
        for url in extract_text_urls(html.visible_text + " " + html.hidden_text):
            add(url, "html-text")
    for url in extract_text_urls(text_body):
        add(url, "text")
    return items


def analyze_url(info: UrlInfo, matcher: BrandMatcher) -> UrlInfo:
    lowered = info.url.lower()
    shown = info.defanged
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        info.findings.append(Finding("URL-012", "url", 20, "Link uses a script or data scheme", shown[:120]))
        return info
    if info.source == "html-form":
        info.findings.append(Finding("URL-011", "url", 15, "HTML form inside the email", shown, info.url))
    raw_host = host_of(info.url)
    info.host = to_ascii_host(raw_host)
    info.unicode_host = to_unicode_host(info.host)
    if not info.host:
        return info
    try:
        has_userinfo = urlsplit(info.url).username is not None
    except ValueError:
        has_userinfo = False
    if has_userinfo:
        info.findings.append(
            Finding("URL-010", "url", 15, "URL hides the real host behind user info", shown, info.url)
        )
    if parse_ip(info.host) or is_obfuscated_ip(info.host):
        info.findings.append(Finding("URL-001", "url", 15, "URL points to a raw IP address", shown, info.url))
        return _display_check(info)
    if registrable_domain(info.host) in SHORTENERS:
        info.findings.append(
            Finding("URL-002", "url", 10, "URL shortener hides the destination", shown, info.url)
        )
    if top_level_domain(info.host) in SUSPICIOUS_TLDS:
        tld = top_level_domain(info.host)
        info.findings.append(Finding("URL-003", "url", 8, f"Often abused TLD .{tld}", shown, info.url))
    if "xn--" in info.host:
        info.findings.append(
            Finding(
                "URL-004", "url", 15, "Punycode (IDN) domain", f"{shown} -> {info.unicode_host}", info.url
            )
        )
    label = mixed_script_label(info.unicode_host)
    if label:
        info.findings.append(Finding("URL-013", "url", 15, "Domain label mixes alphabets", label, info.url))
    hit = matcher.match_host(info.host)
    if hit:
        rule, points = {"homograph": ("URL-005", 35), "lookalike": ("URL-006", 30)}.get(
            hit.kind, ("URL-007", 25)
        )
        info.findings.append(
            Finding(
                rule,
                "url",
                points,
                f"Domain imitates {hit.brand.name} ({hit.kind})",
                f"{shown} label={hit.label}",
                info.url,
            )
        )
    path = _path_and_query(info.url)
    words = [word for word in CREDENTIAL_PATH_WORDS if word in path]
    if words and not matcher.official_brand(info.host):
        info.findings.append(
            Finding(
                "URL-008", "url", 8, "Credential themed words in URL path", ", ".join(words[:4]), info.url
            )
        )
    return _display_check(info)


def _path_and_query(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    return unquote(f"{parts.path}?{parts.query}").lower()


def _display_check(info: UrlInfo) -> UrlInfo:
    if info.source != "html-anchor" or not info.display_text:
        return info
    shown_host = to_ascii_host(display_host(info.display_text))
    if shown_host and registrable_domain(shown_host) != registrable_domain(info.host):
        info.findings.append(
            Finding(
                "URL-009",
                "url",
                25,
                "Link text shows a different domain than the real target",
                f"text={shown_host.replace('.', '[.]')} href={info.defanged}",
                info.url,
            )
        )
    return info

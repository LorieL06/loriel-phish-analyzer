from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from .domains import is_internal_ip, parse_ip
from .models import Finding

LONG_DELAY_SECONDS = 3600
CLOCK_SKEW_SECONDS = 300
MAX_HOPS = 50

_FROM = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_WITH = re.compile(r"\bwith\s+([^\s;()]+)", re.IGNORECASE)
_BRACKET_IP = re.compile(r"\[(?:ipv6:)?([0-9a-f:.]+)\]", re.IGNORECASE)
_BARE_IPV4 = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")


@dataclass
class Hop:
    index: int
    from_host: str
    by_host: str
    protocol: str
    ip: str
    timestamp: datetime | None
    delay_seconds: float | None = None

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "from": self.from_host,
            "by": self.by_host,
            "with": self.protocol,
            "ip": self.ip,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "delay_seconds": self.delay_seconds,
        }


def parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _first_ip(text: str) -> str:
    for candidate in _BRACKET_IP.findall(text) + _BARE_IPV4.findall(text):
        if parse_ip(candidate):
            return candidate
    return ""


def parse_received(value: str, index: int = 0) -> Hop:
    body, separator, date_part = value.rpartition(";")
    if not separator:
        body, date_part = value, ""
    from_clause = body
    by_match = _BY.search(body)
    if by_match:
        from_clause = body[: by_match.start()]
    from_match = _FROM.search(from_clause)
    with_match = _WITH.search(body)
    return Hop(
        index=index,
        from_host=from_match.group(1) if from_match else "",
        by_host=by_match.group(1) if by_match else "",
        protocol=with_match.group(1) if with_match else "",
        ip=_first_ip(from_clause),
        timestamp=parse_timestamp(date_part) if date_part else None,
    )


def build_chain(values: list[str]) -> list[Hop]:
    hops = [parse_received(value, position) for position, value in enumerate(reversed(values[:MAX_HOPS]), 1)]
    previous: datetime | None = None
    for hop in hops:
        if hop.timestamp and previous:
            hop.delay_seconds = (hop.timestamp - previous).total_seconds()
        if hop.timestamp:
            previous = hop.timestamp
    return hops


def origin_ip(hops: list[Hop]) -> str:
    for hop in hops:
        ip = parse_ip(hop.ip) if hop.ip else None
        if ip and not is_internal_ip(ip):
            return hop.ip
    return ""


def received_findings(hops: list[Hop]) -> list[Finding]:
    findings: list[Finding] = []
    for hop in hops:
        if hop.delay_seconds is None:
            continue
        if hop.delay_seconds > LONG_DELAY_SECONDS:
            findings.append(
                Finding(
                    "RCV-001",
                    "received",
                    3,
                    "Long delay between relay hops",
                    f"hop {hop.index}: {int(hop.delay_seconds)}s",
                )
            )
        elif hop.delay_seconds < -CLOCK_SKEW_SECONDS:
            findings.append(
                Finding(
                    "RCV-002",
                    "received",
                    5,
                    "Received timestamps go backwards",
                    f"hop {hop.index}: {int(hop.delay_seconds)}s",
                )
            )
    return findings

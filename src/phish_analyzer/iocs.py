from __future__ import annotations

import csv
import io
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from .domains import defang_domain, defang_url

STIX_NAMESPACE = uuid.UUID("6f1d3f1e-2b7c-4f0a-9a43-6c0f0b5e8d21")
TOOL_NAME = "loriel-phish-analyzer"

STIX_PATTERNS = {
    "domain-name": "[domain-name:value = '{}']",
    "url": "[url:value = '{}']",
    "ipv4-addr": "[ipv4-addr:value = '{}']",
    "ipv6-addr": "[ipv6-addr:value = '{}']",
    "email-addr": "[email-addr:value = '{}']",
    "sha256": "[file:hashes.'SHA-256' = '{}']",
    "sha1": "[file:hashes.'SHA-1' = '{}']",
    "md5": "[file:hashes.MD5 = '{}']",
}


@dataclass(frozen=True)
class Ioc:
    kind: str
    value: str
    context: str
    flagged: bool = False

    @property
    def defanged(self) -> str:
        if self.kind == "url":
            return defang_url(self.value)
        if self.kind in {"domain-name", "ipv4-addr", "ipv6-addr", "email-addr"}:
            return defang_domain(self.value)
        return self.value

    def to_dict(self) -> dict:
        return {
            "type": self.kind,
            "value": self.defanged,
            "context": self.context,
            "flagged": self.flagged,
        }


def dedupe(iocs: list[Ioc]) -> list[Ioc]:
    merged: dict[tuple[str, str], Ioc] = {}
    for ioc in iocs:
        key = (ioc.kind, ioc.value.lower() if ioc.kind != "url" else ioc.value)
        current = merged.get(key)
        if current is None:
            merged[key] = ioc
        elif ioc.flagged and not current.flagged:
            merged[key] = Ioc(current.kind, current.value, current.context, True)
    return list(merged.values())


def to_csv(iocs: list[Ioc]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value_defanged", "flagged", "context"])
    for ioc in iocs:
        writer.writerow(
            [ioc.kind, _csv_safe(ioc.defanged), "yes" if ioc.flagged else "no", _csv_safe(ioc.context)]
        )
    return buffer.getvalue()


def _csv_safe(value: str) -> str:
    if value[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + value
    return value


def to_json(iocs: list[Ioc]) -> str:
    return json.dumps([ioc.to_dict() for ioc in iocs], indent=2, ensure_ascii=False)


def stix_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def stix_pattern(ioc: Ioc) -> str:
    return STIX_PATTERNS[ioc.kind].format(stix_escape(ioc.value))


def to_stix_bundle(
    iocs: list[Ioc],
    verdict: str,
    title: str,
    now: datetime | None = None,
    only_flagged: bool = True,
) -> dict:
    moment = stix_timestamp(now or datetime.now(UTC))
    identity_id = f"identity--{uuid.uuid5(STIX_NAMESPACE, TOOL_NAME)}"
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": moment,
        "modified": moment,
        "name": TOOL_NAME,
        "identity_class": "system",
    }
    indicator_type = "malicious-activity" if verdict == "likely_phishing" else "anomalous-activity"
    indicators = []
    for ioc in iocs:
        if ioc.kind not in STIX_PATTERNS or (only_flagged and not ioc.flagged):
            continue
        indicators.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(STIX_NAMESPACE, f'{ioc.kind}:{ioc.value}')}",
                "created": moment,
                "modified": moment,
                "created_by_ref": identity_id,
                "name": f"{ioc.kind} {ioc.defanged}",
                "description": ioc.context,
                "indicator_types": [indicator_type],
                "pattern": stix_pattern(ioc),
                "pattern_type": "stix",
                "valid_from": moment,
                "labels": ["phishing"],
            }
        )
    objects: list[dict] = [identity, *indicators]
    if indicators:
        objects.append(
            {
                "type": "report",
                "spec_version": "2.1",
                "id": f"report--{uuid.uuid4()}",
                "created": moment,
                "modified": moment,
                "created_by_ref": identity_id,
                "name": f"Phishing triage: {title}",
                "description": f"Verdict: {verdict}",
                "report_types": ["threat-report"],
                "published": moment,
                "object_refs": [item["id"] for item in indicators],
            }
        )
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}

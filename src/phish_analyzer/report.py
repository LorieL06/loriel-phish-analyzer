from __future__ import annotations

from .analyzer import AnalysisResult
from .domains import defang_domain
from .models import Finding

RECOMMENDATIONS = {
    "likely_phishing": (
        "Block the flagged sender, domains and URLs on the mail gateway and proxy.",
        "Search the mailbox estate for the same sender, subject or URLs and purge copies.",
        "Check proxy and EDR logs for clicks or attachment runs, reset credentials of anyone who interacted.",
        "Reply to the reporter and close as true positive after containment.",
    ),
    "suspicious": (
        "Hold the message and verify the sender through a known channel before any action.",
        "Detonate attachments or URLs in a sandbox if policy allows.",
        "Escalate to L2 if the sender cannot be verified.",
    ),
    "clean": (
        "No strong phishing signals. Release the message or close as false positive.",
        "Keep the IOC list in the ticket for reference.",
    ),
}


def md_cell(value: object, limit: int = 160, code: bool = False) -> str:
    text = " ".join(str(value).split())
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    if not code:
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|").replace("`", "'") or "-"


def rule_list(findings: list[Finding]) -> str:
    return ", ".join(finding.rule for finding in findings) or "-"


def render_markdown(result: AnalysisResult) -> str:
    headers = result.headers
    lines = [
        f"# Phishing triage: {md_cell(result.source)}",
        "",
        f"**Verdict:** {result.verdict_label.upper()}  ",
        f"**Risk score:** {result.score}/100",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Subject | {md_cell(headers.subject)} |",
        f"| From | {md_cell(defang_domain(str(headers.sender)))} |",
        f"| Reply-To | {md_cell(defang_domain(str(headers.reply_to)))} |",
        f"| Return-Path | {md_cell(defang_domain(headers.return_path.address))} |",
        f"| To | {md_cell(defang_domain(headers.to))} |",
        f"| Date | {md_cell(headers.date)} |",
        f"| Message-ID | {md_cell(defang_domain(headers.message_id))} |",
        "",
        "## Contributing factors",
        "",
    ]
    if result.counted:
        lines += ["| Points | Rule | Finding | Evidence |", "| ---: | --- | --- | --- |"]
        lines += [
            f"| {item.points} | {item.rule} | {md_cell(item.summary)} | {md_cell(item.evidence)} |"
            for item in result.counted
        ]
    else:
        lines.append("No rule fired.")
    auth = result.auth
    lines += [
        "",
        "## Authentication",
        "",
        f"- SPF: `{auth.spf}` {defang_domain(auth.spf_domain)}".rstrip(),
        f"- DKIM: `{auth.dkim}` {defang_domain(auth.dkim_domain)}".rstrip(),
        f"- DMARC: `{auth.dmarc}` {defang_domain(auth.dmarc_domain)}".rstrip(),
        "",
        "## Received chain (oldest first)",
        "",
    ]
    if result.hops:
        lines += ["| # | From | By | IP | Time | Delay |", "| ---: | --- | --- | --- | --- | ---: |"]
        for hop in result.hops:
            stamp = hop.timestamp.strftime("%Y-%m-%d %H:%M:%S %z") if hop.timestamp else "-"
            delay = f"{int(hop.delay_seconds)}s" if hop.delay_seconds is not None else "-"
            lines.append(
                f"| {hop.index} | {md_cell(defang_domain(hop.from_host))} "
                f"| {md_cell(defang_domain(hop.by_host))} | {md_cell(defang_domain(hop.ip))} "
                f"| {stamp} | {delay} |"
            )
    else:
        lines.append("No Received headers.")
    lines += ["", "## URLs", ""]
    if result.urls:
        lines += ["| URL (defanged) | Source | Rules |", "| --- | --- | --- |"]
        lines += [
            f"| `{md_cell(item.defanged, 120, code=True)}` | {item.source} | {rule_list(item.findings)} |"
            for item in result.urls
        ]
    else:
        lines.append("No URLs found.")
    lines += ["", "## Attachments", ""]
    if result.attachments:
        lines += ["| File | Detected | Size | SHA-256 | Rules |", "| --- | --- | ---: | --- | --- |"]
        lines += [
            f"| {md_cell(item.filename, 80)} | {item.detected_kind} | {item.size} | `{item.sha256}` "
            f"| {rule_list(item.findings)} |"
            for item in result.attachments
        ]
    else:
        lines.append("No attachments.")
    flagged = [ioc for ioc in result.iocs if ioc.flagged]
    lines += ["", "## IOCs to block", ""]
    if flagged:
        lines += [f"- {ioc.kind}: `{md_cell(ioc.defanged, 200, code=True)}`" for ioc in flagged]
    else:
        lines.append("None flagged.")
    lines += ["", "## Recommended actions", ""]
    lines += [f"{number}. {text}" for number, text in enumerate(RECOMMENDATIONS[result.verdict], 1)]
    return "\n".join(lines) + "\n"


def render_text(result: AnalysisResult) -> str:
    headers = result.headers
    lines = [
        f"{result.source}",
        f"  verdict : {result.verdict_label} ({result.score}/100)",
        f"  subject : {' '.join(headers.subject.split())[:100]}",
        f"  from    : {defang_domain(str(headers.sender))[:100]}",
        f"  auth    : spf={result.auth.spf} dkim={result.auth.dkim} dmarc={result.auth.dmarc}",
        f"  urls    : {len(result.urls)}  attachments: {len(result.attachments)}  hops: {len(result.hops)}",
    ]
    if result.counted:
        lines.append("  factors :")
        lines += [
            f"    +{item.points:<3} {item.rule:<13} {item.summary}"
            + (f" [{item.evidence[:70]}]" if item.evidence else "")
            for item in result.counted
        ]
    return "\n".join(lines) + "\n"

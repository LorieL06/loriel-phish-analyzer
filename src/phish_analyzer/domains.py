from __future__ import annotations

import ipaddress
import re

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

MULTI_PART_SUFFIXES = frozenset(
    {
        "com.tr",
        "gov.tr",
        "org.tr",
        "net.tr",
        "edu.tr",
        "k12.tr",
        "bel.tr",
        "gen.tr",
        "biz.tr",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "co.jp",
        "com.br",
        "co.in",
        "com.cn",
        "com.mx",
        "co.za",
        "com.sg",
        "co.nz",
        "com.de",
    }
)

SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
        "rb.gy",
        "tiny.cc",
        "t.ly",
        "s.id",
        "v.gd",
        "lnkd.in",
        "bl.ink",
        "short.io",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "zip",
        "mov",
        "xyz",
        "top",
        "click",
        "country",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "work",
        "support",
        "rest",
        "cam",
        "icu",
        "buzz",
        "monster",
        "sbs",
        "cfd",
        "lol",
        "quest",
        "bond",
        "live",
        "fit",
    }
)

_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "0.0.0.0/8",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)

_IP_PART = r"(?:0x[0-9a-f]+|0\d+|\d+)"
_OBFUSCATED_IP = re.compile(rf"^(?:0x[0-9a-f]+|\d{{8,10}}|{_IP_PART}(?:\.{_IP_PART}){{1,3}})$")


def normalize_host(host: str) -> str:
    return host.strip().strip(".").lower()


def parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def is_obfuscated_ip(host: str) -> bool:
    host = normalize_host(host)
    return parse_ip(host) is None and bool(_OBFUSCATED_IP.match(host))


def is_internal_ip(ip: IPAddress) -> bool:
    if ip.is_multicast or ip.is_unspecified:
        return True
    return any(ip in network for network in _INTERNAL_NETWORKS if network.version == ip.version)


def split_suffix(host: str) -> tuple[list[str], list[str]]:
    labels = [label for label in normalize_host(host).split(".") if label]
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return labels[:-2], labels[-2:]
    if len(labels) >= 2:
        return labels[:-1], labels[-1:]
    return labels, []


def registrable_domain(host: str) -> str:
    host = normalize_host(host)
    if not host or parse_ip(host):
        return host
    names, suffix = split_suffix(host)
    if not suffix or not names:
        return host
    return ".".join([names[-1], *suffix])


def same_organization(first: str, second: str) -> bool:
    return bool(first) and bool(second) and registrable_domain(first) == registrable_domain(second)


def top_level_domain(host: str) -> str:
    _, suffix = split_suffix(host)
    return suffix[-1] if suffix else ""


def defang_domain(value: str) -> str:
    return value.replace(".", "[.]").replace("@", "[@]")


def defang_url(url: str) -> str:
    scheme, separator, rest = url.partition("://")
    if not separator:
        return defang_domain(url)
    scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(scheme.lower(), scheme)
    cut = len(rest)
    for marker in "/?#":
        position = rest.find(marker)
        if position != -1:
            cut = min(cut, position)
    return f"{scheme}://{defang_domain(rest[:cut])}{rest[cut:]}"


_URL_IN_TEXT = re.compile(r"(?:https?|ftp)://[^\s)>\]]+", re.IGNORECASE)


def defang_text(text: str) -> str:
    return _URL_IN_TEXT.sub(lambda match: defang_url(match.group(0)), text)

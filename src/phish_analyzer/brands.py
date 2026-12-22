from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from .domains import normalize_host, parse_ip, split_suffix

CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u0451": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u043a": "k",
        "\u043c": "m",
        "\u0456": "i",
        "\u0457": "i",
        "\u0458": "j",
        "\u0501": "d",
        "\u0455": "s",
        "\u04bb": "h",
        "\u051b": "q",
        "\u051d": "w",
        "\u0251": "a",
        "\u0261": "g",
        "\u0131": "i",
        "\u0142": "l",
        "\u03b1": "a",
        "\u03bf": "o",
        "\u03bd": "v",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03c7": "x",
        "\u03b5": "e",
        "\u04cf": "l",
        "\u0269": "i",
        "\u028b": "u",
    }
)

ASCII_LOOKALIKES = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("4", "a"))

HIT_STRENGTH = {"homograph": 3, "lookalike": 2, "brand-in-domain": 1}


def fold(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.lower())
    stripped = "".join(char for char in decomposed if not unicodedata.combining(char))
    return stripped.translate(CONFUSABLES)


def compact(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", fold(text))


def skeleton(text: str) -> str:
    value = compact(text)
    for source, target in ASCII_LOOKALIKES:
        value = value.replace(source, target)
    return value


def edit_distance(first: str, second: str) -> int:
    if first == second:
        return 0
    rows = len(first) + 1
    cols = len(second) + 1
    table = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        table[i][0] = i
    for j in range(cols):
        table[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if first[i - 1] == second[j - 1] else 1
            table[i][j] = min(table[i - 1][j] + 1, table[i][j - 1] + 1, table[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and first[i - 1] == second[j - 2] and first[i - 2] == second[j - 1]:
                table[i][j] = min(table[i][j], table[i - 2][j - 2] + 1)
    return table[-1][-1]


def distance_budget(term: str) -> int:
    if len(term) >= 9:
        return 2
    if len(term) >= 6:
        return 1
    return 0


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple[str, ...]
    keywords: tuple[str, ...]


@dataclass(frozen=True)
class BrandHit:
    brand: Brand
    kind: str
    label: str
    term: str


class BrandMatcher:
    def __init__(self, brands: list[Brand]) -> None:
        self.brands = brands
        self._text_patterns = [
            (brand, re.compile(rf"(?<![a-z0-9]){_keyword_regex(keyword)}(?![a-z0-9])"))
            for brand in brands
            for keyword in brand.keywords
        ]

    def official_brand(self, host: str) -> Brand | None:
        host = normalize_host(host)
        if not host:
            return None
        for brand in self.brands:
            for domain in brand.domains:
                if host == domain or host.endswith("." + domain):
                    return brand
        return None

    def brand_in_text(self, text: str) -> Brand | None:
        folded = fold(text)
        for brand, pattern in self._text_patterns:
            if pattern.search(folded):
                return brand
        return None

    def match_host(self, host: str) -> BrandHit | None:
        host = normalize_host(host)
        if not host or parse_ip(host) or self.official_brand(host):
            return None
        names, _ = split_suffix(host)
        hits = [
            hit
            for candidate in _candidates([decode_label(name) for name in names])
            for brand in self.brands
            for keyword in brand.keywords
            if (hit := _compare(candidate, keyword, brand))
        ]
        literal = {hit.brand.name for hit in hits if hit.kind == "brand-in-domain"}
        hits = [hit for hit in hits if not (hit.kind == "lookalike" and hit.brand.name in literal)]
        if not hits:
            return None
        return max(hits, key=lambda hit: HIT_STRENGTH[hit.kind])


def decode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def _keyword_regex(keyword: str) -> str:
    parts = [re.escape(part) for part in re.split(r"[\s.-]+", fold(keyword)) if part]
    return r"[\s.-]?".join(parts)


def _candidates(names: list[str]) -> list[str]:
    seen: list[str] = []
    for label in names:
        for value in (label, *label.split("-"), label.replace("-", "")):
            if value and value not in seen:
                seen.append(value)
    return seen


def _compare(candidate: str, keyword: str, brand: Brand) -> BrandHit | None:
    term = compact(keyword)
    if not term:
        return None
    plain = compact(candidate)
    unicode_label = not candidate.isascii()
    if plain == term:
        kind = "homograph" if unicode_label else "brand-in-domain"
        return BrandHit(brand, kind, candidate, term)
    if skeleton(candidate) == skeleton(term):
        return BrandHit(brand, "homograph" if unicode_label else "lookalike", candidate, term)
    budget = distance_budget(term)
    close_length = abs(len(plain) - len(term)) <= budget
    if budget and close_length and edit_distance(skeleton(candidate), skeleton(term)) <= budget:
        return BrandHit(brand, "homograph" if unicode_label else "lookalike", candidate, term)
    if len(term) >= 6 and term in plain:
        return BrandHit(brand, "brand-in-domain", candidate, term)
    return None


def load_brands(path: Path | None = None) -> list[Brand]:
    if path is None:
        raw = resources.files("phish_analyzer").joinpath("data/brands.json").read_text(encoding="utf-8")
    else:
        raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    entries = data.get("brands", []) if isinstance(data, dict) else data
    brands: list[Brand] = []
    for entry in entries:
        name = str(entry["name"]).strip()
        domains = tuple(normalize_host(str(item)) for item in entry.get("domains", []) if str(item).strip())
        keywords = tuple(str(item).strip().lower() for item in entry.get("keywords", []) if str(item).strip())
        if not keywords:
            cores = [split_suffix(domain)[0][-1] for domain in domains if split_suffix(domain)[0]]
            keywords = tuple(cores) or (name.lower(),)
        brands.append(Brand(name=name, domains=domains, keywords=keywords))
    return brands

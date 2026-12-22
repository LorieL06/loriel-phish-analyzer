from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    points: int
    summary: str
    evidence: str = ""
    indicator: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "category": self.category,
            "points": self.points,
            "summary": self.summary,
            "evidence": self.evidence,
        }


@dataclass
class Attachment:
    filename: str
    declared_type: str
    data: bytes = field(repr=False)

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass
class ParsedEmail:
    headers: list[tuple[str, str]]
    text_body: str = ""
    html_body: str = ""
    attachments: list[Attachment] = field(default_factory=list)
    defects: list[str] = field(default_factory=list)
    truncated_parts: bool = False

    def header(self, name: str) -> str:
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return ""

    def header_all(self, name: str) -> list[str]:
        wanted = name.lower()
        return [value for key, value in self.headers if key.lower() == wanted]

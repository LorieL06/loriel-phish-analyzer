from __future__ import annotations

import re
from contextlib import suppress
from dataclasses import dataclass, field
from html.parser import HTMLParser

MAX_HTML_CHARS = 2_000_000
MAX_LINKS = 500

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|!|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|$)"
    r"|(?:max-)?height\s*:\s*0(?:px)?\s*;.*overflow\s*:\s*hidden",
    re.IGNORECASE,
)
_VOID = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
)
_SKIP = frozenset({"script", "style", "head", "title", "noscript", "template"})


@dataclass
class HtmlScan:
    links: list[tuple[str, str]] = field(default_factory=list)
    form_actions: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    visible_text: str = ""
    hidden_text: str = ""
    scripts: int = 0
    iframes: int = 0
    meta_refresh: str = ""


class _Scanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.result = HtmlScan()
        self._stack: list[tuple[str, bool]] = []
        self._skip_depth = 0
        self._anchor: list[str] | None = None
        self._anchor_href = ""
        self._visible: list[str] = []
        self._hidden: list[str] = []

    def _hidden_now(self) -> bool:
        return bool(self._stack) and self._stack[-1][1]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag in _SKIP:
            self._skip_depth += 1
            if tag == "script":
                self.result.scripts += 1
            return
        if tag == "meta" and values.get("http-equiv", "").lower() == "refresh":
            self.result.meta_refresh = values.get("content", "")
        if tag == "iframe":
            self.result.iframes += 1
        if tag == "form":
            self.result.form_actions.append(values.get("action", ""))
        if tag == "img" and values.get("src") and len(self.result.images) < MAX_LINKS:
            self.result.images.append(values["src"])
        if tag == "a" and "href" in values:
            self._anchor = []
            self._anchor_href = values["href"]
        if tag in _VOID:
            return
        hidden = (
            self._hidden_now() or "hidden" in values or bool(_HIDDEN_STYLE.search(values.get("style", "")))
        )
        self._stack.append((tag, hidden))

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if tag == "a" and self._anchor is not None:
            if len(self.result.links) < MAX_LINKS:
                self.result.links.append((self._anchor_href, " ".join("".join(self._anchor).split())))
            self._anchor = None
        if any(name == tag for name, _ in self._stack):
            while self._stack:
                name, _ = self._stack.pop()
                if name == tag:
                    break

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._anchor is not None:
            self._anchor.append(data)
        (self._hidden if self._hidden_now() else self._visible).append(data)

    def finish(self) -> HtmlScan:
        if self._anchor is not None and len(self.result.links) < MAX_LINKS:
            self.result.links.append((self._anchor_href, " ".join("".join(self._anchor).split())))
        self.result.visible_text = " ".join(" ".join(self._visible).split())
        self.result.hidden_text = " ".join(" ".join(self._hidden).split())
        return self.result


def scan_html(html: str) -> HtmlScan:
    scanner = _Scanner()
    with suppress(AssertionError, ValueError, IndexError):
        scanner.feed(html[:MAX_HTML_CHARS])
        scanner.close()
    return scanner.finish()

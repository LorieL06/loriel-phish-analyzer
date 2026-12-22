from __future__ import annotations

import re
from dataclasses import dataclass
from email.utils import getaddresses

_ANGLE = re.compile(r"^\s*(.*?)\s*<\s*([^<>\s]*)\s*>\s*$", re.DOTALL)
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


@dataclass(frozen=True)
class Address:
    display_name: str = ""
    address: str = ""

    @property
    def domain(self) -> str:
        if "@" not in self.address:
            return ""
        return self.address.rpartition("@")[2].strip().strip(".").lower()

    def __str__(self) -> str:
        if self.display_name:
            return f"{self.display_name} <{self.address}>"
        return self.address


def parse_address(value: str) -> Address:
    if not value:
        return Address()
    match = _ANGLE.match(value)
    if match:
        name = match.group(1).strip().strip('"').strip()
        return Address(name, match.group(2).strip())
    pairs = getaddresses([value])
    if not pairs:
        return Address()
    name, address = pairs[0]
    return Address(name.strip(), address.strip())

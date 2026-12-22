from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

API_KEY_ENV = "VT_API_KEY"
FILE_ENDPOINT = "https://www.virustotal.com/api/v3/files/"
MAX_RESPONSE_BYTES = 2_000_000

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class VtResult:
    sha256: str
    status: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    message: str = ""

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "harmless": self.harmless,
            "undetected": self.undetected,
            "message": self.message,
        }


class VtClient:
    def __init__(self, api_key: str, opener: Callable | None = None, timeout: float = 10.0, limit: int = 4):
        self.api_key = api_key
        self.opener = opener or urllib.request.urlopen
        self.timeout = timeout
        self.limit = limit
        self.calls = 0

    def lookup(self, sha256: str) -> VtResult:
        sha256 = sha256.lower()
        if not _SHA256.match(sha256):
            return VtResult(sha256, "error", message="not a SHA-256 value")
        if self.calls >= self.limit:
            return VtResult(sha256, "skipped", message="lookup limit reached")
        self.calls += 1
        request = urllib.request.Request(  # noqa: S310
            FILE_ENDPOINT + sha256,
            headers={"x-apikey": self.api_key, "accept": "application/json"},
        )
        try:
            with self.opener(request, timeout=self.timeout) as response:
                payload = json.loads(response.read(MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return VtResult(sha256, "not_found")
            return VtResult(sha256, "error", message=f"HTTP {error.code}")
        except (urllib.error.URLError, OSError, ValueError) as error:
            return VtResult(sha256, "error", message=type(error).__name__)
        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        if not isinstance(stats, dict):
            stats = {}
        return VtResult(
            sha256,
            "found",
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)),
            undetected=int(stats.get("undetected", 0)),
        )

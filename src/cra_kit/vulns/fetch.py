"""HTTP with a local cache; the only place cra-kit talks to the network.

Every response is stored as one readable JSON file under the cache
directory, keyed by method, URL and body. `--offline` serves only from the
cache. Tests and CI use a committed cache directory in offline mode. API
keys travel in headers and are never part of the key or the stored file.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from cra_kit import __version__

USER_AGENT = f"cra-kit/{__version__}"
RETRIES = 2
TRANSIENT = (403, 429, 500, 502, 503, 504)


class OfflineMiss(Exception):
    pass


class FetchError(Exception):
    pass


@dataclass
class Response:
    status: int
    body: object  # parsed JSON, or {"text": ...} for non-JSON bodies
    fetched_at: str


def default_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "cra-kit"


def _now() -> datetime:
    return datetime.now(tz=UTC).replace(microsecond=0)


def urllib_transport(method: str, url: str, body: bytes | None, headers: dict) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FetchError(str(exc)) from exc


class Fetcher:
    def __init__(
        self,
        cache_dir: Path,
        offline: bool = False,
        max_age_hours: float = 24.0,
        transport: Callable[[str, str, bytes | None, dict], tuple[int, bytes]] = urllib_transport,
        sleep: Callable[[float], None] = time.sleep,
        min_interval: dict[str, float] | None = None,
    ):
        self.cache_dir = cache_dir
        self.offline = offline
        self.max_age_hours = max_age_hours
        self.transport = transport
        self.sleep = sleep
        self.min_interval = min_interval or {}
        self._last: dict[str, float] = {}
        self.requests: list[tuple[str, str, object]] = []  # what would leave the machine

    def _path(self, method: str, url: str, body: bytes | None) -> Path:
        key = hashlib.sha256(f"{method}\n{url}\n".encode() + (body or b"")).hexdigest()
        return self.cache_dir / f"{key[:32]}.json"

    def _fresh(self, data: dict) -> bool:
        if self.offline:
            return True
        fetched = datetime.fromisoformat(data["fetched_at"])
        return (_now() - fetched).total_seconds() <= self.max_age_hours * 3600

    def request(
        self, method: str, url: str, payload: object = None, headers: dict | None = None
    ) -> Response:
        body = json.dumps(payload, sort_keys=True).encode() if payload is not None else None
        self.requests.append((method, url, payload))
        path = self._path(method, url, body)
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if self._fresh(data):
                return Response(data["status"], data["body"], data["fetched_at"])
        if self.offline:
            raise OfflineMiss(url)

        host = urlsplit(url).netloc
        wait = self.min_interval.get(host, 0) - (time.monotonic() - self._last.get(host, -1e9))
        if wait > 0:
            self.sleep(wait)
        all_headers = {"User-Agent": USER_AGENT, **(headers or {})}
        if body is not None:
            all_headers["Content-Type"] = "application/json"
        status, raw = self._send(method, url, body, all_headers, host)
        try:
            parsed: object = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = {"text": raw.decode("utf-8", errors="replace")}
        fetched_at = _now().isoformat()
        if status == 200:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            record = {
                "request": {"method": method, "url": url, "body": payload},
                "status": status,
                "fetched_at": fetched_at,
                "body": parsed,
            }
            path.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return Response(status, parsed, fetched_at)

    def _send(self, method: str, url: str, body, headers: dict, host: str) -> tuple[int, bytes]:
        """One request, retried after a pause when the server is busy or rate limiting
        (NVD answers 403 or 503). The last answer or error is returned as it is."""
        pause = max(self.min_interval.get(host, 0), 2.0)
        for attempt in range(RETRIES + 1):
            try:
                status, raw = self.transport(method, url, body, headers)
            except FetchError:
                if attempt == RETRIES:
                    raise
            else:
                if status not in TRANSIENT or attempt == RETRIES:
                    self._last[host] = time.monotonic()
                    return status, raw
            self.sleep(pause * (attempt + 1) * 2)
        raise AssertionError("unreachable")

    def get(self, url: str, headers: dict | None = None) -> Response:
        return self.request("GET", url, headers=headers)

    def post(self, url: str, payload: object) -> Response:
        return self.request("POST", url, payload=payload)

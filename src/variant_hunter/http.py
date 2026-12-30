"""Read-only HTTP to a fixed list of hosts, with a cache, size limits and polite retries."""

import hashlib
import os
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlsplit

HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "raw.githubusercontent.com",
        "api.osv.dev",
        "pypi.org",
        "files.pythonhosted.org",
    }
)
MAX_WAIT_S = 60.0


class FetchError(Exception):
    """A request failed for good."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Response:
    body: bytes
    next_url: str | None = None


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS or parts.username or parts.port:
        raise FetchError(f"Host is not on the allowed list: {url}")


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str,
        headers: HTTPMessage, newurl: str,
    ) -> urllib.request.Request | None:  # fmt: skip
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _next_link(header: str | None) -> str | None:
    for part in (header or "").split(","):
        url, _, relation = part.partition(";")
        if 'rel="next"' in relation:
            return url.strip().strip("<>")
    return None


def _wait_time(headers: Mapping[str, str], attempt: int) -> float:
    if retry := headers.get("Retry-After"):
        return float(retry) if retry.isdigit() else MAX_WAIT_S
    if headers.get("X-RateLimit-Remaining") == "0":
        return max(0.0, float(headers.get("X-RateLimit-Reset", "0")) - time.time()) + 1
    return float(2**attempt)


class Client:
    def __init__(self, cache: Path, max_bytes: int = 60_000_000) -> None:
        self.cache = cache
        self.max_bytes = max_bytes
        self._opener = urllib.request.build_opener(_CheckedRedirects)

    def get(self, url: str, fresh: bool = False) -> Response:
        """Fetch a URL, or return the cached copy."""
        check_url(url)
        key = self.cache / hashlib.sha256(url.encode()).hexdigest()
        link = key.with_suffix(".next")
        if key.exists() and not fresh:
            return Response(key.read_bytes(), link.read_text() if link.exists() else None)
        response = self._fetch(url, None)
        self.cache.mkdir(parents=True, exist_ok=True)
        if response.next_url:
            link.write_text(response.next_url)
        partial = key.with_suffix(f".{os.getpid()}.part")
        partial.write_bytes(response.body)
        partial.replace(key)
        return response

    def post_json(self, url: str, body: bytes) -> Response:
        """Used only for OSV queries, which read data through POST. Not cached."""
        check_url(url)
        return self._fetch(url, body)

    def _fetch(self, url: str, body: bytes | None) -> Response:
        headers = {"User-Agent": "variant-hunter"}
        if urlsplit(url).hostname == "api.github.com":
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            if token := os.environ.get("GITHUB_TOKEN"):
                headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        for attempt in range(4):
            request = urllib.request.Request(url, data=body, headers=headers)  # noqa: S310
            if "Authorization" in headers:
                # Unredirected headers are dropped when another host takes over.
                request.remove_header("Authorization")
                request.add_unredirected_header("Authorization", headers["Authorization"])
            try:
                with self._opener.open(request, timeout=30) as reply:
                    return self._read(url, reply)
            except urllib.error.HTTPError as error:
                limited = error.code == 429 or (
                    error.code == 403 and error.headers.get("X-RateLimit-Remaining") == "0"
                )
                if not (limited or error.code >= 500):
                    raise FetchError(f"HTTP {error.code} for {url}", error.code) from error
                wait = _wait_time(dict(error.headers.items()), attempt)
                if wait > MAX_WAIT_S:
                    message = f"Rate limited for {wait:.0f}s. Set GITHUB_TOKEN or try later"
                    raise FetchError(message, error.code) from error
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                wait = float(2**attempt)
                if attempt == 3:
                    raise FetchError(f"Could not fetch {url}: {error}") from error
            time.sleep(wait)
        raise FetchError(f"Gave up on {url}")

    def _read(self, url: str, reply: Any) -> Response:
        data: bytes = reply.read(self.max_bytes + 1)
        if len(data) > self.max_bytes:
            raise FetchError(f"Response is too large: {url}")
        return Response(data, _next_link(reply.headers.get("Link")))

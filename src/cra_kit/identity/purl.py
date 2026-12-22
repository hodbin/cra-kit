"""PURL derivation and syntax checks.

Strategy (CLAUDE.md): an explicit identifier always wins; a PURL is derived
only from a known source URL and revision; nothing is guessed.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit, urlunsplit

# pkg:type/[namespace/]name[@version][?qualifiers][#subpath], no whitespace.
_PURL_RE = re.compile(r"^pkg:[A-Za-z.+-][A-Za-z0-9.+-]*/[^\s@?#]+(@[^\s?#]+)?(\?[^\s#]*)?(#\S*)?$")

_HOST_TYPES = {"github.com": "github", "gitlab.com": "gitlab", "bitbucket.org": "bitbucket"}


def is_valid_purl(value: str) -> bool:
    return bool(_PURL_RE.match(value))


_SCP_LIKE = re.compile(r"^(?:[^@/\s]+@)?([^:/\s]+):(?!/)(\S+)$")
_USERINFO = re.compile(r"(?<=://)[^/@\s]+@")


def normalize_git_url(url: str) -> str | None:
    """The URL without credentials; scp-like `git@host:owner/repo` becomes ssh://."""
    if "://" not in url:
        m = _SCP_LIKE.match(url)
        if not m:
            return None
        url = f"ssh://{m.group(1)}/{m.group(2)}"
    parts = urlsplit(url)
    if not parts.netloc:
        return None
    host = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def strip_credentials(location: str | None) -> str | None:
    """Remove `user:password@` from any URL inside a download location."""
    return _USERINFO.sub("", location) if location else location


def git_purl(url: str, revision: str) -> str | None:
    """PURL for a git repository URL pinned at `revision` (tag or commit id)."""
    url = normalize_git_url(url) or ""
    parts = urlsplit(url)
    path = parts.path.strip("/").removesuffix(".git")
    if not parts.netloc or not path or not revision:
        return None
    host = parts.netloc.lower()
    version = quote(revision, safe="")
    purl_type = _HOST_TYPES.get(host)
    segments = path.split("/")
    if purl_type and len(segments) == 2:
        # These types are case-insensitive; the PURL spec asks for lower case.
        owner, repo = (s.lower() for s in segments)
        return f"pkg:{purl_type}/{quote(owner)}/{quote(repo)}@{version}"
    name = segments[-1]
    vcs_url = quote(f"git+{url}@{revision}", safe=":/@+")
    return f"pkg:generic/{quote(name)}@{version}?vcs_url={vcs_url}"


def generic_purl(name: str, version: str) -> str:
    return f"pkg:generic/{quote(name)}@{quote(version, safe='')}"

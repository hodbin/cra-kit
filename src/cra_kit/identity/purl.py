"""PURL derivation and syntax checks.

Strategy (CLAUDE.md): an explicit identifier always wins; a PURL is derived
only from a known source URL and revision; nothing is guessed.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

# pkg:type/[namespace/]name[@version][?qualifiers][#subpath], no whitespace.
_PURL_RE = re.compile(r"^pkg:[A-Za-z.+-][A-Za-z0-9.+-]*/[^\s@?#]+(@[^\s?#]+)?(\?[^\s#]*)?(#\S*)?$")

_HOST_TYPES = {"github.com": "github", "gitlab.com": "gitlab", "bitbucket.org": "bitbucket"}


def is_valid_purl(value: str) -> bool:
    return bool(_PURL_RE.match(value))


def git_purl(url: str, revision: str) -> str | None:
    """PURL for a git repository URL pinned at `revision` (tag or commit id)."""
    parts = urlsplit(url)
    path = parts.path.strip("/").removesuffix(".git")
    if not parts.netloc or not path or not revision:
        return None
    host = parts.netloc.lower().split("@")[-1]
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

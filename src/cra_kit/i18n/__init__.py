"""User-facing messages in Turkish and English.

The language comes from the CRA_KIT_LANG environment variable ("tr" or "en"),
falling back to the LANG locale, then to English.
"""

from __future__ import annotations

import os
from functools import cache
from importlib import resources

import yaml

LANGUAGES = ("en", "tr")


def current_language() -> str:
    lang = os.environ.get("CRA_KIT_LANG") or os.environ.get("LANG", "")
    lang = lang[:2].lower()
    return lang if lang in LANGUAGES else "en"


@cache
def _catalog(lang: str) -> dict[str, str]:
    text = resources.files(__package__).joinpath(f"{lang}.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


def t(key: str, lang: str | None = None, **params: object) -> str:
    """Return the message `key` in the current language, formatted with `params`."""
    return _catalog(lang or current_language())[key].format(**params)

"""The user guides must only show commands and options that exist."""

import re
from pathlib import Path

import pytest
from typer.main import get_command

from cra_kit.cli import app

DOCS = Path(__file__).parents[1] / "docs"
CLI = get_command(app)


def cra_kit_lines(text):
    blocks = re.findall(r"```sh\n(.*?)```", text, re.S)
    joined = "\n".join(blocks).replace("\\\n", " ")
    return [line.split("#")[0] for line in joined.splitlines() if line.startswith("cra-kit ")]


@pytest.mark.parametrize("lang", ["en", "tr"])
def test_commands_and_options_in_the_guide_exist(lang):
    lines = cra_kit_lines((DOCS / f"user-guide.{lang}.md").read_text(encoding="utf-8"))
    assert len(lines) >= 8
    for line in lines:
        words = line.split()
        command = CLI.commands[words[1]]
        known = {opt for p in command.params for opt in p.opts}
        used = {w for w in words[2:] if w.startswith("-")}
        assert used <= known, (line, used - known)


def test_both_guides_have_the_same_structure():
    def shape(lang):
        text = (DOCS / f"user-guide.{lang}.md").read_text(encoding="utf-8")
        return [len(h) for h in re.findall(r"^(#+) ", text, re.M)], cra_kit_lines(text)

    en, tr = shape("en"), shape("tr")
    assert en[0] == tr[0]
    assert [line.split()[:2] for line in en[1]] == [line.split()[:2] for line in tr[1]]

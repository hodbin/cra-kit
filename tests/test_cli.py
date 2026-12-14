from typer.testing import CliRunner

from cra_kit import __version__
from cra_kit.cli import app
from cra_kit.i18n import t


def test_version():
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_messages_exist_in_both_languages():
    from importlib import resources

    import yaml

    def keys(lang):
        text = resources.files("cra_kit.i18n").joinpath(f"{lang}.yaml").read_text("utf-8")
        return set(yaml.safe_load(text))

    assert keys("en") == keys("tr")
    assert t("sbom_written", lang="tr", path="x", count=1).startswith("SBOM x")

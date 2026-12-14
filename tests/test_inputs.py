"""cra-kit.yaml and cra-components.yaml loading."""

import pytest

from cra_kit.config import ConfigError, load_product
from cra_kit.detect.manifest import ManifestError, load_components


def write(path, text):
    path.write_text(text, encoding="utf-8")
    return path


def test_product_config(tmp_path):
    write(tmp_path / "cra-kit.yaml", "product: {name: a, version: '1', manufacturer: M}\n")
    product = load_product(tmp_path)
    assert (product.name, product.version, product.manufacturer) == ("a", "1", "M")


def test_product_config_missing(tmp_path):
    with pytest.raises(ConfigError, match="cra-kit.yaml"):
        load_product(tmp_path)


def test_product_config_missing_field(tmp_path):
    write(tmp_path / "cra-kit.yaml", "product: {name: a, version: '1'}\n")
    with pytest.raises(ConfigError, match="manufacturer"):
        load_product(tmp_path)


def test_components_manifest_absent_is_empty(tmp_path):
    assert load_components(tmp_path) == []


@pytest.mark.parametrize(
    "body, message",
    [
        ("schema_version: 1\ncomponents: []\n", "schema_version"),
        ("schema_version: 0\ncomponents: [{version: '1'}]\n", "name"),
        ("schema_version: 0\ncomponents: [{name: x, colour: red}]\n", "colour"),
        ("schema_version: 0\ncomponents: [{name: x, purl: 'not a purl'}]\n", "purl"),
    ],
)
def test_components_manifest_rejects_invalid(tmp_path, body, message):
    write(tmp_path / "cra-components.yaml", body)
    with pytest.raises(ManifestError, match=message):
        load_components(tmp_path)


def test_components_manifest_version_may_be_missing(tmp_path):
    write(tmp_path / "cra-components.yaml", "schema_version: 0\ncomponents: [{name: x}]\n")
    [component] = load_components(tmp_path)
    assert component.version is None

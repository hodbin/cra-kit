"""Product configuration: cra-kit.yaml in the project directory."""

from __future__ import annotations

from pathlib import Path

import yaml

from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.model import Product

CONFIG_FILE = "cra-kit.yaml"


class ConfigError(CraKitError):
    pass


def _one_line(exc: Exception) -> str:
    return " ".join(str(exc).split())


def load_product(project_dir: Path) -> Product:
    path = project_dir / CONFIG_FILE
    if not path.is_file():
        raise ConfigError(t("error_config_missing", path=path))
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(t("error_yaml", path=path, detail=_one_line(exc))) from exc
    product = data.get("product") if isinstance(data, dict) else None
    product = product if isinstance(product, dict) else {}
    values = {}
    for key in ("name", "version", "manufacturer"):
        value = product.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(t("error_config_field", path=path, field=f"product.{key}"))
        values[key] = value.strip()
    return Product(**values)

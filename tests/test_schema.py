"""schemas/cra-components.schema.json documents what the loader accepts."""

import json
from pathlib import Path

from cra_kit.detect.manifest import FIELDS, SCHEMA_VERSION

SCHEMA = Path(__file__).parents[1] / "schemas" / "cra-components.schema.json"


def test_schema_matches_loader():
    schema = json.loads(SCHEMA.read_text())
    item = schema["properties"]["components"]["items"]
    assert set(item["properties"]) == FIELDS
    assert item["required"] == ["name"]
    assert item["additionalProperties"] is False
    assert schema["properties"]["schema_version"]["const"] == SCHEMA_VERSION

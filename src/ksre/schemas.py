"""Find and load the JSON Schemas shipped with ksre."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

DEFINITIONS = "definitions.schema.json"
MAPPING = "mapping.schema.json"
OWNERSHIP = "ownership.schema.json"
COLLECTOR = "collector.schema.json"
CONDITIONAL_FACT = "conditional-fact.schema.json"



def schema_dir() -> Path:
    """Return the directory that holds the schemas.

    An installed wheel carries them inside the package. A source checkout
    (including an editable install) keeps them in schema/ at the repo root.
    """
    here = Path(__file__).resolve().parent
    for candidate in (here / "schema", here.parent.parent / "schema"):
        if (candidate / DEFINITIONS).is_file():
            return candidate
    raise FileNotFoundError("ksre schemas not found next to the package or in the source tree")


@cache
def load(name: str) -> dict[str, Any]:
    with open(schema_dir() / name, encoding="utf-8") as handle:
        return json.load(handle)


@cache
def validator(name: str) -> Draft202012Validator:
    schema = load(name)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)

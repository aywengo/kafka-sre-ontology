"""Find and load the JSON Schemas shipped with ksre."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

import re
from datetime import datetime
from jsonschema import Draft202012Validator, FormatChecker

DEFINITIONS = "definitions.schema.json"
MAPPING = "mapping.schema.json"
OWNERSHIP = "ownership.schema.json"
COLLECTOR = "collector.schema.json"
CONDITIONAL_FACT = "conditional-fact.schema.json"
ACTIONS = "actions.schema.json"
CAUSAL = "causal.schema.json"
VERDICT = "verdict.schema.json"
CONFIG_INVARIANTS = "config-invariants.schema.json"
PARITY = "parity.schema.json"


_RFC3339_REGEX = re.compile(
    r"^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])"
    r"[Tt ]([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(\.\d+)?"
    r"([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$"
)


def is_strict_rfc3339(val: Any) -> bool:
    if not isinstance(val, str):
        return True
    if not _RFC3339_REGEX.match(val):
        return False
    try:
        s = val.replace("z", "Z")
        s = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(s)
        return dt.tzinfo is not None
    except Exception:
        return False


_KSRE_FORMAT_CHECKER = FormatChecker()
_KSRE_FORMAT_CHECKER.checks("date-time")(is_strict_rfc3339)


import importlib.resources

def schema_dir() -> Path:
    """Return the directory that holds the schemas.

    An installed wheel carries them inside the package. A source checkout
    (including an editable install) keeps them in schema/ at the repo root.
    """
    here = Path(__file__).resolve().parent
    for candidate in (here / "schema", here.parent.parent / "schema"):
        if (candidate / DEFINITIONS).is_file():
            return candidate
    try:
        traversable = importlib.resources.files("ksre") / "schema"
        candidate = Path(str(traversable))
        if (candidate / DEFINITIONS).is_file():
            return candidate
    except Exception:
        pass
    raise FileNotFoundError("ksre schemas not found next to the package or in the source tree")


def operational_dir() -> Path:
    """Return the directory that holds the operational models."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "operational", here.parent.parent / "operational"):
        if (candidate / "collectors.yaml").is_file():
            return candidate
    try:
        traversable = importlib.resources.files("ksre") / "operational"
        candidate = Path(str(traversable))
        if (candidate / "collectors.yaml").is_file():
            return candidate
    except Exception:
        pass
    raise FileNotFoundError("ksre operational models not found next to the package or in the source tree")


def reference_dir() -> Path:
    """Return the directory that holds the reference data (probe sets)."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "reference", here.parent.parent / "reference"):
        if (candidate / "probes" / "forbidden-operations.yaml").is_file():
            return candidate
    try:
        traversable = importlib.resources.files("ksre") / "reference"
        candidate = Path(str(traversable))
        if (candidate / "probes" / "forbidden-operations.yaml").is_file():
            return candidate
    except Exception:
        pass
    raise FileNotFoundError("ksre reference data not found next to the package or in the source tree")


def definitions_dir() -> Path:
    """Return the directory that holds the shared definitions."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "definitions", here.parent.parent / "definitions"):
        if (candidate / "safety.yaml").is_file():
            return candidate
    try:
        traversable = importlib.resources.files("ksre") / "definitions"
        candidate = Path(str(traversable))
        if (candidate / "safety.yaml").is_file():
            return candidate
    except Exception:
        pass
    raise FileNotFoundError("ksre definitions not found next to the package or in the source tree")


@cache
def load(name: str) -> dict[str, Any]:
    with open(schema_dir() / name, encoding="utf-8") as handle:
        return json.load(handle)


@cache
def validator(name: str) -> Draft202012Validator:
    schema = load(name)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=_KSRE_FORMAT_CHECKER)

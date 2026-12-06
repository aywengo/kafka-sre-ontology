"""Evaluate config-invariant rules over a proposed config, target facts and command flags.

Evaluation is three-valued. Each condition is True, False or Unknown (None here). A value
is never tested by Python truthiness: 0, "0", False and an absent key are four different
things.
"""

from __future__ import annotations

import copy
import math
import operator
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import _vocabulary, bundle, verdicts
from ._yaml import load_file

Tri = bool | None  # True, False, or None for Unknown

VIOLATION = "violation"
NO_VIOLATION = "no-violation"
INDETERMINATE = "indeterminate"
MISSING_PRECONDITION = verdicts.CATEGORY_PREFIX + "missing-precondition"
INPUT_KEYS = ("config", "context", "flags")

_INTEGER = re.compile(r"[+-]?[0-9]+")
_COMPARE: dict[str, Callable[[Any, Any], bool]] = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "ge": operator.ge,
    "lt": operator.lt,
    "le": operator.le,
}


def load_rules(path: str | Path | None = None) -> list[dict[str, Any]]:
    """The rules of a config-invariants file (the shipped one by default), as fresh copies."""
    if path is None:
        return copy.deepcopy(list(_vocabulary.shipped_rules()))
    doc = load_file(path)
    if not isinstance(doc, Mapping) or not isinstance(doc.get("config_invariants"), list):
        raise ValueError(f"{path}: not a config-invariants file")
    return list(doc["config_invariants"])


# --- reading values --------------------------------------------------------------------
#
# The reading rules are the same in every language. Trimming removes space, tab, CR and LF only.
# An integer is a number with no fractional part and an absolute value of at most
# 9007199254740991 (so 3 and 3.0 are both 3; 3.5, NaN and infinities are not integers), or a
# string that, after trimming, is an optional sign and digits with a value inside the same bound.
# A boolean is a bool, or the string true or false in any letter case. A string is a string
# (trimmed), or an integral number or a bool rendered as Kafka writes it. A boolean is never an
# integer. A larger magnitude is unknown and is never compared.

MAX_INTEGER = 9007199254740991
TRIM = " \t\n\r"


def read_integer(value: Any) -> int | None:
    """An integer as defined above, or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, float):
        if not math.isfinite(value) or value != math.floor(value):
            return None
        number = int(value)
    elif isinstance(value, str):
        text = value.strip(TRIM)
        if not _INTEGER.fullmatch(text):
            return None
        digits = text.lstrip("+-").lstrip("0") or "0"
        if len(digits) > len(str(MAX_INTEGER)):
            return None
        number = -int(digits) if text.startswith("-") else int(digits)
    else:
        return None
    return number if abs(number) <= MAX_INTEGER else None


def read_boolean(value: Any) -> bool | None:
    """A bool, or the string true or false in any letter case. Else None."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip(TRIM).lower()
        if text == "true":
            return True
        if text == "false":
            return False
    return None


def read_string(value: Any) -> str | None:
    """A string (trimmed), or an integral number or a bool written as Kafka writes it. Else None."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        number = read_integer(value)
        return None if number is None else str(number)
    if isinstance(value, str):
        return value.strip(TRIM)
    return None


_READERS: dict[str, Callable[[Any], Any]] = {"integer": read_integer, "boolean": read_boolean, "string": read_string}


# --- three-valued logic ----------------------------------------------------------------


def kleene_and(values: list[Tri]) -> Tri:
    if any(v is False for v in values):
        return False
    if any(v is None for v in values):
        return None
    return True


def kleene_or(values: list[Tri]) -> Tri:
    if any(v is True for v in values):
        return True
    if any(v is None for v in values):
        return None
    return False


# --- conditions ------------------------------------------------------------------------


def _mapping_for(source: str, config: Mapping[str, Any], context: Mapping[str, Any]) -> Mapping[str, Any]:
    if source == "config":
        return config
    if source == "context":
        return context
    raise ValueError(f"unknown source {source!r}")


def _presence(cond: Mapping[str, Any], config: Mapping[str, Any], context: Mapping[str, Any], flags: list[str]) -> bool:
    source = cond["source"]
    if source == "flags":
        key = cond["key"]
        found = any(f == key or f.startswith(key + "=") for f in flags)
    elif "key_prefix" in cond:
        mapping = _mapping_for(source, config, context)
        found = any(isinstance(k, str) and k.startswith(cond["key_prefix"]) for k in mapping)
    else:
        found = cond["key"] in _mapping_for(source, config, context)
    return found if cond["op"] == "present" else not found


def _declared(cond: Mapping[str, Any], reader: Callable[[Any], Any]) -> Any:
    declared = reader(cond["value"])
    if declared is None:
        raise ValueError(f"rule value {cond['value']!r} is not a {cond['type']}")
    return declared


def evaluate_condition(cond: Mapping[str, Any], config: Mapping[str, Any], context: Mapping[str, Any], flags: list[str]) -> Tri:
    op = cond["op"]
    if op in ("present", "absent"):
        return _presence(cond, config, context, flags)
    if cond["source"] == "flags":
        raise ValueError("flags support only present and absent")
    reader = _READERS.get(cond.get("type"))
    if reader is None:
        raise ValueError(f"unknown type {cond.get('type')!r}")
    if op != "in" and op not in _COMPARE:
        raise ValueError(f"unknown operator {op!r}")
    if op in ("gt", "ge", "lt", "le") and cond["type"] != "integer":
        raise ValueError(f"operator {op!r} needs type integer")
    subject_map = _mapping_for(cond["source"], config, context)
    if cond["key"] not in subject_map:
        return None if cond.get("required") is True else False
    subject = reader(subject_map[cond["key"]])

    if op == "in":  # domain does not apply to in
        if subject is None:
            return None
        return subject in {_declared({"value": v, "type": cond["type"]}, reader) for v in cond["values"]}
    if subject is not None and "domain" in cond:
        # A value outside the domain is not understood, so the condition is unknown, not false.
        if subject not in {_declared({"value": d, "type": cond["type"]}, reader) for d in cond["domain"]}:
            return None

    if "other" in cond:
        other_map = _mapping_for(cond["other"]["source"], config, context)
        if cond["other"]["key"] not in other_map:
            return None
        other = reader(other_map[cond["other"]["key"]])
    else:
        other = _declared(cond, reader)
    if subject is None or other is None:
        return None
    return _COMPARE[op](subject, other)


def _rule_result(rule: Mapping[str, Any], config: Mapping[str, Any], context: Mapping[str, Any], flags: list[str]) -> Tri:
    when = rule["when"]
    parts: list[Tri] = []
    for group, combine in (("all", kleene_and), ("any", kleene_or)):
        conditions = when.get(group)
        if conditions is None or len(conditions) == 0:
            continue  # absent means true
        parts.append(combine([evaluate_condition(c, config, context, flags) for c in conditions]))
    return kleene_and(parts)


def _split_inputs(inputs: Any) -> tuple[Mapping[str, Any], Mapping[str, Any], list[str]]:
    if not isinstance(inputs, Mapping):
        raise ValueError("inputs must be a mapping with config, context and flags")
    unknown = [k for k in inputs if k not in INPUT_KEYS]
    if unknown:
        raise ValueError(f"unknown input keys {unknown!r}; expected config, context, flags")
    config = inputs["config"] if "config" in inputs else {}
    context = inputs["context"] if "context" in inputs else {}
    flags = inputs["flags"] if "flags" in inputs else []
    if not isinstance(config, Mapping):
        raise ValueError("config must be a mapping")
    if not isinstance(context, Mapping):
        raise ValueError("context must be a mapping")
    if not all(isinstance(k, str) for k in config) or not all(isinstance(k, str) for k in context):
        raise ValueError("config and context keys must be strings")
    for where, mapping in (("config", config), ("context", context)):
        for key, value in mapping.items():
            if not isinstance(value, (str, int, float, bool)):
                raise ValueError(f"{where} value of {key!r} must be a string, a number or a boolean")
    if not isinstance(flags, list) or not all(isinstance(f, str) for f in flags):
        raise ValueError("flags must be a list of strings")
    return config, context, flags


def evaluate_rule(rule: Mapping[str, Any], inputs: Any) -> str:
    """violation, no-violation or indeterminate. Raises ValueError for inputs of the wrong shape."""
    config, context, flags = _split_inputs(inputs)
    result = _rule_result(rule, config, context, flags)
    if result is True:
        return VIOLATION
    if result is False:
        return NO_VIOLATION
    return INDETERMINATE


def evaluate_config(
    inputs: Any,
    gate_context: Any,
    rules: list[dict[str, Any]] | None = None,
    *,
    bundle_digest: str | None = None,
) -> dict[str, Any]:
    """Evaluate every rule and return the result in the verdict payload shape.

    An input that does not have the documented shape fails closed (ksre:violation-category/R4): one
    missing-precondition violation, block on tool-execution and repair on proposal, claims unverified.
    The payload carries bundle_digest: the digest of the bundle this package ships with, or the one given.
    """
    digest = bundle.published_digest() if bundle_digest is None else bundle_digest
    gate = verdicts.resolve_gate_context(gate_context)
    try:
        config, context, flags = _split_inputs(inputs)
    except ValueError as exc:
        verdict = verdicts.MISSING_PRECONDITION_VERDICT[gate]
        return {
            "contract_version": verdicts.contract_version(),
            "gate_context": gate,
            "deterministic_verdict": verdict,
            "verdict": verdict,
            "violations": [{"code": MISSING_PRECONDITION, "category": MISSING_PRECONDITION, "message": f"cannot evaluate: {exc}"}],
            "claim_status": verdicts.UNVERIFIED,
            "bundle_digest": digest,
        }
    if rules is None:
        rules = list(_vocabulary.shipped_rules())
    unreadable = verdicts.MISSING_PRECONDITION_VERDICT[gate]

    findings: list[tuple[str, str, dict[str, Any]]] = []
    for rule in rules:
        result = _rule_result(rule, config, context, flags)
        if result is True:
            findings.append(
                (
                    rule["verdict"][gate],
                    rule["id"],
                    {"code": rule["id"], "category": rule["category"], "message": rule["label"], "rule": rule["id"]},
                )
            )
        elif result is None:
            findings.append(
                (
                    unreadable,
                    rule["id"],
                    {
                        "code": MISSING_PRECONDITION,
                        "category": MISSING_PRECONDITION,
                        "message": f"cannot evaluate: {rule['label']}",
                        "rule": rule["id"],
                    },
                )
            )
    findings.sort(key=lambda f: (f[2]["code"], f[2]["rule"]))
    final = verdicts.strictest([f[0] for f in findings]) if findings else verdicts.PASS
    payload: dict[str, Any] = {
        "contract_version": verdicts.contract_version(),
        "gate_context": gate,
        "deterministic_verdict": final,
        "verdict": final,
        "violations": [f[2] for f in findings],
        "bundle_digest": digest,
    }
    if any(f[2]["code"] == MISSING_PRECONDITION for f in findings):
        payload["claim_status"] = verdicts.UNVERIFIED
    return payload

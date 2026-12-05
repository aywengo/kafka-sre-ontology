"""Read the shipped verification vocabulary and config-invariant rules once.

definitions/verification.yaml is the source of truth for the verdict order, the gate
contexts, the failure-mode table, the claim statuses and the violation categories.
Nothing else in the package repeats them as literals. This module imports only
ksre.schemas, so both ksre.verdicts and ksre.config_invariants can depend on it.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from typing import Any

import yaml

from . import schemas

VERDICT_TERM = "ksre:verification-verdict"
CONTEXT_TERM = "ksre:gate-context"
FAILURE_TERM = "ksre:verifier-failure-mode"
CLAIM_TERM = "ksre:claim-evidence-status"
CATEGORY_TERM = "ksre:violation-category"


@dataclass(frozen=True)
class Vocabulary:
    version: str
    verdicts: tuple[str, ...]  # least to most strict
    gate_contexts: tuple[str, ...]  # least to most strict
    failure_modes: tuple[str, ...]
    failure_table: dict[str, dict[str, str]]  # failure mode -> gate context -> verdict
    claim_statuses: tuple[str, ...]
    categories: tuple[str, ...]  # full ids


def _short(identifier: str) -> str:
    return identifier.rsplit("/", 1)[-1]


@cache
def vocabulary() -> Vocabulary:
    path = schemas.definitions_dir() / "verification.yaml"
    with open(path, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle)
    terms = {t["id"]: t for t in doc["terms"]}

    def members(term_id: str) -> tuple[str, ...]:
        return tuple(_short(m["id"]) for m in terms[term_id]["members"])

    verdicts = tuple(terms[VERDICT_TERM]["ordered"])
    contexts = tuple(terms[CONTEXT_TERM]["ordered"])
    cells = terms[VERDICT_TERM]["table"]["cells"]
    return Vocabulary(
        version=str(doc["version"]),
        verdicts=verdicts,
        gate_contexts=contexts,
        failure_modes=members(FAILURE_TERM),
        failure_table={mode: dict(row) for mode, row in cells.items()},
        claim_statuses=members(CLAIM_TERM),
        categories=tuple(m["id"] for m in terms[CATEGORY_TERM]["members"]),
    )


@cache
def _shipped_rules() -> tuple[dict[str, Any], ...]:
    path = schemas.operational_dir() / "config_invariants.yaml"
    with open(path, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle)
    return tuple(doc["config_invariants"])


def shipped_rules() -> tuple[dict[str, Any], ...]:
    """The shipped rules. Callers must not modify them; load_rules returns copies."""
    return _shipped_rules()

"""Reference runner for the parity fixtures in conformance/parity.yaml.

A case is an input, a gate context and the verdict and violation codes every transport of a
verifier must return for it. This module runs one case through the helpers of this package and
reports what it observed. Other transports mirror it.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from . import config_invariants, schemas, verdicts


def conformance_dir() -> Path:
    """The directory that holds the parity fixtures, next to the schema directory."""
    return schemas.schema_dir().parent / "conformance"


def load_cases(path: str | Path | None = None) -> list[dict[str, Any]]:
    """The cases of a parity file (the shipped one by default)."""
    target = Path(path) if path is not None else conformance_dir() / "parity.yaml"
    with open(target, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle)
    if not isinstance(doc, Mapping) or not isinstance(doc.get("parity_cases"), list):
        raise ValueError(f"{target}: not a parity file")
    return list(doc["parity_cases"])


def _observed(result: Mapping[str, Any]) -> dict[str, Any]:
    """The comparable part of a verdict payload. violation_codes are distinct and sorted."""
    observed: dict[str, Any] = {
        "verdict": result["verdict"],
        "violation_codes": sorted({v["code"] for v in result["violations"]}),
        "quarantined": result.get("quarantined", False),
    }
    if "claim_status" in result:
        observed["claim_status"] = result["claim_status"]
    if "failure_mode" in result:
        observed["failure_mode"] = result["failure_mode"]
    return observed


def run_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """Run one case and return what the helpers produce for it."""
    kind, gate, given = case["kind"], case["gate_context"], case["input"]
    if kind == "config":
        return _observed(config_invariants.evaluate_config(given, gate))
    if kind == "verifier-reply":
        if "failure" in given:
            return _observed(verdicts.fail_closed(given["failure"], gate))
        return _observed(verdicts.resolve_reply(given["reply"], gate, expected_digest=given.get("expected_digest")))
    if kind == "operation":
        return _observed(
            verdicts.operation_verdict(
                forbidden_operations=given.get("forbidden_operations"),
                on_violation=given.get("on_violation"),
                redirect_target=given.get("redirect_target"),
                gate_context=gate,
            )
        )
    if kind == "judge":
        try:
            final = verdicts.apply_judge(given["deterministic_verdict"], given["judge_action"])
        except ValueError:
            return {"rejected": True}
        return {"verdict": final}
    raise ValueError(f"unknown case kind {kind!r}")


def check_case(case: Mapping[str, Any]) -> list[str]:
    """The differences between what a case expects and what the helpers produce. Empty when they agree."""
    expect = case["expect"]
    observed = run_case(case)
    differences: list[str] = []
    if expect.get("rejected") is True:
        if observed.get("rejected") is not True:
            differences.append(f"rejected: expected the action to be refused, observed {observed!r}")
        return differences
    if observed.get("rejected") is True:
        return ["rejected: the action was refused but the case does not expect that"]
    if case["kind"] == "judge":
        keys = ["verdict"]  # violation codes are not meaningful for a judge case
    else:
        keys = ["verdict", "violation_codes"] + [k for k in expect if k not in ("verdict", "violation_codes", "rejected")]
    for key in keys:
        want = expect.get(key, [] if key == "violation_codes" else None)
        got = observed.get(key)
        if want != got:
            differences.append(f"{key}: expected {want!r}, observed {got!r}")
    return differences

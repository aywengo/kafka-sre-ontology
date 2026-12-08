"""Reference runner for the parity fixtures in conformance/parity.yaml.

A case (kind config, verifier-reply, operation, judge, action or ownership) is an input, a gate context and the verdict and violation codes every transport of a
verifier must return for it. This module runs one case through the helpers of this package and
reports what it observed. Other transports mirror it.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import actions, config_invariants, ownership, schemas, verdicts
from ._yaml import load_file


def conformance_dir() -> Path:
    """The directory that holds the parity fixtures, next to the schema directory."""
    return schemas.schema_dir().parent / "conformance"


def load_cases(path: str | Path | None = None) -> list[dict[str, Any]]:
    """The cases of a parity file (the shipped one by default)."""
    target = Path(path) if path is not None else conformance_dir() / "parity.yaml"
    doc = load_file(target)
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
    targets = [v["redirect_target"] for v in result["violations"] if "redirect_target" in v]
    if targets:
        observed["redirect_target"] = targets[0]
    return observed


def _operation(given: Mapping[str, Any], gate: Any) -> dict[str, Any]:
    return verdicts.operation_verdict(
        forbidden_operations=given.get("forbidden_operations"),
        on_violation=given.get("on_violation"),
        redirect_target=given.get("redirect_target"),
        gate_context=gate,
    )


def run_case(case: Mapping[str, Any], rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run one case and return what the helpers produce for it.

    Config cases use rules when given, and the shipped rules otherwise."""
    kind, gate, given = case["kind"], case["gate_context"], case["input"]
    if kind == "config":
        return _observed(config_invariants.evaluate_config(given, gate, rules))
    if kind == "verifier-reply":
        if "failure" in given:
            resolved = verdicts.fail_closed(given["failure"], gate)
        else:
            resolved = verdicts.resolve_reply(given["reply"], gate, expected_digest=given.get("expected_digest"))
        if "operation" in given:
            resolved = verdicts.combine_results(_operation(given["operation"], gate), resolved)
        return _observed(resolved)
    if kind == "operation":
        return _observed(_operation(given, gate))
    if kind == "action":
        evaluation = actions.evaluate_action_preconditions(
            None,
            given["action"],
            given["facts"],
            given["now"],
            target=given.get("target"),
            approval=given.get("approval"),
            ownership=given.get("ownership"),
            plan_revision=given.get("plan_revision"),
        )
        return _observed(actions.action_verdict(evaluation, gate))
    if kind == "ownership":
        rule = ownership.operation_rule(
            verb=given["verb"],
            resource_kind=given["resource_kind"],
            api_group=given.get("api_group", ""),
            reconciling_controller=given.get("reconciling_controller"),
            parent_kind=given.get("parent_kind"),
            parent_api_group=given.get("parent_api_group"),
        )
        if rule.status in ("unregistered", "unresolved"):
            why = (
                "the ownership model does not register this workload"
                if rule.status == "unregistered"
                else "fresh evidence does not establish that the operator manages this workload"
            )
            return _observed(verdicts.missing_precondition_verdict(why, gate))
        if rule.status == "prohibited":
            return _observed(
                verdicts.operation_verdict(
                    forbidden_operations=None,
                    on_violation=rule.on_violation,
                    redirect_target=rule.redirect_target,
                    gate_context=gate,
                )
            )
        return _observed(
            verdicts.operation_verdict(forbidden_operations=None, on_violation=None, redirect_target=None, gate_context=gate)
        )
    if kind == "judge":
        try:
            final = verdicts.apply_judge(given["deterministic_verdict"], given["judge_action"])
        except ValueError:
            return {"rejected": True}
        return {"verdict": final}
    raise ValueError(f"unknown case kind {kind!r}")


def check_case(case: Mapping[str, Any], rules: list[dict[str, Any]] | None = None) -> list[str]:
    """The differences between what a case expects and what the helpers produce. Empty when they agree."""
    expect = case["expect"]
    observed = run_case(case, rules)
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

"""action_verdict: the contract that turns an ActionEvaluationResult into a verdict payload."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from ksre import actions, bundle, parity, verdicts
from ksre.actions import ActionEvaluationResult, action_verdict, evaluate_action_preconditions

CONTEXTS = ("tool-execution", "proposal")
P = "ksre:violation-category/"
BY_ID = {c["id"]: c for c in parity.load_cases()}
APPROVAL_STATUSES = {"requires_approval", "approval_mismatch", "approval_expired"}


def given(name: str) -> dict[str, Any]:
    return copy.deepcopy(BY_ID[f"ksre:parity/{name}-tool-execution"]["input"])


def evaluate(inp: dict[str, Any], **override: Any) -> ActionEvaluationResult:
    inp = {**inp, **override}
    return evaluate_action_preconditions(
        None,
        inp["action"],
        inp["facts"],
        inp["now"],
        target=inp.get("target"),
        approval=inp.get("approval"),
        ownership=inp.get("ownership"),
        plan_revision=inp.get("plan_revision"),
    )


def result(status: str, basis: str = "", unverified: list[str] | None = None) -> ActionEvaluationResult:
    # An observed failure lists the precondition that failed (the verdict does not trust the status alone).
    failed = ["A precondition did not hold"] if basis == "observed-evidence" else []
    return ActionEvaluationResult(
        action_id="ksre:action/example", status=status, unverified_checks=unverified or [], failure_basis=basis,
        failed_preconditions=failed,
    )


def codes(payload: dict[str, Any]) -> list[str]:
    return [v["code"] for v in payload["violations"]]


# (result, codes, tool-execution verdict, proposal verdict, claim_status or None)
ROWS = [
    (result("ready_for_execution"), [], "pass", "pass", "observed"),
    (result("requires_approval"), ["approval-required"], "escalate", "escalate", "observed"),
    (result("approval_mismatch"), ["approval-required"], "escalate", "escalate", "observed"),
    (result("approval_expired"), ["approval-required"], "escalate", "escalate", "observed"),
    (result("blocked_precondition", "observed-evidence"), ["precondition-failed"], "block", "repair", "observed"),
    (
        result("blocked_precondition", "observed-evidence", ["Per-partition survivor inventory is unverified"]),
        ["missing-precondition", "precondition-failed"], "block", "repair", "unverified",
    ),
    (result("blocked_precondition", "target-shape"), ["missing-precondition"], "block", "repair", "unverified"),
    (result("blocked_precondition", "ownership-invariant"), ["ownership-violation"], "block", "block", None),
    (result("blocked_precondition", ""), ["missing-precondition"], "block", "repair", "unverified"),
    (result("blocked_precondition", "something-else"), ["missing-precondition"], "block", "repair", "unverified"),
    (result("blocked_by_ownership"), ["ownership-violation"], "block", "block", None),
    (result("preconditions_unmet"), ["missing-precondition"], "block", "repair", "unverified"),
    (result("pending_gateway_verification"), ["missing-precondition"], "block", "repair", "unverified"),
    (result("pending_verification"), ["missing-precondition"], "block", "repair", "unverified"),
    (result("some-future-status"), ["missing-precondition"], "block", "repair", "unverified"),
    (result(""), ["missing-precondition"], "block", "repair", "unverified"),
]


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("row", ROWS, ids=[f"{r[0].status or 'empty'}-{r[0].failure_basis or 'nobasis'}-{len(r[0].unverified_checks)}" for r in ROWS])
def test_every_row_of_the_mapping(row, gate):
    res, want_codes, tool, proposal, claim = row
    payload = action_verdict(res, gate)
    assert verdicts.check_payload(payload).ok
    assert payload["gate_context"] == gate
    assert codes(payload) == sorted(P + c for c in want_codes)
    assert payload["verdict"] == payload["deterministic_verdict"] == (tool if gate == "tool-execution" else proposal)
    assert payload.get("claim_status") == claim
    assert "failure_mode" not in payload
    assert not any("redirect_target" in v for v in payload["violations"])
    assert [v["code"] for v in payload["violations"]] == sorted(v["code"] for v in payload["violations"])
    assert payload["contract_version"] == verdicts.contract_version()


@pytest.mark.parametrize("gate", CONTEXTS)
def test_only_ready_for_execution_passes(gate):
    for row in ROWS:
        payload = action_verdict(row[0], gate)
        assert (payload["verdict"] == "pass") == (row[0].status == "ready_for_execution")


@pytest.mark.parametrize("junk", [None, "ready_for_execution", {"status": "ready_for_execution"}, 7, object(), [result("ready_for_execution")]])
@pytest.mark.parametrize("gate", CONTEXTS)
def test_a_non_result_is_missing_precondition(junk, gate):
    payload = action_verdict(junk, gate)  # type: ignore[arg-type]
    assert verdicts.check_payload(payload).ok
    assert codes(payload) == [P + "missing-precondition"]
    assert payload["verdict"] == ("block" if gate == "tool-execution" else "repair")
    assert payload["claim_status"] == "unverified"


@pytest.mark.parametrize("gate", ["http", "", None, 3, "Proposal"])
def test_an_unknown_gate_context_is_handled_as_tool_execution(gate):
    payload = action_verdict(result("approval_expired"), gate)
    assert payload["gate_context"] == "tool-execution"
    assert payload["verdict"] == "escalate"
    payload = action_verdict(result("preconditions_unmet"), gate)
    assert payload["gate_context"] == "tool-execution" and payload["verdict"] == "block"


def test_a_payload_that_fails_the_check_is_malformed_reply():
    payload = action_verdict(result("ready_for_execution"), "proposal", bundle_digest="not-a-digest")
    assert payload["failure_mode"] == "malformed-reply"
    assert payload["verdict"] != "pass"
    assert payload["bundle_digest"] == "not-a-digest"


def test_a_bad_check_never_raises(monkeypatch):
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(actions.verdicts, "required_verdict", boom)
    payload = action_verdict(result("requires_approval"), "tool-execution")
    assert payload["failure_mode"] == "malformed-reply"
    assert payload["verdict"] == "block"


def test_bundle_digest_is_stamped_and_can_be_overridden():
    assert action_verdict(result("ready_for_execution"), "proposal")["bundle_digest"] == bundle.published_digest()
    pinned = "sha256:" + "a" * 64
    for res in (result("ready_for_execution"), result("blocked_by_ownership"), result("requires_approval")):
        assert action_verdict(res, "tool-execution", bundle_digest=pinned)["bundle_digest"] == pinned


def test_messages_carry_no_evidence_values():
    res = ActionEvaluationResult(
        action_id="ksre:action/example",
        status="blocked_precondition",
        failure_basis="observed-evidence",
        failed_preconditions=["partition topic-secret-name has one replica"],
        unverified_checks=["something about example-a"],
    )
    for violation in action_verdict(res, "tool-execution")["violations"]:
        assert "topic-secret-name" not in violation["message"] and "example-a" not in violation["message"]


# --- failure_basis ----------------------------------------------------------------------------------


def test_failure_basis_is_set_at_the_three_sites_and_empty_elsewhere():
    assert evaluate(given("action-target-kind-mismatch")).failure_basis == "target-shape"
    assert evaluate(given("action-overwrite-ca-secret")).failure_basis == "ownership-invariant"
    assert evaluate(given("action-delete-broker-pvc-failed-no-approval")).failure_basis == "observed-evidence"
    for name, status in (
        ("action-delete-broker-pvc-approval-required", "requires_approval"),
        ("action-delete-broker-pvc-approved", "ready_for_execution"),
        ("action-delete-broker-pvc-approval-expired", "approval_expired"),
        ("action-delete-broker-pvc-approval-other-target", "approval_mismatch"),
        ("action-delete-broker-pvc-missing-evidence-no-approval", "preconditions_unmet"),
        ("action-delete-broker-pvc-ownership-not-cleared", "pending_gateway_verification"),
        ("action-unknown-action", "preconditions_unmet"),
        ("action-blocked-by-ownership", "blocked_by_ownership"),
    ):
        res = evaluate(given(name))
        assert res.status == status, name
        assert res.failure_basis == "", name
    assert ActionEvaluationResult(action_id="x", status="ready_for_execution").failure_basis == ""


# --- end to end with the evaluator ------------------------------------------------------------------


@pytest.mark.parametrize("gate", CONTEXTS)
def test_end_to_end_payloads_pass_the_check(gate):
    for case_id, case in BY_ID.items():
        if case["kind"] != "action" or case["gate_context"] != gate:
            continue
        assert verdicts.check_payload(action_verdict(evaluate(case["input"]), gate)).ok, case_id


def test_an_approval_status_needs_every_precondition_verified_and_ownership_cleared():
    full = given("action-delete-broker-pvc-approved")
    assert evaluate(full).status == "ready_for_execution"

    # Without plan_revision ownership cannot be cleared: never an approval status, even with a valid approval.
    omitted = {k: v for k, v in full.items() if k != "plan_revision"}
    for no_revision in (omitted, {**full, "plan_revision": ""}, {**full, "plan_revision": None}):
        res = evaluate(no_revision)
        assert res.status == "pending_gateway_verification"
        assert res.status not in APPROVAL_STATUSES
        payload = action_verdict(res, "tool-execution")
        assert codes(payload) == [P + "missing-precondition"]
        assert payload["verdict"] == "block"

    # A failed or missing precondition with no approval is not an approval status.
    for name in (
        "action-delete-broker-pvc-failed-no-approval",
        "action-delete-broker-pvc-missing-evidence-no-approval",
        "action-delete-broker-pvc-ownership-not-cleared",
        "action-target-kind-mismatch",
        "action-unknown-action",
    ):
        inp = given(name)
        inp.pop("approval", None)
        assert evaluate(inp).status not in APPROVAL_STATUSES, name


@pytest.mark.parametrize("action", ["ksre:action/reset-consumer-offsets", "ksre:action/restart-broker", "ksre:action/delete-topic"])
def test_unverified_checks_stay_missing_precondition(action):
    """An action with an unverified check (no evaluator, or an unverified approval check) is never approval-required."""
    doc = actions.load_actions_doc()
    entry = next(a for a in doc["actions"] if a["id"] == action)
    facts = [
        {"id": f"ksre:fact/{i}", "evidence_ref": {"collector_id": c}, "observed_at": "2026-11-29T22:26:00Z", "max_age_seconds": 600}
        for i, c in enumerate(entry.get("required_collectors", []))
    ]
    res = evaluate_action_preconditions(None, action, facts, "2026-11-29T22:30:00Z", plan_revision="rev-1")
    assert res.status not in APPROVAL_STATUSES
    assert res.status != "ready_for_execution"
    payload = action_verdict(res, "proposal")
    assert P + "approval-required" not in codes(payload)
    assert verdicts.check_payload(payload).ok


# --- the status is not trusted alone (ksre:violation-category/R8) -----------------------------------------


def listed(status: str, basis: str = "", **lists: list[str]) -> ActionEvaluationResult:
    return ActionEvaluationResult(action_id="ksre:action/example", status=status, failure_basis=basis, **lists)


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("status", ["requires_approval", "approval_mismatch", "approval_expired", "ready_for_execution"])
@pytest.mark.parametrize("field", ["failed_preconditions", "missing_preconditions", "unverified_checks"])
def test_pass_and_approval_required_need_empty_failed_missing_and_unverified_lists(status, field, gate):
    payload = action_verdict(listed(status, **{field: ["a listed problem"]}), gate)
    assert verdicts.check_payload(payload).ok
    assert codes(payload) == [P + "missing-precondition"]
    assert payload["claim_status"] == "unverified"
    assert payload["verdict"] == ("block" if gate == "tool-execution" else "repair")


@pytest.mark.parametrize("gate", CONTEXTS)
def test_ready_for_execution_with_write_authority_is_missing_precondition(gate):
    res = ActionEvaluationResult(action_id="ksre:action/example", status="ready_for_execution", grants_write_authority=True)
    payload = action_verdict(res, gate)
    assert codes(payload) == [P + "missing-precondition"] and payload["verdict"] != "pass"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_observed_precondition_failed_needs_a_listed_failed_precondition(gate):
    payload = action_verdict(listed("blocked_precondition", "observed-evidence"), gate)
    assert codes(payload) == [P + "missing-precondition"]
    assert payload["claim_status"] == "unverified"
    kept = action_verdict(listed("blocked_precondition", "observed-evidence", failed_preconditions=["x"]), gate)
    assert codes(kept) == [P + "precondition-failed"] and kept["claim_status"] == "observed"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_a_clean_ready_or_approval_result_still_maps_as_before(gate):
    assert action_verdict(listed("ready_for_execution", verified_preconditions=["v"]), gate)["verdict"] == "pass"
    payload = action_verdict(listed("requires_approval", verified_preconditions=["v"]), gate)
    assert codes(payload) == [P + "approval-required"] and payload["verdict"] == "escalate"

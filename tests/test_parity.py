"""The shared parity fixtures and their reference runner (src/ksre/parity.py)."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from ksre import cli, parity, schemas, validate

ROOT = Path(__file__).parent.parent
DEFINITIONS = ROOT / "definitions"
OPERATIONAL = ROOT / "operational"
CONFORMANCE = ROOT / "conformance"
PARITY_FILE = CONFORMANCE / "parity.yaml"
CASES = parity.load_cases()
BY_ID = {c["id"]: c for c in CASES}
CONTEXTS = ("tool-execution", "proposal")


# Cases whose gate context is not a member. They are handled as tool-execution (R8) and are not paired.
UNKNOWN_GATE_CASES = {
    "ksre:parity/unknown-gate-context-config-isr-exceeds": "http",
    "ksre:parity/unknown-gate-context-config-isr-unknown-replication-factor": "",
    "ksre:parity/unknown-gate-context-reply-failure-timeout": "http",
    "ksre:parity/unknown-gate-context-reply-valid-pass": "http",
    "ksre:parity/unknown-gate-context-reply-names-the-unknown-context": "http",
}


def base_name(case_id: str) -> str:
    for gate in CONTEXTS:
        if case_id.endswith("-" + gate):
            return case_id[: -len(gate) - 1]
    raise AssertionError(f"case id {case_id!r} does not end with a gate context")


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_every_shipped_case_agrees_with_the_helpers(case):
    assert parity.check_case(case) == []


def test_case_ids_are_unique_and_keyed_by_gate_context_not_transport():
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    for case in CASES:
        assert case["id"].startswith("ksre:parity/")
        if case["id"] in UNKNOWN_GATE_CASES:
            assert case["gate_context"] == UNKNOWN_GATE_CASES[case["id"]]
            continue
        assert case["id"].endswith("-" + case["gate_context"])
        assert case["gate_context"] in CONTEXTS
        for transport in ("stdio", "http", "hook", "mcp"):
            assert transport not in case["id"].split("/", 1)[1].split("-")


def test_violation_codes_are_sorted_and_distinct():
    for case in CASES:
        codes = case["expect"].get("violation_codes", [])
        assert codes == sorted(set(codes)), case["id"]


def test_the_file_uses_no_forbidden_top_level_key():
    doc = yaml.safe_load(PARITY_FILE.read_text(encoding="utf-8"))
    assert set(doc) == {"version", "namespace", "parity_cases"}
    assert doc["version"] == "0.4.0"
    assert not set(doc) & {"cases", "facts", "target", "actions", "collectors", "tiers", "resources"}


def test_parity_file_is_valid_against_its_schema():
    doc = yaml.safe_load(PARITY_FILE.read_text(encoding="utf-8"))
    assert list(schemas.validator(schemas.PARITY).iter_errors(doc)) == []


# --- coverage of contract section 8 ------------------------------------------------------------------

REQUIRED_CONFIG = [
    "isr-exceeds", "isr-equals-3-3", "isr-equals-1-1", "isr-ok-2-of-3", "isr-unknown-replication-factor",
    "throttle-absent", "throttle-zero", "throttle-zero-string", "throttle-positive",
    "unclean-true", "unclean-true-string", "unclean-false",
    "zookeeper-config-kraft", "zookeeper-config-both", "zookeeper-config-zookeeper", "zookeeper-config-mode-absent",
    "zookeeper-flag-kraft", "zookeeper-flag-both", "zookeeper-flag-zookeeper", "zookeeper-flag-mode-absent",
    "zookeeper-flag-attached-value", "zookeeper-flag-longer-name",
    "process-roles-zookeeper-mode", "strimzi-v1beta1", "strimzi-v1alpha1", "clean-config",
]
REQUIRED_REPLY = [
    "failure-timeout", "failure-verifier-unreachable", "failure-malformed-reply", "failure-unknown-schema-or-version",
    "reply-unverified-verdict", "reply-unknown-violation-code", "reply-unknown-contract-version-0-2-0", "reply-unknown-contract-version-0-3-0", "reply-unknown-contract-version-0-5-0",
    "reply-judge-downgrades-block-to-pass", "reply-judge-downgrades-repair-to-pass", "reply-judge-pass-to-escalate",
    "reply-missing-contract-version", "reply-gate-context-mismatch",
]
REQUIRED_APPROVAL_AND_PRECONDITION = [
    "reply-approval-required-escalate", "reply-approval-required-pass", "reply-approval-required-unverified",
    "reply-approval-required-block",
    "reply-precondition-failed-observed", "reply-precondition-failed-repair", "reply-precondition-failed-escalate",
    "reply-precondition-failed-no-claim-status", "reply-precondition-failed-cited",
    "reply-precondition-failed-and-missing-precondition", "reply-precondition-failed-and-missing-precondition-observed",
    "reply-precondition-failed-with-redirect",
    "reply-approval-required-and-missing-precondition", "reply-approval-required-and-precondition-failed",
    "reply-approval-required-no-claim-status", "reply-approval-required-cited",
]
REQUIRED_ACTION = [
    "action-delete-broker-pvc-approval-required", "action-delete-broker-pvc-approved",
    "action-delete-broker-pvc-approval-expired", "action-delete-broker-pvc-approval-other-target",
    "action-delete-broker-pvc-approval-without-approver", "action-delete-broker-pvc-missing-evidence-no-approval",
    "action-delete-broker-pvc-failed-no-approval", "action-delete-broker-pvc-failed-approved",
    "action-delete-broker-pvc-ownership-not-cleared", "action-target-kind-mismatch", "action-unknown-action",
    "action-blocked-by-ownership", "action-overwrite-ca-secret",
    "action-restart-broker-ready",
    "action-restart-broker-declared-cluster-match",
    "action-restart-broker-isr-other-cluster",
    "action-restart-broker-isr-both-clusters",
    "action-restart-broker-isr-own-cluster-under-replicated",
    "action-restart-broker-isr-without-identity",
    "action-restart-broker-identity-from-owner-chain",
    "action-restart-broker-identity-from-node-pool-label",
    "action-restart-broker-owner-chain-isr-other-cluster",
    "action-restart-broker-identity-unresolved",
    "action-restart-broker-no-ownership-evidence",
    "action-restart-broker-identity-stale",
    "action-restart-broker-identity-conflict",
    "action-restart-broker-declared-cluster-mismatch",
    "action-restart-broker-isr-on-other-cluster-pod-claims-own-cluster",
    "action-restart-broker-isr-identity-from-object-label",
    "action-restart-broker-health-other-cluster-healthy",
    "action-restart-broker-health-other-cluster-restarting",
    "action-restart-broker-health-without-identity",
    "action-restart-broker-unidentified-peer-degraded",
    "action-restart-broker-unidentified-isr-under-replicated",
    "action-restart-broker-conflicting-peer-restarting",
    "action-restart-broker-contradicting-isr-identity",
    "action-restart-broker-stated-cluster-contradicts-observed",
    "action-restart-broker-self-contradicting-evidence",
    "action-restart-broker-kafkacluster-kind-same-cluster",
    "action-restart-broker-unidentified-evidence-beside-failed-precondition",
    "action-restart-broker-malformed-stated-cluster",
    "action-restart-broker-isr-stated-cluster-contradicts-observed",
    "action-restart-broker-isr-self-contradicting-evidence",
    "action-restart-broker-malformed-peer-owner-reference",
    "action-restart-broker-malformed-target-identity",
    "action-restart-broker-ownership-stated-cluster-disagrees",
    "action-restart-broker-owner-chain-stated-cluster-disagrees",
    "action-delete-broker-pvc-approval-unverified-and-expired",
    "action-delete-broker-pvc-approval-unverified-and-mismatched",
    "action-patch-gitops-managed-cr-telemetry-r3",
]
REQUIRED_OWNERSHIP = (
    [f"ownership-statefulset-{v}" for v in ("patch", "delete", "scale", "rollout", "edit", "apply", "replace", "set", "lower-case-kind", "no-group", "get", "other-group", "other-group-get", "no-reconciler", "other-reconciler", "update", "deletecollection", "rollout-status", "rollout-history", "rollout-restart")]
    + [f"ownership-strimzipodset-{v}" for v in ("patch", "delete", "edit", "scale", "apply", "replace", "set", "rollout", "annotate", "other-group", "update", "deletecollection", "other-reconciler", "label", "other-group-get", "rollout-status", "rollout-history", "rollout-restart", "parent-kafka", "parent-nodepool")]
    + ["ownership-unregistered-kind", "ownership-pvc-delete", "ownership-kafka-patch"]
)
REQUIRED_OPERATION = ["operation-forbidden-only", "operation-redirect-only", "operation-forbidden-and-redirect"]
JUDGE_TABLE = [f"judge-{d}-{a}" for d in ("pass", "escalate", "repair", "block") for a in ("none", "annotate", "escalate")]


@pytest.mark.parametrize("name", REQUIRED_CONFIG + REQUIRED_REPLY + REQUIRED_APPROVAL_AND_PRECONDITION + REQUIRED_OPERATION + REQUIRED_ACTION + REQUIRED_OWNERSHIP + JUDGE_TABLE)
@pytest.mark.parametrize("gate", CONTEXTS)
def test_required_coverage_is_present_in_both_gate_contexts(name, gate):
    assert f"ksre:parity/{name}-{gate}" in BY_ID


def test_every_case_exists_for_both_gate_contexts():
    # Wherever the two verdicts of a rule differ (block against repair) a pair is needed; every case is paired.
    groups: dict[str, set[str]] = {}
    for case in CASES:
        if case["id"] in UNKNOWN_GATE_CASES:
            continue
        groups.setdefault(base_name(case["id"]), set()).add(case["gate_context"])
    assert all(gates == set(CONTEXTS) for gates in groups.values()), {k: v for k, v in groups.items() if v != set(CONTEXTS)}


def test_config_cases_where_the_contexts_differ_expect_block_then_repair():
    differing = 0
    for case in CASES:
        if case["kind"] != "config" or case["gate_context"] != "tool-execution":
            continue
        other = BY_ID[case["id"].replace("-tool-execution", "-proposal")]
        if case["expect"]["verdict"] != other["expect"]["verdict"]:
            differing += 1
            assert (case["expect"]["verdict"], other["expect"]["verdict"]) == ("block", "repair"), case["id"]
    assert differing >= 15


def test_every_failure_mode_is_expected_somewhere_with_the_right_quarantine():
    seen: dict[tuple[str, str], bool] = {}
    for case in CASES:
        expect = case["expect"]
        if case["gate_context"] not in CONTEXTS:
            continue
        if "failure_mode" in expect:
            seen[(expect["failure_mode"], case["gate_context"])] = expect["quarantined"]
    assert seen == {
        ("unknown-schema-or-version", "tool-execution"): False,
        ("unknown-schema-or-version", "proposal"): False,
        ("malformed-reply", "tool-execution"): False,
        ("malformed-reply", "proposal"): True,
        ("timeout", "tool-execution"): False,
        ("timeout", "proposal"): True,
        ("verifier-unreachable", "tool-execution"): False,
        ("verifier-unreachable", "proposal"): True,
    }


def test_the_judge_table_has_the_expected_verdicts():
    expected = {
        "pass": {"none": "pass", "annotate": "pass", "escalate": "escalate"},
        "escalate": {"none": "escalate", "annotate": "escalate", "escalate": "escalate"},
        "repair": {"none": "repair", "annotate": "repair", "escalate": "repair"},
        "block": {"none": "block", "annotate": "block", "escalate": "block"},
    }
    for det, row in expected.items():
        for action, verdict in row.items():
            for gate in CONTEXTS:
                case = BY_ID[f"ksre:parity/judge-{det}-{action}-{gate}"]
                assert case["kind"] == "judge"
                assert case["input"] == {"deterministic_verdict": det, "judge_action": None if action == "none" else action}
                assert case["expect"] == {"verdict": verdict}


def test_refused_judge_actions_are_covered():
    rejected = [c for c in CASES if c["expect"].get("rejected")]
    assert {c["input"]["judge_action"] for c in rejected} == {"pass", "repair", "block", "downgrade", ""}
    assert all(c["kind"] == "judge" for c in rejected)


def test_kinds_present():
    assert {c["kind"] for c in CASES} == {"config", "verifier-reply", "operation", "judge", "action", "ownership"}


def test_precedence_cases_expect_block_without_a_redirect():
    for gate in CONTEXTS:
        forbidden_and_redirect = BY_ID[f"ksre:parity/operation-forbidden-and-redirect-{gate}"]
        assert forbidden_and_redirect["input"]["redirect_target"]
        assert forbidden_and_redirect["expect"]["verdict"] == "block"
        redirect_only = BY_ID[f"ksre:parity/operation-redirect-only-{gate}"]
        assert redirect_only["expect"]["verdict"] == "repair"


# --- the runner ---------------------------------------------------------------------------------------------


def test_a_wrong_expectation_is_reported():
    case = copy.deepcopy(BY_ID["ksre:parity/isr-exceeds-tool-execution"])
    case["expect"]["verdict"] = "repair"
    differences = parity.check_case(case)
    assert differences == ["verdict: expected 'repair', observed 'block'"]


def test_wrong_codes_and_extra_keys_are_reported():
    case = copy.deepcopy(BY_ID["ksre:parity/isr-unknown-replication-factor-proposal"])
    case["expect"]["violation_codes"] = ["ksre:violation-category/verifier-failure"]
    case["expect"]["quarantined"] = True
    case["expect"]["claim_status"] = "observed"
    differences = parity.check_case(case)
    assert len(differences) == 3
    assert any(d.startswith("violation_codes:") for d in differences)
    assert any(d.startswith("quarantined:") for d in differences)
    assert any(d.startswith("claim_status:") for d in differences)


def test_a_refused_action_is_compared():
    case = copy.deepcopy(BY_ID["ksre:parity/judge-block-refused-pass-tool-execution"])
    assert parity.run_case(case) == {"rejected": True}
    case["expect"] = {"verdict": "block"}
    assert parity.check_case(case)
    accepted = copy.deepcopy(BY_ID["ksre:parity/judge-block-none-tool-execution"])
    accepted["expect"] = {"rejected": True}
    assert parity.check_case(accepted)


def test_run_case_reports_what_it_observed():
    assert parity.run_case(BY_ID["ksre:parity/failure-timeout-proposal"]) == {
        "verdict": "repair",
        "violation_codes": ["ksre:violation-category/verifier-failure"],
        "quarantined": True,
        "claim_status": "unverified",
        "failure_mode": "timeout",
    }
    assert parity.run_case(BY_ID["ksre:parity/isr-ok-2-of-3-proposal"]) == {
        "verdict": "pass",
        "violation_codes": [],
        "quarantined": False,
    }


def test_load_cases_rejects_another_file_shape(tmp_path):
    path = tmp_path / "x.yaml"
    path.write_text("cases: []\n", encoding="utf-8")
    with pytest.raises(ValueError):
        parity.load_cases(path)


def test_unknown_kind_raises():
    with pytest.raises(ValueError):
        parity.run_case({"kind": "mystery", "gate_context": "proposal", "input": {}})


# --- validate --conformance ---------------------------------------------------------------------------------


def write_parity(tmp_path: Path, cases: list[dict[str, Any]]) -> Path:
    path = tmp_path / "parity.yaml"
    path.write_text(yaml.safe_dump({"version": "0.4.0", "namespace": "ksre", "parity_cases": cases}, sort_keys=False), encoding="utf-8")
    return path


def test_shipped_parity_file_is_clean_under_validate():
    res = validate.run(DEFINITIONS, None, OPERATIONAL, CONFORMANCE)
    assert not res.problems, "\n".join(str(p) for p in res.problems)
    assert res.parity_cases == len(CASES) == 613


def test_validate_run_without_conformance_still_works():
    res = validate.run(DEFINITIONS, None, OPERATIONAL)
    assert not res.problems
    assert res.parity_cases == 0


def test_cli_summary_counts_parity_cases(capsys):
    args = ["validate", "--definitions", str(DEFINITIONS), "--operational", str(OPERATIONAL), "--conformance", str(CONFORMANCE)]
    assert cli.main(args) == 0
    assert capsys.readouterr().out.strip() == "ok: 12 terms in 2 definitions file(s); 5 operational file(s); 613 parity case(s)"


def test_cli_conformance_accepts_a_single_file(capsys):
    assert cli.main(["validate", "--definitions", str(DEFINITIONS), "--conformance", str(PARITY_FILE)]) == 0
    assert "613 parity case(s)" in capsys.readouterr().out


def test_duplicate_case_id_is_a_problem(tmp_path):
    case = copy.deepcopy(CASES[0])
    write_parity(tmp_path, [case, copy.deepcopy(case)])
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert any("duplicate parity case id" in p for p in problems)


def test_duplicate_case_id_across_files_is_a_problem(tmp_path):
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text(
            yaml.safe_dump({"version": "0.4.0", "namespace": "ksre", "parity_cases": [copy.deepcopy(CASES[0])]}), encoding="utf-8"
        )
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert any("duplicate parity case id" in p for p in problems)


def test_unknown_violation_code_is_a_problem(tmp_path):
    case = copy.deepcopy(CASES[0])
    case["expect"]["violation_codes"] = ["ksre:config-invariant/made-up"]
    write_parity(tmp_path, [case])
    problems = [str(p) for p in validate.run(DEFINITIONS, None, OPERATIONAL, tmp_path).problems]
    assert any("unknown violation code 'ksre:config-invariant/made-up'" in p for p in problems)


def test_unsorted_codes_are_a_problem(tmp_path):
    case = copy.deepcopy(BY_ID["ksre:parity/operation-secret-read-proposal"])
    case["expect"]["violation_codes"] = list(reversed(case["expect"]["violation_codes"]))
    write_parity(tmp_path, [case])
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert any("not sorted" in p for p in problems)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c["expect"].update(verdict="unverified"),
        lambda c: c.update(gate_context=5),
        lambda c: c["expect"].update(failure_mode="exploded"),
        lambda c: c["expect"].update(claim_status="observed"),
        lambda c: c.update(kind="mystery"),
        lambda c: c.update(id="ksre:parity/Bad Id"),
        lambda c: c.update(extra=1),
        lambda c: c["expect"].pop("violation_codes"),
    ],
)
def test_bad_words_and_shapes_are_problems(tmp_path, mutate):
    case = copy.deepcopy(BY_ID["ksre:parity/failure-timeout-proposal"])
    mutate(case)
    write_parity(tmp_path, [case])
    assert validate.run(DEFINITIONS, None, None, tmp_path).problems


def test_judge_input_words_are_checked_against_the_verdict_term(tmp_path):
    case = copy.deepcopy(BY_ID["ksre:parity/judge-pass-none-proposal"])
    case["input"]["deterministic_verdict"] = "maybe"
    write_parity(tmp_path, [case])
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert any("'maybe' is not a member of ksre:verification-verdict" in p for p in problems)


def test_a_missing_conformance_path_is_a_problem(tmp_path):
    assert validate.run(DEFINITIONS, None, None, tmp_path / "nope").problems
    assert validate.run(DEFINITIONS, None, None, tmp_path).problems  # an empty directory


# --- coverage of the fail-closed, digest, quarantine, operation, domain and number-reading rules ---------------------------

FAIL_CLOSED_NAMES = [
    "reply-weak-repair-zookeeper-flag", "reply-weak-escalate-zookeeper-flag", "reply-weak-repair-strimzi",
    "reply-weak-escalate-strimzi", "reply-weak-repair-missing-precondition", "reply-weak-escalate-missing-precondition",
    "reply-weak-repair-verifier-failure-without-mode", "reply-weak-repair-unknown-schema-without-mode", "reply-stricter-than-required",
    "reply-judge-escalation-dropped", "reply-judge-escalate-on-repair-kept",
    "reply-digest-absent", "reply-digest-mismatch", "reply-digest-equal", "reply-digest-mismatch-and-extra-property",
    "reply-digest-mismatch-and-unknown-version",
    "reply-forbidden-with-redirect", "reply-forbidden-beside-a-redirect-violation", "reply-forbidden-block-valid",
    "reply-quarantined-pass", "reply-quarantined-without-claim-status", "reply-quarantined-repair-unverified",
    "reply-valid-failure-payload", "reply-failure-mode-wrong-code", "reply-failure-mode-extra-code", "reply-failure-mode-missing-claim-status",
    "reply-leading-zero-patch-version", "reply-leading-zero-minor-version", "reply-leading-zero-major-version",
    "reply-claims-derivation-cycle", "reply-claims-derivation-from-unverified", "reply-claims-valid-chain",
    "operation-deny-and-redirect-to-cr", "operation-redirect-target-only", "operation-unknown-on-violation",
    "operation-on-violation-uppercase", "operation-on-violation-leading-space", "operation-on-violation-empty",
    "operation-on-violation-boolean", "operation-on-violation-mapping", "operation-redirect-target-number",
    "operation-redirect-target-empty", "operation-deny-with-number-target",
    "zookeeper-config-mode-capitalised", "zookeeper-config-mode-combined", "zookeeper-config-mode-empty",
    "zookeeper-config-mode-boolean", "zookeeper-flag-mode-empty", "process-roles-mode-capitalised", "unrecognised-mode-no-keys",
    "isr-equals-float-integral", "isr-float-with-fraction", "isr-at-integer-bound", "isr-above-integer-bound",
    "throttle-zero-float", "throttle-zero-padded", "throttle-above-integer-bound",
    "input-flags-as-string", "input-unknown-top-level-key", "input-config-not-a-mapping",
]


@pytest.mark.parametrize("name", FAIL_CLOSED_NAMES)
@pytest.mark.parametrize("gate", CONTEXTS)
def test_fail_closed_cases_are_present_in_both_gate_contexts(name, gate):
    assert f"ksre:parity/{name}-{gate}" in BY_ID


def test_unknown_gate_context_cases_cover_config_and_reply():
    assert {BY_ID[i]["kind"] for i in UNKNOWN_GATE_CASES} == {"config", "verifier-reply"}
    assert BY_ID["ksre:parity/unknown-gate-context-config-isr-exceeds"]["expect"]["verdict"] == "block"
    assert BY_ID["ksre:parity/unknown-gate-context-reply-failure-timeout"]["expect"]["quarantined"] is False


def test_digest_cases_carry_the_pinned_digest():
    for gate in CONTEXTS:
        for name, verdict, mode in (("absent", None, "unknown-schema-or-version"), ("mismatch", None, "unknown-schema-or-version"), ("equal", "pass", None)):
            case = BY_ID[f"ksre:parity/reply-digest-{name}-{gate}"]
            assert case["input"]["expected_digest"] == "sha256:" + "a" * 64
            assert case["expect"].get("failure_mode") == mode


def test_judge_cases_carry_no_violation_codes_and_are_not_compared_on_them():
    judge = [c for c in CASES if c["kind"] == "judge"]
    assert len(judge) == 44
    for case in judge:
        assert set(case["expect"]) <= {"verdict", "rejected"}, case["id"]
    case = copy.deepcopy(BY_ID["ksre:parity/judge-pass-escalate-proposal"])
    case["expect"]["violation_codes"] = ["ksre:violation-category/forbidden-operation"]
    assert parity.check_case(case) == []
    assert parity.run_case(BY_ID["ksre:parity/judge-pass-escalate-proposal"]) == {"verdict": "escalate"}


def test_config_inputs_of_the_wrong_shape_are_accepted_by_the_schema():
    for name in ("input-flags-as-string", "input-unknown-top-level-key", "input-config-not-a-mapping"):
        for gate in CONTEXTS:
            case = BY_ID[f"ksre:parity/{name}-{gate}"]
            assert case["expect"]["claim_status"] == "unverified"
            assert case["expect"]["violation_codes"] == ["ksre:violation-category/missing-precondition"]
            assert case["expect"]["verdict"] == ("block" if gate == "tool-execution" else "repair")


def test_the_claim_cases_cover_the_three_claim_rules():
    for gate in CONTEXTS:
        assert BY_ID[f"ksre:parity/reply-claims-derivation-cycle-{gate}"]["expect"]["failure_mode"] == "malformed-reply"
        assert BY_ID[f"ksre:parity/reply-claims-derivation-from-unverified-{gate}"]["expect"]["failure_mode"] == "malformed-reply"
        valid = BY_ID[f"ksre:parity/reply-claims-valid-chain-{gate}"]
        assert valid["expect"] == {"verdict": "pass", "violation_codes": []}
        assert [c["status"] for c in valid["input"]["reply"]["claims"]] == ["observed", "inferred"]


# --- shared loader: duplicate keys ----------------------------------------------------------------------------------


def test_load_cases_refuses_a_duplicate_key(tmp_path):
    path = tmp_path / "parity.yaml"
    path.write_text('version: "0.4.0"\nnamespace: ksre\nparity_cases: []\nparity_cases: []\n', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate key 'parity_cases'"):
        parity.load_cases(path)


def test_load_cases_refuses_a_duplicate_key_inside_a_case(tmp_path):
    path = tmp_path / "parity.yaml"
    path.write_text("parity_cases:\n  - id: a\n    expect: {verdict: pass, verdict: block}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate key 'verdict'"):
        parity.load_cases(path)


# --- config cases run with the rules supplied through the operational input -------------------------------------------


def _changed_operational(tmp_path: Path) -> Path:
    """A copy of the shipped operational files in which min-isr-equals-replication-factor repairs on a proposal."""
    ops = tmp_path / "operational"
    ops.mkdir()
    for source in OPERATIONAL.iterdir():
        if source.is_file():
            ops.joinpath(source.name).write_bytes(source.read_bytes())
    path = ops / "config_invariants.yaml"
    text = path.read_text(encoding="utf-8")
    old = "    verdict: {tool-execution: escalate, proposal: escalate}\n"
    start = text.index("id: ksre:config-invariant/min-isr-equals-replication-factor")
    at = text.index(old, start)
    path.write_text(text[:at] + "    verdict: {tool-execution: escalate, proposal: repair}\n" + text[at + len(old):], encoding="utf-8")
    return ops


def test_the_shipped_parity_file_reports_differences_against_a_changed_ruleset(tmp_path):
    result = validate.run(DEFINITIONS, None, _changed_operational(tmp_path), CONFORMANCE)
    problems = [str(p) for p in result.problems]
    assert any("isr-equals-3-3-proposal" in p and "expected 'escalate', observed 'repair'" in p for p in problems), problems
    assert not any("isr-equals-3-3-tool-execution" in p for p in problems)
    assert not any("isr-exceeds" in p for p in problems)


def test_a_parity_file_written_for_the_changed_ruleset_validates_with_it(tmp_path):
    ops = _changed_operational(tmp_path)
    conformance = tmp_path / "conformance"
    conformance.mkdir()
    cases = [
        {
            "id": f"ksre:parity/isr-equals-3-3-{gate}",
            "kind": "config",
            "gate_context": gate,
            "description": "min.insync.replicas equals replication.factor at 3.",
            "input": {"config": {"min.insync.replicas": 3, "replication.factor": 3}},
            "expect": {"verdict": verdict, "violation_codes": ["ksre:config-invariant/min-isr-equals-replication-factor"]},
        }
        for gate, verdict in (("tool-execution", "escalate"), ("proposal", "repair"))
    ]
    (conformance / "parity.yaml").write_text(yaml.safe_dump({"version": "0.4.0", "namespace": "ksre", "parity_cases": cases}), encoding="utf-8")
    assert validate.run(DEFINITIONS, None, ops, conformance).problems == []
    shipped_rules = validate.run(DEFINITIONS, None, OPERATIONAL, conformance)
    assert any("expected 'repair', observed 'escalate'" in str(p) for p in shipped_rules.problems)


def test_the_shipped_rules_are_used_when_the_operational_input_has_no_config_invariants(tmp_path):
    ops = tmp_path / "operational"
    ops.mkdir()
    ops.joinpath("ownership.yaml").write_bytes((OPERATIONAL / "ownership.yaml").read_bytes())
    assert validate.run(DEFINITIONS, None, ops, CONFORMANCE).problems == []
    assert validate.run(DEFINITIONS, None, None, CONFORMANCE).problems == []


def test_run_case_and_check_case_take_the_rules(tmp_path):
    from ksre import config_invariants

    changed = config_invariants.load_rules()
    for rule in changed:
        if rule["id"].endswith("min-isr-equals-replication-factor"):
            rule["verdict"]["proposal"] = "repair"
    case = BY_ID["ksre:parity/isr-equals-3-3-proposal"]
    assert parity.run_case(case)["verdict"] == "escalate"
    assert parity.run_case(case, changed)["verdict"] == "repair"
    assert parity.check_case(case) == []
    assert parity.check_case(case, changed) == ["verdict: expected 'escalate', observed 'repair'"]

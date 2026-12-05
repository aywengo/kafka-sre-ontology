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
    assert doc["version"] == "0.3.0"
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
    "reply-unverified-verdict", "reply-unknown-violation-code", "reply-unknown-contract-version-0-2-0",
    "reply-judge-downgrades-block-to-pass", "reply-judge-downgrades-repair-to-pass", "reply-judge-pass-to-escalate",
    "reply-missing-contract-version", "reply-gate-context-mismatch",
]
REQUIRED_OPERATION = ["operation-forbidden-only", "operation-redirect-only", "operation-forbidden-and-redirect"]
JUDGE_TABLE = [f"judge-{d}-{a}" for d in ("pass", "escalate", "repair", "block") for a in ("none", "annotate", "escalate")]


@pytest.mark.parametrize("name", REQUIRED_CONFIG + REQUIRED_REPLY + REQUIRED_OPERATION + JUDGE_TABLE)
@pytest.mark.parametrize("gate", CONTEXTS)
def test_required_coverage_is_present_in_both_gate_contexts(name, gate):
    assert f"ksre:parity/{name}-{gate}" in BY_ID


def test_every_case_exists_for_both_gate_contexts():
    # Wherever the two verdicts of a rule differ (block against repair) a pair is needed; every case is paired.
    groups: dict[str, set[str]] = {}
    for case in CASES:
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
                assert case["expect"] == {"verdict": verdict, "violation_codes": []}


def test_refused_judge_actions_are_covered():
    rejected = [c for c in CASES if c["expect"].get("rejected")]
    assert {c["input"]["judge_action"] for c in rejected} == {"pass", "repair", "block", "downgrade", ""}
    assert all(c["kind"] == "judge" for c in rejected)


def test_kinds_present():
    assert {c["kind"] for c in CASES} == {"config", "verifier-reply", "operation", "judge"}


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
    case["expect"] = {"verdict": "block", "violation_codes": []}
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
    path.write_text(yaml.safe_dump({"version": "0.3.0", "namespace": "ksre", "parity_cases": cases}, sort_keys=False), encoding="utf-8")
    return path


def test_shipped_parity_file_is_clean_under_validate():
    res = validate.run(DEFINITIONS, None, OPERATIONAL, CONFORMANCE)
    assert not res.problems, "\n".join(str(p) for p in res.problems)
    assert res.parity_cases == len(CASES) == 176


def test_validate_run_without_conformance_still_works():
    res = validate.run(DEFINITIONS, None, OPERATIONAL)
    assert not res.problems
    assert res.parity_cases == 0


def test_cli_summary_counts_parity_cases(capsys):
    args = ["validate", "--definitions", str(DEFINITIONS), "--operational", str(OPERATIONAL), "--conformance", str(CONFORMANCE)]
    assert cli.main(args) == 0
    assert capsys.readouterr().out.strip() == "ok: 12 terms in 2 definitions file(s); 5 operational file(s); 176 parity case(s)"


def test_cli_conformance_accepts_a_single_file(capsys):
    assert cli.main(["validate", "--definitions", str(DEFINITIONS), "--conformance", str(PARITY_FILE)]) == 0
    assert "176 parity case(s)" in capsys.readouterr().out


def test_duplicate_case_id_is_a_problem(tmp_path):
    case = copy.deepcopy(CASES[0])
    write_parity(tmp_path, [case, copy.deepcopy(case)])
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert any("duplicate parity case id" in p for p in problems)


def test_duplicate_case_id_across_files_is_a_problem(tmp_path):
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text(
            yaml.safe_dump({"version": "0.3.0", "namespace": "ksre", "parity_cases": [copy.deepcopy(CASES[0])]}), encoding="utf-8"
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
        lambda c: c.update(gate_context="http"),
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

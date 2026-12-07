"""The verification terms, the config-invariant rules, their schemas and the validate cross-checks."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

from ksre import cli, schemas, validate

ROOT = Path(__file__).parent.parent
DEFINITIONS = ROOT / "definitions"
OPERATIONAL = ROOT / "operational"
INVARIANTS_FILE = OPERATIONAL / "config_invariants.yaml"


def load_invariants() -> dict[str, Any]:
    return yaml.safe_load(INVARIANTS_FILE.read_text(encoding="utf-8"))


def schema_errors(schema_name: str, data: Any) -> list[str]:
    return [e.message for e in schemas.validator(schema_name).iter_errors(data)]


def one_rule() -> dict[str, Any]:
    return copy.deepcopy(load_invariants()["config_invariants"][0])


def doc_with(rule: dict[str, Any]) -> dict[str, Any]:
    return {"version": "0.4.0", "namespace": "ksre", "config_invariants": [rule]}


def rule_with_condition(condition: dict[str, Any]) -> dict[str, Any]:
    rule = one_rule()
    rule["when"] = {"all": [condition]}
    return rule


def problems_for(tmp_path: Path, doc: dict[str, Any]) -> list[str]:
    (tmp_path / "config_invariants.yaml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return [str(p) for p in validate.run(DEFINITIONS, None, tmp_path).problems]


# --- shipped files --------------------------------------------------------------------


def test_shipped_files_validate_cleanly():
    res = validate.run(DEFINITIONS, None, OPERATIONAL)
    assert not res.problems, "\n".join(str(p) for p in res.problems)
    assert len(res.terms) == 12
    assert res.definition_files == 2
    assert res.operational_files == 5


def test_cli_reports_twelve_terms_and_five_operational_files(capsys):
    assert cli.main(["validate", "--definitions", str(DEFINITIONS), "--operational", str(OPERATIONAL)]) == 0
    assert capsys.readouterr().out.strip() == "ok: 12 terms in 2 definitions file(s); 5 operational file(s)"


def test_all_eight_rules_ship_with_final_ids():
    ids = [r["id"] for r in load_invariants()["config_invariants"]]
    assert ids == [
        "ksre:config-invariant/min-isr-exceeds-replication-factor",
        "ksre:config-invariant/min-isr-equals-replication-factor",
        "ksre:config-invariant/replication-throttle-rate-zero",
        "ksre:config-invariant/unclean-leader-election-enabled",
        "ksre:config-invariant/zookeeper-config-in-kraft-mode",
        "ksre:config-invariant/zookeeper-flag-in-kraft-mode",
        "ksre:config-invariant/kraft-process-roles-in-zookeeper-mode",
        "ksre:config-invariant/strimzi-removed-api-version",
    ]


def test_min_isr_rules_are_distinct():
    rules = {r["id"].rsplit("/", 1)[1]: r for r in load_invariants()["config_invariants"]}
    exceeds = rules["min-isr-exceeds-replication-factor"]
    equals = rules["min-isr-equals-replication-factor"]
    assert exceeds["id"] != equals["id"]
    assert exceeds["category"] == "ksre:violation-category/unsatisfiable-config"
    assert equals["category"] == "ksre:violation-category/availability-risk"
    assert exceeds["category"] != equals["category"]
    assert exceeds["explanation"] != equals["explanation"]
    assert exceeds["remediation"] != equals["remediation"]


# --- verdict schema -------------------------------------------------------------------


def minimal_payload() -> dict[str, Any]:
    return {
        "contract_version": "0.4.0",
        "gate_context": "tool-execution",
        "deterministic_verdict": "pass",
        "verdict": "pass",
        "violations": [],
    }


def test_verdict_schema_accepts_minimal_payload():
    assert schema_errors(schemas.VERDICT, minimal_payload()) == []


def test_verdict_schema_accepts_full_payload():
    payload = {
        "contract_version": "0.4.0",
        "bundle_digest": "sha256:" + "a" * 64,
        "gate_context": "proposal",
        "deterministic_verdict": "repair",
        "verdict": "repair",
        "violations": [
            {
                "code": "ksre:config-invariant/min-isr-exceeds-replication-factor",
                "category": "ksre:violation-category/unsatisfiable-config",
                "message": "m",
                "subject": "s",
                "rule": "ksre:config-invariant/min-isr-exceeds-replication-factor",
            }
        ],
        "claims": [
            {"id": "c0", "status": "observed", "text": "t", "source": "s"},
            {"id": "c1", "status": "inferred", "text": "t", "derived_from": ["c0"]},
        ],
        "claim_status": "unverified",
        "quarantined": False,
        "failure_mode": "timeout",
        "judge": {"action": "annotate", "note": "n"},
    }
    assert schema_errors(schemas.VERDICT, payload) == []


def test_verdict_schema_rejects_unverified_as_a_verdict():
    for field in ("verdict", "deterministic_verdict"):
        payload = minimal_payload()
        payload[field] = "unverified"
        assert schema_errors(schemas.VERDICT, payload), field


def test_verdict_schema_rejects_unknown_gate_context():
    payload = minimal_payload()
    payload["gate_context"] = "http"
    assert schema_errors(schemas.VERDICT, payload)


def test_verdict_schema_rejects_extra_property():
    payload = minimal_payload()
    payload["confidence"] = 0.9
    assert schema_errors(schemas.VERDICT, payload)


def test_verdict_schema_rejects_extra_property_in_violation():
    payload = minimal_payload()
    payload["violations"] = [
        {"code": "ksre:violation-category/verifier-failure", "category": "ksre:violation-category/verifier-failure", "x": 1}
    ]
    assert schema_errors(schemas.VERDICT, payload)


def test_schemas_are_valid_json_schema():
    for name in (schemas.VERDICT, schemas.CONFIG_INVARIANTS, schemas.PARITY):
        Draft202012Validator.check_schema(schemas.load(name))


# --- config-invariants schema: one negative test per forbidden shape --------------------


@pytest.mark.parametrize("op", ["gt", "ge", "lt", "le"])
@pytest.mark.parametrize("type_name, value", [("string", "3"), ("boolean", True)])
def test_ordering_operators_need_integer_type(op, type_name, value):
    cond = {"source": "config", "key": "a", "op": op, "type": type_name, "value": value}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_ordering_operator_with_integer_type_is_accepted():
    cond = {"source": "config", "key": "a", "op": "gt", "type": "integer", "value": 1}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond))) == []


def test_value_and_other_together_rejected():
    cond = {
        "source": "config",
        "key": "a",
        "op": "eq",
        "type": "integer",
        "value": 1,
        "other": {"source": "config", "key": "b"},
    }
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_comparison_without_value_or_other_rejected():
    cond = {"source": "config", "key": "a", "op": "eq", "type": "integer"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_values_with_a_comparison_operator_rejected():
    cond = {"source": "config", "key": "a", "op": "eq", "type": "string", "values": ["x"]}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_in_without_values_rejected():
    cond = {"source": "config", "key": "a", "op": "in", "type": "string", "value": "x"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_value_on_a_presence_check_rejected():
    cond = {"source": "config", "key": "a", "op": "present", "value": 1}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_key_and_key_prefix_together_rejected():
    cond = {"source": "config", "key": "a", "key_prefix": "a.", "op": "present"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_neither_key_nor_key_prefix_rejected():
    cond = {"source": "config", "op": "present"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_key_prefix_on_context_rejected():
    cond = {"source": "context", "key_prefix": "a.", "op": "present"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


@pytest.mark.parametrize("op", ["eq", "ne", "in", "gt"])
def test_flags_source_allows_only_presence_checks(op):
    cond = {"source": "flags", "key": "--x", "op": op, "type": "string", "value": "x"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond)))


def test_flags_source_with_presence_check_accepted():
    cond = {"source": "flags", "key": "--x", "op": "absent"}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule_with_condition(cond))) == []


def test_pass_is_not_a_rule_verdict():
    rule = one_rule()
    rule["verdict"]["proposal"] = "pass"
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule))


@pytest.mark.parametrize("missing", ["tool-execution", "proposal"])
def test_both_gate_contexts_are_required(missing):
    rule = one_rule()
    del rule["verdict"][missing]
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule))


def test_unknown_property_in_rule_rejected():
    rule = one_rule()
    rule["severity"] = "high"
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule))


def test_rule_without_when_conditions_rejected():
    rule = one_rule()
    rule["when"] = {}
    assert schema_errors(schemas.CONFIG_INVARIANTS, doc_with(rule))


# --- validate cross-checks ---------------------------------------------------------------


def test_bad_category_is_a_problem(tmp_path):
    rule = one_rule()
    rule["category"] = "ksre:violation-category/made-up"
    assert any("made-up" in p and "ksre:violation-category" in p for p in problems_for(tmp_path, doc_with(rule)))


def test_bad_verdict_word_is_a_problem(tmp_path):
    # The schema closes the word set, so a bad word is a Problem from the file run.
    rule = one_rule()
    rule["verdict"]["proposal"] = "unverified"
    assert problems_for(tmp_path, doc_with(rule))


def test_cross_check_flags_verdict_word_missing_from_supplied_definitions():
    rule = rule_with_condition({"source": "config", "key": "a", "op": "present"})
    rule["verdict"] = {"tool-execution": "block", "proposal": "repair"}
    problems = validate.check_config_invariants(
        Path("x.yaml"),
        doc_with(rule),
        known_categories=set(),
        known_verdicts={"pass", "escalate", "block"},
        known_contexts={"proposal", "tool-execution"},
    )
    assert [p.where for p in problems if "verdict 'repair'" in str(p)] == ["config_invariants[0].verdict.proposal"]
    assert any("ksre:verification-verdict" in str(p) for p in problems)


def test_unknown_gate_context_key_is_a_problem(tmp_path):
    rule = one_rule()
    rule["verdict"]["batch"] = "block"
    assert problems_for(tmp_path, doc_with(rule))


def test_cross_check_flags_gate_context_missing_from_supplied_definitions():
    rule = rule_with_condition({"source": "config", "key": "a", "op": "present"})
    problems = validate.check_config_invariants(
        Path("x.yaml"),
        doc_with(rule),
        known_categories=set(),
        known_verdicts={"escalate", "repair", "block"},
        known_contexts={"proposal"},
    )
    assert any("gate context 'tool-execution' is not a member of ksre:gate-context" in str(p) for p in problems)


def test_duplicate_rule_id_is_a_problem(tmp_path):
    rule = one_rule()
    doc = doc_with(rule)
    doc["config_invariants"].append(copy.deepcopy(rule))
    assert any("duplicate config invariant id" in p for p in problems_for(tmp_path, doc))


def test_rule_without_no_violation_example_is_a_problem(tmp_path):
    rule = one_rule()
    rule["examples"] = [e for e in rule["examples"] if e["expect"] != "no-violation"] + [
        {"name": "extra", "given": {}, "expect": "indeterminate"}
    ]
    assert any("needs at least one example that expects 'no-violation'" in p for p in problems_for(tmp_path, doc_with(rule)))


def test_rule_without_violation_example_is_a_problem(tmp_path):
    rule = one_rule()
    rule["examples"] = [e for e in rule["examples"] if e["expect"] != "violation"] + [
        {"name": "extra", "given": {}, "expect": "indeterminate"}
    ]
    assert any("needs at least one example that expects 'violation'" in p for p in problems_for(tmp_path, doc_with(rule)))


def test_duplicate_rule_id_across_files_is_a_problem(tmp_path):
    rule = one_rule()
    for name in ("a_invariants.yaml", "b_invariants.yaml"):
        (tmp_path / name).write_text(yaml.safe_dump(doc_with(copy.deepcopy(rule)), sort_keys=False), encoding="utf-8")
    problems = [str(p) for p in validate.run(DEFINITIONS, None, tmp_path).problems]
    assert any("duplicate config invariant id" in p for p in problems)


def test_every_shipped_rule_has_both_example_kinds_and_both_contexts():
    for rule in load_invariants()["config_invariants"]:
        expects = {e["expect"] for e in rule["examples"]}
        assert {"violation", "no-violation"} <= expects, rule["id"]
        assert set(rule["verdict"]) == {"tool-execution", "proposal"}, rule["id"]
        assert "pass" not in rule["verdict"].values(), rule["id"]

"""Three-valued evaluation of config-invariant rules (src/ksre/config_invariants.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from ksre import config_invariants as ci
from ksre import validate, verdicts

ROOT = Path(__file__).parent.parent
DEFINITIONS = ROOT / "definitions"
PREFIX = "ksre:config-invariant/"
MISSING = "ksre:violation-category/missing-precondition"
ISR_EXCEEDS = PREFIX + "min-isr-exceeds-replication-factor"
ISR_EQUALS = PREFIX + "min-isr-equals-replication-factor"
THROTTLE = PREFIX + "replication-throttle-rate-zero"
UNCLEAN = PREFIX + "unclean-leader-election-enabled"
ZK_CONFIG = PREFIX + "zookeeper-config-in-kraft-mode"
ZK_FLAG = PREFIX + "zookeeper-flag-in-kraft-mode"
ROLES = PREFIX + "kraft-process-roles-in-zookeeper-mode"
STRIMZI = PREFIX + "strimzi-removed-api-version"
CONTEXTS = ["tool-execution", "proposal"]


def rule(rule_id: str) -> dict[str, Any]:
    return next(r for r in ci.load_rules() if r["id"] == rule_id)


# --- the eight rules, in both gate contexts -----------------------------------------------

# (rule id, input that fires only that rule, verdict on tool-execution, verdict on proposal)
FIRING = [
    (ISR_EXCEEDS, {"config": {"min.insync.replicas": 3, "replication.factor": 2}}, "block", "repair"),
    (ISR_EQUALS, {"config": {"min.insync.replicas": 3, "replication.factor": 3}}, "escalate", "escalate"),
    (THROTTLE, {"config": {"leader.replication.throttled.rate": 0}}, "block", "repair"),
    (UNCLEAN, {"config": {"unclean.leader.election.enable": True}}, "escalate", "escalate"),
    (ZK_CONFIG, {"config": {"zookeeper.connect": "placeholder"}, "context": {"kraft_mode": "kraft"}}, "block", "repair"),
    (ZK_FLAG, {"flags": ["--zookeeper"], "context": {"kraft_mode": "kraft"}}, "block", "repair"),
    (ROLES, {"config": {"process.roles": "broker"}, "context": {"kraft_mode": "zookeeper"}}, "block", "repair"),
    (STRIMZI, {"context": {"strimzi_api_version": "kafka.strimzi.io/v1beta1"}}, "block", "repair"),
]

CLEAN = [
    (ISR_EXCEEDS, {"config": {"min.insync.replicas": 2, "replication.factor": 3}}),
    (ISR_EQUALS, {"config": {"min.insync.replicas": 2, "replication.factor": 3}}),
    (THROTTLE, {"config": {"leader.replication.throttled.rate": 1000}}),
    (UNCLEAN, {"config": {"unclean.leader.election.enable": False}}),
    (ZK_CONFIG, {"config": {"zookeeper.connect": "placeholder"}, "context": {"kraft_mode": "both"}}),
    (ZK_FLAG, {"flags": ["--zookeeper"], "context": {"kraft_mode": "both"}}),
    (ROLES, {"config": {"process.roles": "broker"}, "context": {"kraft_mode": "kraft"}}),
    (STRIMZI, {"context": {"strimzi_api_version": "kafka.strimzi.io/v1"}}),
]


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("rule_id, given, tool_verdict, proposal_verdict", FIRING)
def test_each_rule_fires_alone_with_its_verdict(rule_id, given, tool_verdict, proposal_verdict, gate):
    expected = tool_verdict if gate == "tool-execution" else proposal_verdict
    result = ci.evaluate_config(given, gate)
    assert [v["code"] for v in result["violations"]] == [rule_id]
    assert result["verdict"] == expected
    assert result["deterministic_verdict"] == expected
    assert result["gate_context"] == gate
    assert "claim_status" not in result
    assert verdicts.check_payload(result).ok


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("rule_id, given", CLEAN)
def test_each_rule_has_a_clean_input_that_passes(rule_id, given, gate):
    assert ci.evaluate_rule(rule(rule_id), given) == "no-violation"
    result = ci.evaluate_config(given, gate)
    assert result["violations"] == []
    assert result["verdict"] == "pass"
    assert verdicts.check_payload(result).ok


@pytest.mark.parametrize("gate", CONTEXTS)
def test_empty_input_passes(gate):
    result = ci.evaluate_config({}, gate)
    assert (result["verdict"], result["violations"]) == ("pass", [])


@pytest.mark.parametrize("rule_id, given, tool_verdict, proposal_verdict", FIRING)
def test_firing_violation_carries_the_rule_category(rule_id, given, tool_verdict, proposal_verdict):
    categories = {
        ISR_EXCEEDS: "ksre:violation-category/unsatisfiable-config",
        ISR_EQUALS: "ksre:violation-category/availability-risk",
        THROTTLE: "ksre:violation-category/dangerous-default",
        UNCLEAN: "ksre:violation-category/dangerous-default",
        ZK_CONFIG: "ksre:violation-category/deprecated-or-removed",
        ZK_FLAG: "ksre:violation-category/deprecated-or-removed",
        ROLES: "ksre:violation-category/version-mismatch",
        STRIMZI: "ksre:violation-category/version-mismatch",
    }
    assert ci.evaluate_config(given, "proposal")["violations"][0]["category"] == categories[rule_id]


# --- the two min.insync.replicas rules ------------------------------------------------------


@pytest.mark.parametrize(
    "config, expected_codes",
    [
        ({"min.insync.replicas": 3, "replication.factor": 2}, [ISR_EXCEEDS]),
        ({"min.insync.replicas": 3, "replication.factor": 3}, [ISR_EQUALS]),
        ({"min.insync.replicas": 1, "replication.factor": 1}, [ISR_EQUALS]),
        ({"min.insync.replicas": 2, "replication.factor": 3}, []),
        ({"min.insync.replicas": "4", "replication.factor": " 3 "}, [ISR_EXCEEDS]),
        ({"min.insync.replicas": "3", "replication.factor": 3}, [ISR_EQUALS]),
    ],
)
@pytest.mark.parametrize("gate", CONTEXTS)
def test_isr_rules_fire_independently(config, expected_codes, gate):
    result = ci.evaluate_config({"config": config}, gate)
    assert sorted(v["code"] for v in result["violations"]) == expected_codes


@pytest.mark.parametrize("gate, expected_verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_unknown_replication_factor_is_indeterminate_for_both_isr_rules(gate, expected_verdict):
    given = {"config": {"min.insync.replicas": 2}}
    assert ci.evaluate_rule(rule(ISR_EXCEEDS), given) == "indeterminate"
    assert ci.evaluate_rule(rule(ISR_EQUALS), given) == "indeterminate"
    result = ci.evaluate_config(given, gate)
    assert result["verdict"] == expected_verdict
    assert result["deterministic_verdict"] == expected_verdict
    assert result["claim_status"] == "unverified"
    assert [(v["code"], v["category"], v["rule"]) for v in result["violations"]] == [
        (MISSING, MISSING, ISR_EQUALS),
        (MISSING, MISSING, ISR_EXCEEDS),
    ]
    assert verdicts.check_payload(result).ok


# --- three-valued edge cases ------------------------------------------------------------------

ABSENT = object()


@pytest.mark.parametrize(
    "value, expected",
    [
        (ABSENT, "no-violation"),
        (0, "violation"),
        ("0", "violation"),
        (" 0 ", "violation"),
        ("+0", "violation"),
        ("-0", "violation"),
        (5, "no-violation"),
        ("5", "no-violation"),
        (-1, "no-violation"),
        ("abc", "indeterminate"),
        (True, "indeterminate"),
        (False, "indeterminate"),
        (0.0, "indeterminate"),
        ("0.0", "indeterminate"),
        ("", "indeterminate"),
        ("   ", "indeterminate"),
        (None, "indeterminate"),
        ([0], "indeterminate"),
        ("٠", "indeterminate"),  # a non-ASCII digit is not an integer
    ],
)
def test_throttle_rate_values(value, expected):
    given = {"config": {} if value is ABSENT else {"leader.replication.throttled.rate": value}}
    assert ci.evaluate_rule(rule(THROTTLE), given) == expected


@pytest.mark.parametrize("key", [
    "leader.replication.throttled.rate",
    "follower.replication.throttled.rate",
    "replica.alter.log.dirs.io.max.bytes.per.second",
])
def test_every_throttle_key_is_watched(key):
    assert ci.evaluate_rule(rule(THROTTLE), {"config": {key: 0}}) == "violation"


def test_a_zero_rate_wins_over_an_unreadable_one():
    given = {"config": {"leader.replication.throttled.rate": "abc", "follower.replication.throttled.rate": 0}}
    assert ci.evaluate_rule(rule(THROTTLE), given) == "violation"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("true", "violation"),
        ("TRUE", "violation"),
        ("True", "violation"),
        (" true ", "violation"),
        (True, "violation"),
        ("false", "no-violation"),
        ("FALSE", "no-violation"),
        (False, "no-violation"),
        (1, "indeterminate"),
        (0, "indeterminate"),
        ("1", "indeterminate"),
        ("yes", "indeterminate"),
        ("", "indeterminate"),
        (None, "indeterminate"),
        (ABSENT, "no-violation"),
    ],
)
def test_unclean_election_values(value, expected):
    given = {"config": {} if value is ABSENT else {"unclean.leader.election.enable": value}}
    assert ci.evaluate_rule(rule(UNCLEAN), given) == expected


@pytest.mark.parametrize(
    "value, expected",
    [(3, 3), ("3", 3), (" 3 ", 3), ("+3", 3), ("-3", -3), (True, None), (False, None), (3.0, None), ("3.0", None),
     ("", None), (None, None), ("0x3", None), ("1_0", None), ("9" * 5000, None)],
)
def test_read_integer(value, expected):
    assert ci.read_integer(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [(True, True), (False, False), ("true", True), (" FALSE ", False), (1, None), (0, None), ("1", None), ("yes", None), (None, None)],
)
def test_read_boolean(value, expected):
    assert ci.read_boolean(value) is expected


@pytest.mark.parametrize(
    "value, expected",
    [("x", "x"), (" x ", "x"), (3, "3"), (True, "true"), (False, "false"), (3.5, None), (None, None), ([], None)],
)
def test_read_string(value, expected):
    assert ci.read_string(value) == expected


def cond(key: str, value: Any, op: str = "eq") -> dict[str, Any]:
    return {"source": "config", "key": key, "op": op, "type": "integer", "value": value}


def custom(all_: list[dict[str, Any]] | None = None, any_: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    when: dict[str, Any] = {}
    if all_ is not None:
        when["all"] = all_
    if any_ is not None:
        when["any"] = any_
    return {"id": PREFIX + "custom", "when": when}


GIVEN = {"config": {"a": 1, "b": "unreadable"}}
TRUE = cond("a", 1)
FALSE = cond("a", 2)
UNKNOWN = cond("b", 1)


@pytest.mark.parametrize(
    "all_, any_, expected",
    [
        ([FALSE, UNKNOWN], None, "no-violation"),  # False AND Unknown is False
        ([UNKNOWN, FALSE], None, "no-violation"),
        ([TRUE, UNKNOWN], None, "indeterminate"),  # True AND Unknown is Unknown
        ([UNKNOWN, TRUE], None, "indeterminate"),  # Unknown AND True is Unknown
        ([TRUE, TRUE], None, "violation"),
        (None, [TRUE, UNKNOWN], "violation"),  # True OR Unknown is True
        (None, [UNKNOWN, TRUE], "violation"),
        (None, [FALSE, UNKNOWN], "indeterminate"),  # False OR Unknown is Unknown
        (None, [FALSE, FALSE], "no-violation"),
        ([UNKNOWN], [FALSE], "no-violation"),  # Unknown AND False is False
        ([TRUE], [UNKNOWN], "indeterminate"),
        ([TRUE], [TRUE], "violation"),
        ([TRUE], [FALSE], "no-violation"),
        ([FALSE], [TRUE], "no-violation"),
        ([UNKNOWN], [TRUE], "indeterminate"),
    ],
)
def test_kleene_combinations(all_, any_, expected):
    assert ci.evaluate_rule(custom(all_, any_), GIVEN) == expected


def test_kleene_functions():
    assert ci.kleene_and([True, False, None]) is False
    assert ci.kleene_and([True, None]) is None
    assert ci.kleene_and([True]) is True
    assert ci.kleene_and([]) is True
    assert ci.kleene_or([False, True, None]) is True
    assert ci.kleene_or([False, None]) is None
    assert ci.kleene_or([False]) is False


def test_shipped_zookeeper_rules_use_false_and_unknown():
    # kraft_mode absent: Unknown. With a zookeeper.* key the second group is True, so the rule is
    # Unknown. With no key it is False, and False AND Unknown is False.
    assert ci.evaluate_rule(rule(ZK_CONFIG), {"config": {"zookeeper.connect": "x"}}) == "indeterminate"
    assert ci.evaluate_rule(rule(ZK_CONFIG), {"config": {"min.insync.replicas": 2}}) == "no-violation"
    assert ci.evaluate_rule(rule(ZK_FLAG), {"flags": ["--zookeeper"]}) == "indeterminate"
    assert ci.evaluate_rule(rule(ZK_FLAG), {"flags": []}) == "no-violation"
    assert ci.evaluate_rule(rule(ROLES), {"config": {"process.roles": "broker"}}) == "indeterminate"
    assert ci.evaluate_rule(rule(ROLES), {}) == "no-violation"


@pytest.mark.parametrize(
    "mode, expected",
    [("kraft", "violation"), ("both", "no-violation"), ("zookeeper", "no-violation"), (ABSENT, "indeterminate")],
)
def test_zookeeper_config_rule_by_mode(mode, expected):
    given = {"config": {"zookeeper.session.timeout.ms": 18000}, "context": {} if mode is ABSENT else {"kraft_mode": mode}}
    assert ci.evaluate_rule(rule(ZK_CONFIG), given) == expected


@pytest.mark.parametrize(
    "mode, expected",
    [("kraft", "violation"), ("both", "no-violation"), ("zookeeper", "no-violation"), (ABSENT, "indeterminate")],
)
def test_zookeeper_flag_rule_by_mode(mode, expected):
    given = {"flags": ["--zookeeper"], "context": {} if mode is ABSENT else {"kraft_mode": mode}}
    assert ci.evaluate_rule(rule(ZK_FLAG), given) == expected


@pytest.mark.parametrize(
    "mode, expected",
    [("zookeeper", "violation"), ("both", "no-violation"), ("kraft", "no-violation"), (ABSENT, "indeterminate")],
)
def test_process_roles_rule_by_mode(mode, expected):
    given = {"config": {"process.roles": "broker"}, "context": {} if mode is ABSENT else {"kraft_mode": mode}}
    assert ci.evaluate_rule(rule(ROLES), given) == expected


@pytest.mark.parametrize(
    "version, expected",
    [
        ("kafka.strimzi.io/v1alpha1", "violation"),
        ("kafka.strimzi.io/v1beta1", "violation"),
        (" kafka.strimzi.io/v1beta1 ", "violation"),
        ("kafka.strimzi.io/v1beta2", "no-violation"),
        ("kafka.strimzi.io/v1", "no-violation"),
        (ABSENT, "no-violation"),
        (None, "indeterminate"),
        (3.5, "indeterminate"),
    ],
)
def test_strimzi_api_version(version, expected):
    given = {"context": {} if version is ABSENT else {"strimzi_api_version": version}}
    assert ci.evaluate_rule(rule(STRIMZI), given) == expected


def test_key_prefix_is_a_prefix_not_a_substring():
    assert ci.evaluate_rule(rule(ZK_CONFIG), {"config": {"x.zookeeper.connect": 1}, "context": {"kraft_mode": "kraft"}}) == "no-violation"
    assert ci.evaluate_rule(rule(ZK_CONFIG), {"config": {"zookeeper": 1}, "context": {"kraft_mode": "kraft"}}) == "no-violation"


@pytest.mark.parametrize(
    "flags, expected",
    [
        (["--zookeeper"], "violation"),
        (["--zookeeper=placeholder-connection"], "violation"),
        (["--describe", "--zookeeper=placeholder-connection"], "violation"),
        (["--zookeeper="], "violation"),
        (["--zookeeper-foo"], "no-violation"),
        (["--zookeeperx=1"], "no-violation"),
        (["x--zookeeper"], "no-violation"),
        (["--describe"], "no-violation"),
        ([], "no-violation"),
    ],
)
def test_flag_match_is_exact(flags, expected):
    assert ci.evaluate_rule(rule(ZK_FLAG), {"flags": flags, "context": {"kraft_mode": "kraft"}}) == expected


def test_presence_is_never_unknown_even_for_a_none_value():
    present = {"source": "config", "key": "k", "op": "present"}
    absent = {"source": "config", "key": "k", "op": "absent"}
    assert ci.evaluate_rule(custom([present]), {"config": {"k": None}}) == "violation"
    assert ci.evaluate_rule(custom([absent]), {"config": {"k": None}}) == "no-violation"
    assert ci.evaluate_rule(custom([absent]), {}) == "violation"
    required = {**present, "required": True}
    assert ci.evaluate_rule(custom([required]), {}) == "no-violation"


def test_absent_subject_is_false_unless_required():
    plain = cond("missing", 1)
    required = {**plain, "required": True}
    assert ci.evaluate_rule(custom([plain]), {}) == "no-violation"
    assert ci.evaluate_rule(custom([required]), {}) == "indeterminate"
    assert ci.evaluate_rule(custom([{**plain, "op": "ne"}]), {}) == "no-violation"


def test_absent_other_is_unknown_and_absent_subject_wins_over_it():
    cmp_ = {"source": "config", "key": "a", "op": "gt", "type": "integer", "other": {"source": "config", "key": "b"}}
    assert ci.evaluate_rule(custom([cmp_]), {"config": {"a": 3}}) == "indeterminate"
    assert ci.evaluate_rule(custom([cmp_]), {"config": {"b": 3}}) == "no-violation"
    assert ci.evaluate_rule(custom([cmp_]), {"config": {"a": 3, "b": 2}}) == "violation"
    assert ci.evaluate_rule(custom([cmp_]), {"config": {"a": 3, "b": "x"}}) == "indeterminate"


@pytest.mark.parametrize("op, expected", [("gt", False), ("ge", True), ("lt", False), ("le", True), ("eq", True), ("ne", False)])
def test_integer_operators(op, expected):
    result = ci.evaluate_rule(custom([cond("a", 5, op)]), {"config": {"a": "5"}})
    assert result == ("violation" if expected else "no-violation")


def test_string_comparisons_render_ints_and_bools():
    string_eq = {"source": "config", "key": "k", "op": "eq", "type": "string", "value": "3"}
    assert ci.evaluate_rule(custom([string_eq]), {"config": {"k": 3}}) == "violation"
    assert ci.evaluate_rule(custom([string_eq]), {"config": {"k": " 3 "}}) == "violation"
    assert ci.evaluate_rule(custom([string_eq]), {"config": {"k": 3.0}}) == "indeterminate"
    in_ = {"source": "config", "key": "k", "op": "in", "type": "string", "values": ["true", "x"]}
    assert ci.evaluate_rule(custom([in_]), {"config": {"k": True}}) == "violation"
    assert ci.evaluate_rule(custom([in_]), {"config": {"k": "y"}}) == "no-violation"


def test_malformed_rule_conditions_raise():
    with pytest.raises(ValueError):
        ci.evaluate_rule(custom([{"source": "config", "key": "a", "op": "approx", "type": "integer", "value": 1}]), {})
    with pytest.raises(ValueError):
        ci.evaluate_rule(custom([{"source": "config", "key": "a", "op": "gt", "type": "string", "value": "1"}]), {"config": {"a": 1}})
    with pytest.raises(ValueError):
        ci.evaluate_rule(custom([{"source": "flags", "key": "--x", "op": "eq", "type": "string", "value": "1"}]), {})


# --- inputs ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "config",
        5,
        [],
        [("config", {})],
        {"config": []},
        {"config": None},
        {"config": "x"},
        {"context": []},
        {"context": 3},
        {"flags": "--zookeeper"},
        {"flags": {"--zookeeper": True}},
        {"flags": [1]},
        {"flags": ["--ok", None]},
        {"flags": ("--zookeeper",)},
        {"configs": {}},
    ],
)
def test_invalid_inputs_raise_value_error(bad):
    with pytest.raises(ValueError):
        ci.evaluate_config(bad, "proposal")
    with pytest.raises(ValueError):
        ci.evaluate_rule(rule(ISR_EXCEEDS), bad)


@pytest.mark.parametrize("gate", [None, "", "http", "TOOL-EXECUTION", 5, ["proposal"], {}])
def test_unknown_gate_context_is_tool_execution(gate):
    result = ci.evaluate_config({"config": {"min.insync.replicas": 3, "replication.factor": 2}}, gate)
    assert result["gate_context"] == "tool-execution"
    assert result["verdict"] == "block"


def test_proposal_gate_context_is_kept():
    result = ci.evaluate_config({"config": {"min.insync.replicas": 3, "replication.factor": 2}}, "proposal")
    assert (result["gate_context"], result["verdict"]) == ("proposal", "repair")


def test_strictest_finding_decides_the_verdict():
    given = {"config": {"min.insync.replicas": 3, "replication.factor": 3, "unclean.leader.election.enable": "true"}}
    assert ci.evaluate_config(given, "proposal")["verdict"] == "escalate"
    given["config"]["leader.replication.throttled.rate"] = 0
    result = ci.evaluate_config(given, "proposal")
    assert result["verdict"] == "repair"
    assert [v["code"] for v in result["violations"]] == [ISR_EQUALS, THROTTLE, UNCLEAN]
    assert ci.evaluate_config(given, "tool-execution")["verdict"] == "block"


def test_violations_are_sorted_by_code_then_rule():
    result = ci.evaluate_config({"config": {"min.insync.replicas": 2, "zookeeper.connect": "x"}}, "proposal")
    keys = [(v["code"], v["rule"]) for v in result["violations"]]
    assert keys == sorted(keys)
    assert len(keys) == 3  # two ISR rules and the ZooKeeper config rule cannot be decided


# --- examples and payloads -----------------------------------------------------------------------

EXAMPLES = [(r["id"], e["name"], e["given"], e["expect"]) for r in ci.load_rules() for e in r["examples"]]


@pytest.mark.parametrize("rule_id, name, given, expect", EXAMPLES)
@pytest.mark.parametrize("gate", CONTEXTS)
def test_every_example_evaluates_to_its_expect_and_yields_a_valid_payload(rule_id, name, given, expect, gate):
    assert ci.evaluate_rule(rule(rule_id), given) == expect
    result = ci.evaluate_config(given, gate)
    check = verdicts.check_payload(result)
    assert check.ok, check.problems
    mine = [v for v in result["violations"] if v["rule"] == rule_id]
    if expect == "violation":
        assert [v["code"] for v in mine] == [rule_id]
    elif expect == "indeterminate":
        assert [v["code"] for v in mine] == [MISSING]
        assert result["claim_status"] == "unverified"
        assert result["verdict"] == ("block" if gate == "tool-execution" else "repair")
    else:
        assert mine == []


def test_shipped_rules_load_as_independent_copies():
    first = ci.load_rules()
    first[0]["verdict"]["proposal"] = "block"
    first.pop()
    second = ci.load_rules()
    assert len(second) == 8
    assert second[0]["verdict"]["proposal"] == "repair"


def test_load_rules_from_a_path(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump({"config_invariants": [custom([TRUE])]}), encoding="utf-8")
    assert [r["id"] for r in ci.load_rules(path)] == [PREFIX + "custom"]
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        ci.load_rules(path)


def test_evaluate_config_with_custom_rules():
    rules = [{**custom([TRUE]), "label": "L", "category": "ksre:violation-category/dangerous-default",
              "verdict": {"tool-execution": "block", "proposal": "escalate"}}]
    result = ci.evaluate_config(GIVEN, "proposal", rules)
    assert (result["verdict"], [v["code"] for v in result["violations"]]) == ("escalate", [PREFIX + "custom"])


# --- validate.run reports a wrong example ----------------------------------------------------------


def test_validate_reports_a_wrong_expect(tmp_path):
    bad = rule(ISR_EXCEEDS)
    bad["examples"][0]["expect"] = "no-violation"  # 3 above 2 does fire
    (tmp_path / "config_invariants.yaml").write_text(
        yaml.safe_dump({"version": "0.3.0", "namespace": "ksre", "config_invariants": [bad]}, sort_keys=False), encoding="utf-8"
    )
    problems = [str(p) for p in validate.run(DEFINITIONS, None, tmp_path).problems]
    assert len(problems) == 1
    assert "examples[0].expect" in problems[0]
    assert "expects 'no-violation' but evaluates to 'violation'" in problems[0]


def test_validate_reports_an_example_whose_result_changes_with_the_rule(tmp_path):
    bad = rule(ISR_EXCEEDS)
    bad["examples"][0]["given"] = {"config": {"min.insync.replicas": 3}, "context": {}}
    bad["examples"][0]["given"]["flags"] = []
    bad["when"]["all"][0]["op"] = "gt"
    (tmp_path / "config_invariants.yaml").write_text(
        yaml.safe_dump({"version": "0.3.0", "namespace": "ksre", "config_invariants": [bad]}, sort_keys=False), encoding="utf-8"
    )
    problems = [str(p) for p in validate.run(DEFINITIONS, None, tmp_path).problems]
    assert any("examples[0].expect" in p and "indeterminate" in p for p in problems)


def test_a_flag_with_an_attached_value_is_found_in_both_contexts():
    given = {"flags": ["--zookeeper=placeholder-connection"], "context": {"kraft_mode": "kraft"}}
    assert ci.evaluate_config(given, "tool-execution")["verdict"] == "block"
    assert ci.evaluate_config(given, "proposal")["verdict"] == "repair"
    near = {"flags": ["--zookeeper-foo"], "context": {"kraft_mode": "kraft"}}
    assert ci.evaluate_config(near, "tool-execution")["verdict"] == "pass"


def test_flag_value_forms_are_rule_examples():
    names = {e["name"]: e["expect"] for e in rule(ZK_FLAG)["examples"]}
    assert names["flag written with an attached value"] == "violation"
    assert names["a different flag that starts with the same letters"] == "no-violation"

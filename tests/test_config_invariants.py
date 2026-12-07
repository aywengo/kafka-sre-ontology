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
    (STRIMZI, {"context": {"strimzi_api_version": "kafka.strimzi.io/v1beta1", "strimzi_api_version_served": False}}, "block", "repair"),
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
        (0.0, "violation"),
        (-0.0, "violation"),
        (1e300, "indeterminate"),
        (0.5, "indeterminate"),
        (float("nan"), "indeterminate"),
        (float("inf"), "indeterminate"),
        ("0.0", "indeterminate"),
        ("", "indeterminate"),
        ("   ", "indeterminate"),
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
        (ABSENT, "no-violation"),
    ],
)
def test_unclean_election_values(value, expected):
    given = {"config": {} if value is ABSENT else {"unclean.leader.election.enable": value}}
    assert ci.evaluate_rule(rule(UNCLEAN), given) == expected


@pytest.mark.parametrize(
    "value, expected",
    [(3, 3), ("3", 3), (" 3 ", 3), ("\t3\n", 3), ("+3", 3), ("-3", -3), (True, None), (False, None), (3.0, 3), (-3.0, -3), (0.0, 0),
     (3.5, None), (float("nan"), None), (float("inf"), None), (float("-inf"), None), ("3.0", None), ("", None), (None, None),
     ("0x3", None), ("1_0", None), ("9" * 5000, None), ("0" * 5000 + "7", 7), ("\u00a03", None),
     (9007199254740991, 9007199254740991), (-9007199254740991, -9007199254740991), (9007199254740992, None),
     ("9007199254740991", 9007199254740991), ("9007199254740992", None), ("-9007199254740992", None), (9007199254740993.0, None)],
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
    [("x", "x"), (" x ", "x"), (3, "3"), (3.0, "3"), (-0.0, "0"), (True, "true"), (False, "false"), (3.5, None), (float("nan"), None), (9007199254740993, None), (None, None), ([], None)],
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
    "version, served, expected",
    [
        ("kafka.strimzi.io/v1alpha1", False, "violation"),
        ("kafka.strimzi.io/v1beta1", False, "violation"),
        (" kafka.strimzi.io/v1beta1 ", False, "violation"),
        ("kafka.strimzi.io/v1beta1", "false", "violation"),
        ("kafka.strimzi.io/v1alpha1", True, "no-violation"),
        ("kafka.strimzi.io/v1beta1", True, "no-violation"),
        ("kafka.strimzi.io/v1beta1", "TRUE", "no-violation"),
        ("kafka.strimzi.io/v1beta1", ABSENT, "indeterminate"),
        ("kafka.strimzi.io/v1beta1", "yes", "indeterminate"),
        ("kafka.strimzi.io/v1beta1", 1, "indeterminate"),
        ("kafka.strimzi.io/v1beta1", "", "indeterminate"),
        ("kafka.strimzi.io/v1beta2", False, "no-violation"),
        ("kafka.strimzi.io/v1beta2", ABSENT, "no-violation"),
        ("kafka.strimzi.io/v1", False, "no-violation"),
        ("kafka.strimzi.io/v1", "yes", "no-violation"),
        (ABSENT, False, "no-violation"),
        (ABSENT, ABSENT, "no-violation"),
        (ABSENT, "yes", "no-violation"),
        (3.5, ABSENT, "indeterminate"),
        (3.5, True, "no-violation"),
    ],
)
def test_strimzi_api_version_is_checked_against_what_the_target_serves(version, served, expected):
    context = {}
    if version is not ABSENT:
        context["strimzi_api_version"] = version
    if served is not ABSENT:
        context["strimzi_api_version_served"] = served
    assert ci.evaluate_rule(rule(STRIMZI), {"context": context}) == expected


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
    assert ci.evaluate_rule(custom([present]), {"config": {"k": ""}}) == "violation"
    assert ci.evaluate_rule(custom([absent]), {"config": {"k": ""}}) == "no-violation"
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
    assert ci.evaluate_rule(custom([string_eq]), {"config": {"k": 3.0}}) == "violation"
    assert ci.evaluate_rule(custom([string_eq]), {"config": {"k": 3.5}}) == "indeterminate"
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


INVALID_INPUTS = [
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
        {"config": {1: "x"}},
        {"context": {None: "x"}},
]


@pytest.mark.parametrize("bad", INVALID_INPUTS)
def test_evaluate_rule_raises_value_error_for_invalid_inputs(bad):
    with pytest.raises(ValueError):
        ci.evaluate_rule(rule(ISR_EXCEEDS), bad)


@pytest.mark.parametrize("gate, verdict", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("bad", INVALID_INPUTS)
def test_evaluate_config_fails_closed_for_invalid_inputs(bad, gate, verdict):
    result = ci.evaluate_config(bad, gate)
    assert result["verdict"] == verdict
    assert result["deterministic_verdict"] == verdict
    assert result["claim_status"] == "unverified"
    assert result["gate_context"] == gate
    assert [(v["code"], v["category"]) for v in result["violations"]] == [(MISSING, MISSING)]
    assert "rule" not in result["violations"][0]
    assert verdicts.check_payload(result).ok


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
        yaml.safe_dump({"version": "0.4.0", "namespace": "ksre", "config_invariants": [bad]}, sort_keys=False), encoding="utf-8"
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
        yaml.safe_dump({"version": "0.4.0", "namespace": "ksre", "config_invariants": [bad]}, sort_keys=False), encoding="utf-8"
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


# --- domain, number reading, input values, wording ----------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["KRaft", "KRAFT", "kraft ", "combined", "", "true", True, 1, 3.5, "migration", "ZooKeeper"])
def test_unrecognised_kraft_mode_is_indeterminate_when_a_zookeeper_key_is_present(mode):
    given = {"config": {"zookeeper.connect": "placeholder-connection"}, "context": {"kraft_mode": mode}}
    if mode == "kraft ":
        assert ci.evaluate_rule(rule(ZK_CONFIG), given) == "violation"  # surrounding space is trimmed before the domain check
        return
    assert ci.evaluate_rule(rule(ZK_CONFIG), given) == "indeterminate"
    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        result = ci.evaluate_config(given, gate)
        assert (result["verdict"], result["claim_status"]) == (verdict, "unverified")
        assert [(v["code"], v["rule"]) for v in result["violations"]] == [(MISSING, ZK_CONFIG)]


@pytest.mark.parametrize("mode", ["KRaft", "combined", "", True])
def test_unrecognised_kraft_mode_is_indeterminate_for_the_flag_rule(mode):
    assert ci.evaluate_rule(rule(ZK_FLAG), {"flags": ["--zookeeper"], "context": {"kraft_mode": mode}}) == "indeterminate"


@pytest.mark.parametrize("mode", ["ZooKeeper", "ZOOKEEPER", "combined", "", False])
def test_unrecognised_kraft_mode_is_indeterminate_for_the_roles_rule(mode):
    assert ci.evaluate_rule(rule(ROLES), {"config": {"process.roles": "broker"}, "context": {"kraft_mode": mode}}) == "indeterminate"


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("mode", ["KRaft", "combined", "", True, "ZooKeeper"])
def test_unrecognised_kraft_mode_with_nothing_to_check_passes(mode, gate):
    result = ci.evaluate_config({"config": {"retention.ms": 86400000}, "context": {"kraft_mode": mode}}, gate)
    assert (result["verdict"], result["violations"]) == ("pass", [])


def test_the_three_kraft_mode_conditions_carry_the_domain():
    for rid in (ZK_CONFIG, ZK_FLAG, ROLES):
        conditions = [c for c in rule(rid)["when"]["all"] if c.get("key") == "kraft_mode"]
        assert len(conditions) == 1
        assert conditions[0]["domain"] == ["kraft", "zookeeper", "both"]
        assert conditions[0]["required"] is True


def test_domain_is_exact_and_applies_to_each_declared_type():
    in_domain = {"source": "config", "key": "k", "op": "ne", "type": "string", "value": "x", "domain": ["x", "y"]}
    assert ci.evaluate_rule(custom([in_domain]), {"config": {"k": "y"}}) == "violation"
    assert ci.evaluate_rule(custom([in_domain]), {"config": {"k": "Y"}}) == "indeterminate"
    assert ci.evaluate_rule(custom([in_domain]), {"config": {"k": "z"}}) == "indeterminate"
    assert ci.evaluate_rule(custom([in_domain]), {}) == "no-violation"
    integer = {**cond("a", 5, "lt"), "domain": [1, 2, 3, 4, 5]}
    assert ci.evaluate_rule(custom([integer]), {"config": {"a": "4"}}) == "violation"
    assert ci.evaluate_rule(custom([integer]), {"config": {"a": 4.0}}) == "violation"
    assert ci.evaluate_rule(custom([integer]), {"config": {"a": 6}}) == "indeterminate"
    boolean = {"source": "config", "key": "b", "op": "eq", "type": "boolean", "value": True, "domain": [True]}
    assert ci.evaluate_rule(custom([boolean]), {"config": {"b": "TRUE"}}) == "violation"
    assert ci.evaluate_rule(custom([boolean]), {"config": {"b": False}}) == "indeterminate"


def test_a_value_outside_the_domain_is_unknown_not_false_in_a_conjunction():
    outside = {"source": "config", "key": "k", "op": "eq", "type": "string", "value": "x", "domain": ["x"]}
    assert ci.evaluate_rule(custom([outside, TRUE]), {"config": {"k": "q", "a": 1}}) == "indeterminate"
    assert ci.evaluate_rule(custom([outside, FALSE]), {"config": {"k": "q", "a": 1}}) == "no-violation"


@pytest.mark.parametrize("op, bad_extra", [("present", {"domain": ["x"]}), ("in", {"domain": ["x"]})])
def test_domain_is_only_allowed_on_comparisons(op, bad_extra):
    from ksre import schemas

    condition = {"source": "config", "key": "k", "op": op, **bad_extra}
    if op == "in":
        condition.update(type="string", values=["x"])
    doc = {"version": "0.4.0", "namespace": "ksre", "config_invariants": [{**rule(ISR_EXCEEDS), "when": {"all": [condition]}}]}
    assert list(schemas.validator(schemas.CONFIG_INVARIANTS).iter_errors(doc))


def test_an_empty_domain_is_rejected_by_the_schema():
    from ksre import schemas

    condition = {"source": "context", "key": "k", "op": "eq", "type": "string", "value": "x", "domain": []}
    doc = {"version": "0.4.0", "namespace": "ksre", "config_invariants": [{**rule(ISR_EXCEEDS), "when": {"all": [condition]}}]}
    assert list(schemas.validator(schemas.CONFIG_INVARIANTS).iter_errors(doc))


@pytest.mark.parametrize(
    "min_isr, factor, expected",
    [
        (3.0, 3, ["equals"]),
        (3, 3.0, ["equals"]),
        (4.0, 3.0, ["exceeds"]),
        (3.5, 3, "indeterminate"),
        (9007199254740991, 3, ["exceeds"]),
        (9007199254740992, 3, "indeterminate"),
        (-9007199254740991, 3, []),
        ("3.0", 3, "indeterminate"),
        (" 3 ", " 3 ", ["equals"]),
        (float("nan"), 3, "indeterminate"),
        (float("inf"), 3, "indeterminate"),
        (True, 3, "indeterminate"),
    ],
)
def test_number_reading_in_the_isr_rules(min_isr, factor, expected):
    names = {"equals": ISR_EQUALS, "exceeds": ISR_EXCEEDS}
    result = ci.evaluate_config({"config": {"min.insync.replicas": min_isr, "replication.factor": factor}}, "proposal")
    if expected == "indeterminate":
        assert sorted(v["code"] for v in result["violations"]) == [MISSING, MISSING]
        assert result["claim_status"] == "unverified"
    else:
        assert sorted(v["code"] for v in result["violations"]) == sorted(names[n] for n in expected)


@pytest.mark.parametrize("rate, expected", [(0.0, "violation"), (" 0 ", "violation"), ("\t0\n", "violation"), (9007199254740993, "indeterminate"), (1e300, "indeterminate"), (0.5, "indeterminate")])
def test_number_reading_in_the_throttle_rule(rate, expected):
    assert ci.evaluate_rule(rule(THROTTLE), {"config": {"leader.replication.throttled.rate": rate}}) == expected


def test_trimming_removes_only_space_tab_cr_and_lf():
    assert ci.read_integer(" 7") is None
    assert ci.read_integer(" 7") is None
    assert ci.read_integer(" \t\r\n7 \t\r\n") == 7
    assert ci.read_boolean(" true") is None
    assert ci.read_string(" x") == " x"


def test_wording_of_the_shipped_rules():
    rules = {r["id"]: r for r in ci.load_rules()}
    for rid in (ISR_EXCEEDS, ISR_EQUALS):
        assert "replication factor of 1" in rules[rid]["remediation"]
        assert "is 2 or" in rules[rid]["remediation"]
    flag = rules[ZK_FLAG]["explanation"]
    assert "Kafka documentation" not in flag
    assert "one command-line token" in flag
    assert "references" not in rules[ZK_FLAG]
    strimzi = rules[STRIMZI]
    assert "conversion tool" not in strimzi["remediation"]
    assert "an older target can still serve it" in " ".join(strimzi["explanation"].split())
    assert "strimzi_api_version_served is false" in " ".join(strimzi["explanation"].split())
    assert strimzi["references"] == [
        "Strimzi blog, API conversion",
        "Strimzi documentation, Deploying and Managing: upgrading Strimzi",
    ]
    assert "effectively stalls" in rules[THROTTLE]["explanation"]
    assert "does not make progress" not in rules[THROTTLE]["explanation"]


# --- values of the wrong type -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"config": {"retention.ms": [1]}},
        {"config": {"x": None}},
        {"context": {"owner": {"a": 1}}},
        {"context": {"kraft_mode": None}},
        {"config": {"x": 1, "y": (1, 2)}},
        {"config": {"x": {}}},
        {"config": {"x": b"1"}},
    ],
)
@pytest.mark.parametrize("gate, verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_a_value_that_is_not_a_string_a_number_or_a_boolean_fails_closed(bad, gate, verdict):
    result = ci.evaluate_config(bad, gate)
    assert (result["verdict"], result["claim_status"]) == (verdict, "unverified")
    assert [(v["code"], v["category"]) for v in result["violations"]] == [(MISSING, MISSING)]
    assert "rule" not in result["violations"][0]
    assert verdicts.check_payload(result).ok
    with pytest.raises(ValueError):
        ci.evaluate_rule(rule(ISR_EXCEEDS), bad)


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("given", [{"config": {"x": 1.5}}, {"config": {"x": 1.5, "retention.ms": "86400000"}}, {"context": {"ratio": 0.25}}, {"config": {"x": True, "y": ""}}])
def test_a_number_with_a_fraction_is_a_scalar(given, gate):
    result = ci.evaluate_config(given, gate)
    assert (result["verdict"], result["violations"]) == ("pass", [])


# --- domain applies only to comparisons ----------------------------------------------------------------------------------


def test_domain_is_ignored_by_the_evaluator_for_op_in():
    condition = {"source": "config", "key": "k", "op": "in", "type": "string", "values": ["a"], "domain": ["b"]}
    assert ci.evaluate_rule(custom([condition]), {"config": {"k": "a"}}) == "violation"
    assert ci.evaluate_rule(custom([condition]), {"config": {"k": "z"}}) == "no-violation"


@pytest.mark.parametrize(
    "condition",
    [
        {"source": "context", "key": "k", "op": "eq", "type": "string", "value": "x", "domain": ["a", 3.5]},
        {"source": "context", "key": "k", "op": "eq", "type": "string", "value": "x", "domain": ["a", 3]},
        {"source": "context", "key": "k", "op": "eq", "type": "string", "value": "x", "domain": [True]},
        {"source": "context", "key": "k", "op": "eq", "type": "integer", "value": 1, "domain": [1, "2"]},
        {"source": "context", "key": "k", "op": "eq", "type": "integer", "value": 1, "domain": [1.5]},
        {"source": "context", "key": "k", "op": "eq", "type": "boolean", "value": True, "domain": [True, "false"]},
        {"source": "context", "key": "k", "op": "eq", "type": "integer", "other": {"source": "config", "key": "j"}, "domain": ["a"]},
    ],
)
def test_domain_entries_must_have_the_declared_type(condition):
    from ksre import schemas

    doc = {"version": "0.4.0", "namespace": "ksre", "config_invariants": [{**rule(ISR_EXCEEDS), "when": {"all": [condition]}}]}
    assert list(schemas.validator(schemas.CONFIG_INVARIANTS).iter_errors(doc))


@pytest.mark.parametrize(
    "condition",
    [
        {"source": "context", "key": "k", "op": "eq", "type": "string", "value": "x", "domain": ["a", "b"]},
        {"source": "context", "key": "k", "op": "eq", "type": "integer", "value": 1, "domain": [1, 2]},
        {"source": "context", "key": "k", "op": "eq", "type": "boolean", "value": True, "domain": [True]},
        {"source": "context", "key": "k", "op": "gt", "type": "integer", "other": {"source": "config", "key": "j"}, "domain": [1]},
    ],
)
def test_domain_entries_of_the_declared_type_are_accepted(condition):
    from ksre import schemas

    doc = {"version": "0.4.0", "namespace": "ksre", "config_invariants": [{**rule(ISR_EXCEEDS), "when": {"all": [condition]}}]}
    assert list(schemas.validator(schemas.CONFIG_INVARIANTS).iter_errors(doc)) == []


# --- duplicate mapping keys ------------------------------------------------------------------------------------------------


def test_load_rules_refuses_a_duplicate_key(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("config_invariants:\n  - id: a\n    id: b\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate key 'id'"):
        ci.load_rules(path)


# --- process.roles on a ZooKeeper target --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "roles, mode, expected",
    [
        ("", "zookeeper", "no-violation"),
        ("   ", "zookeeper", "no-violation"),
        (" \t\r\n", "zookeeper", "no-violation"),
        ("", ABSENT, "no-violation"),
        ("   ", ABSENT, "no-violation"),
        ("", "ZooKeeper", "no-violation"),
        ("", "kraft", "no-violation"),
        ("broker", "zookeeper", "violation"),
        (" broker ", "zookeeper", "violation"),
        ("broker,controller", "zookeeper", "violation"),
        ("broker", "kraft", "no-violation"),
        ("broker", "both", "no-violation"),
        ("broker", ABSENT, "indeterminate"),
        ("broker", "ZooKeeper", "indeterminate"),
        ("broker", "", "indeterminate"),
    ],
)
def test_process_roles_fires_only_for_a_non_empty_value(roles, mode, expected):
    context = {} if mode is ABSENT else {"kraft_mode": mode}
    assert ci.evaluate_rule(rule(ROLES), {"config": {"process.roles": roles}, "context": context}) == expected


@pytest.mark.parametrize("gate, verdict", [("tool-execution", "block"), ("proposal", "repair")])
def test_an_empty_process_roles_on_a_zookeeper_target_passes_and_a_value_does_not(gate, verdict):
    empty = ci.evaluate_config({"config": {"process.roles": ""}, "context": {"kraft_mode": "zookeeper"}}, gate)
    assert (empty["verdict"], empty["violations"]) == ("pass", [])
    blank = ci.evaluate_config({"config": {"process.roles": "   "}, "context": {"kraft_mode": "zookeeper"}}, gate)
    assert (blank["verdict"], blank["violations"]) == ("pass", [])
    unknown_mode = ci.evaluate_config({"config": {"process.roles": ""}}, gate)
    assert (unknown_mode["verdict"], unknown_mode["violations"]) == ("pass", [])
    full = ci.evaluate_config({"config": {"process.roles": "broker"}, "context": {"kraft_mode": "zookeeper"}}, gate)
    assert (full["verdict"], [v["code"] for v in full["violations"]]) == (verdict, [ROLES])


def test_the_process_roles_rule_says_what_the_kafka_documentation_says():
    shipped = rule(ROLES)
    assert shipped["label"] == "Non-empty process.roles on a ZooKeeper target"
    assert "undefined or empty for ZooKeeper" in " ".join(shipped["explanation"].split())
    assert "present" not in [c["op"] for group in shipped["when"].values() for c in group]

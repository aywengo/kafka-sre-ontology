"""Verdict ordering, monotonicity, fail-closed replies, payload checks and precedence (src/ksre/verdicts.py)."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

import pytest
import yaml

from ksre import verdicts
from ksre.ownership import Target, resolve_ownership

ROOT = Path(__file__).parent.parent
CAT = "ksre:violation-category/"
UNSAT = CAT + "unsatisfiable-config"
FORBIDDEN = CAT + "forbidden-operation"
SECRET = CAT + "secret-exposure"
OWNERSHIP = CAT + "ownership-violation"
PRECONDITION_FAILED = CAT + "precondition-failed"
APPROVAL_REQUIRED = CAT + "approval-required"
CONTEXTS = ["tool-execution", "proposal"]
ISR_EXCEEDS = "ksre:config-invariant/min-isr-exceeds-replication-factor"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
GITOPS = "ksre:resource/gitops-kafka-repo"


def violation(category: str = UNSAT) -> dict[str, str]:
    return {"code": category, "category": category}


def payload(det: str = "block", final: str | None = None, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "contract_version": "0.4.0",
        "gate_context": "tool-execution",
        "deterministic_verdict": det,
        "verdict": det if final is None else final,
        "violations": [] if det == "pass" else [violation()],
    }
    base.update(over)
    return base


def mode_of(check: verdicts.PayloadCheck) -> str | None:
    assert not check.ok
    assert check.problems
    return check.failure_mode


# --- ordering ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "words, expected",
    [
        (["pass"], "pass"),
        (["pass", "escalate"], "escalate"),
        (["escalate", "repair"], "repair"),
        (["repair", "block"], "block"),
        (["block", "pass"], "block"),
        (["pass", "repair", "escalate"], "repair"),
        (["block", "repair", "escalate", "pass"], "block"),
        (("escalate", "escalate"), "escalate"),
        (iter(["pass", "block"]), "block"),
    ],
)
def test_strictest(words, expected):
    assert verdicts.strictest(words) == expected


@pytest.mark.parametrize("bad", [[], ["unverified"], ["pass", "maybe"], [None], [["pass"]], ["PASS"], "block", [3]])
def test_strictest_rejects_empty_and_unknown(bad):
    with pytest.raises(ValueError):
        verdicts.strictest(bad)


def test_vocabulary_is_read_from_the_definitions():
    data = yaml.safe_load((ROOT / "definitions" / "verification.yaml").read_text(encoding="utf-8"))
    verdict_term = next(t for t in data["terms"] if t["id"] == "ksre:verification-verdict")
    vocab = verdicts._vocab()
    assert vocab.verdicts == tuple(verdict_term["ordered"]) == ("pass", "escalate", "repair", "block")
    assert vocab.gate_contexts == ("proposal", "tool-execution")
    assert vocab.version == "0.4.0"
    assert verdicts.contract_version() == "0.4.0"


# --- monotonicity: the full table ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "deterministic, action, expected",
    [
        ("pass", None, "pass"),
        ("pass", "annotate", "pass"),
        ("pass", "escalate", "escalate"),
        ("escalate", None, "escalate"),
        ("escalate", "annotate", "escalate"),
        ("escalate", "escalate", "escalate"),
        ("repair", None, "repair"),
        ("repair", "annotate", "repair"),
        ("repair", "escalate", "repair"),
        ("block", None, "block"),
        ("block", "annotate", "block"),
        ("block", "escalate", "block"),
    ],
)
def test_apply_judge_table(deterministic, action, expected):
    assert verdicts.apply_judge(deterministic, action) == expected


@pytest.mark.parametrize("action", ["pass", "repair", "block", "downgrade", "", 0, ["escalate"], "ESCALATE", False, {}])
@pytest.mark.parametrize("deterministic", ["pass", "escalate", "repair", "block"])
def test_apply_judge_refuses_every_other_action(deterministic, action):
    with pytest.raises(ValueError):
        verdicts.apply_judge(deterministic, action)


@pytest.mark.parametrize("deterministic", ["unverified", "", None, "maybe", ["pass"]])
def test_apply_judge_refuses_unknown_deterministic_verdict(deterministic):
    for action in (None, "annotate", "escalate"):
        with pytest.raises(ValueError):
            verdicts.apply_judge(deterministic, action)


@pytest.mark.parametrize(
    "det, final, judge",
    [
        ("block", "pass", None),
        ("block", "repair", None),
        ("block", "escalate", None),
        ("block", "pass", {"action": "escalate"}),
        ("block", "escalate", {"action": "escalate"}),
        ("repair", "pass", None),
        ("repair", "escalate", None),
        ("repair", "escalate", {"action": "escalate"}),
        ("escalate", "pass", None),
        ("pass", "repair", None),
        ("pass", "block", None),
        ("pass", "block", {"action": "escalate"}),
        ("pass", "escalate", None),
        ("pass", "escalate", {"action": "annotate"}),
    ],
)
def test_check_payload_rejects_a_changed_verdict(det, final, judge):
    extra = {} if judge is None else {"judge": judge}
    check = verdicts.check_payload(payload(det, final, **extra))
    assert mode_of(check) == "malformed-reply"


def test_check_payload_accepts_a_judge_escalation_of_pass():
    check = verdicts.check_payload(payload("pass", "escalate", judge={"action": "escalate", "note": "n"}))
    assert check.ok
    assert check.failure_mode is None
    assert check.problems == ()


@pytest.mark.parametrize(
    "det, action",
    [("pass", "annotate"), ("escalate", "annotate"), ("escalate", "escalate"), ("repair", "annotate"), ("repair", "escalate"),
     ("block", "annotate"), ("block", "escalate")],
)
def test_check_payload_accepts_an_unchanged_verdict_with_a_judge_that_changes_nothing(det, action):
    assert verdicts.check_payload(payload(det, judge={"action": action})).ok


def test_a_judge_escalation_may_not_be_dropped():
    # deterministic pass, verdict pass, judge action escalate: apply_judge gives escalate
    check = verdicts.check_payload(payload("pass", "pass", judge={"action": "escalate"}))
    assert mode_of(check) == "malformed-reply"
    assert "does not follow" in check.problems[0]


def test_payload_check_is_frozen():
    check = verdicts.check_payload(payload())
    with pytest.raises(Exception):
        check.ok = False  # type: ignore[misc]


# --- schema, unverified, versions, digests -----------------------------------------------------------------


@pytest.mark.parametrize("field", ["verdict", "deterministic_verdict"])
def test_unverified_as_a_verdict_is_malformed(field):
    check = verdicts.check_payload(payload(**{field: "unverified"}))
    assert mode_of(check) == "malformed-reply"


@pytest.mark.parametrize("gate, expected", [("tool-execution", "block"), ("proposal", "repair")])
def test_resolve_reply_refuses_unverified_as_a_verdict(gate, expected):
    result = verdicts.resolve_reply(payload(final="unverified", gate_context=gate), gate)
    assert result["verdict"] == expected
    assert result["failure_mode"] == "malformed-reply"
    assert result["claim_status"] == "unverified"


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "pass",
        5,
        [],
        {},
        {"verdict": "pass"},
        payload(extra=1),
        payload(gate_context="http"),
        payload(violations="none"),
        payload(violations=[{"code": UNSAT}]),
        payload(bundle_digest="sha256:ABC"),
        payload(bundle_digest="sha256:" + "a" * 64 + "\n"),
        payload(quarantined="no"),
        payload(failure_mode="exploded"),
        payload(judge={"action": "downgrade"}),
        payload(contract_version=3),
    ],
)
def test_schema_failures_are_malformed(bad):
    assert mode_of(verdicts.check_payload(bad)) == "malformed-reply"


@pytest.mark.parametrize("version", ["0.2.0", "1.0.0", "0.3.0", "0.30.0", "10.3.0"])
def test_other_contract_versions_are_unknown(version):
    check = verdicts.check_payload(payload(contract_version=version))
    assert mode_of(check) == "unknown-schema-or-version"


@pytest.mark.parametrize("version", ["0.4.0\n", "0.3", "v0.4.0", "0.4.x", "", " 0.4.0", "1.0.0-rc1", "0.4.01", "0.03.0", "00.4.0", "01.0.0", "0.4.00"])
def test_ill_formed_contract_versions_are_malformed(version):
    assert mode_of(verdicts.check_payload(payload(contract_version=version))) == "malformed-reply"


def test_missing_contract_version_is_malformed():
    bad = payload()
    del bad["contract_version"]
    assert mode_of(verdicts.check_payload(bad)) == "malformed-reply"
    assert mode_of(verdicts.check_payload({"verdict": "pass", "surprise": 1})) == "malformed-reply"


@pytest.mark.parametrize(
    "gate, verdict, quarantined",
    [("tool-execution", "block", False), ("proposal", "repair", False)],
)
def test_another_contract_version_with_another_shape_is_unknown_schema(gate, verdict, quarantined):
    # A 1.0.0 reply may have fields this contract does not know. The version is decided first.
    reply = {"contract_version": "1.0.0", "gate_context": gate, "outcome": {"nested": [1, 2]}, "extra": True}
    assert verdicts.check_payload(reply).failure_mode == "unknown-schema-or-version"
    result = verdicts.resolve_reply(reply, gate)
    assert result["verdict"] == verdict
    assert result["failure_mode"] == "unknown-schema-or-version"
    assert result["claim_status"] == "unverified"
    assert result["quarantined"] is quarantined
    assert [v["code"] for v in result["violations"]] == [CAT + "unknown-schema-or-version"]


def test_the_version_is_decided_before_the_digest_and_the_schema():
    reply = payload(contract_version="2.0.0", bundle_digest="not a digest", surprise=1)
    assert verdicts.check_payload(reply, expected_digest=DIGEST_A).failure_mode == "unknown-schema-or-version"


def test_missing_precondition_verdicts_are_pinned():
    # ksre:violation-category/R4
    assert verdicts.MISSING_PRECONDITION_VERDICT == {"tool-execution": "block", "proposal": "repair"}


@pytest.mark.parametrize("version", ["0.4.0", "0.4.7", "0.4.12"])
def test_compatible_contract_versions_are_accepted(version):
    assert verdicts.check_payload(payload(contract_version=version)).ok


def test_digest_checks():
    assert mode_of(verdicts.check_payload(payload(bundle_digest=DIGEST_A), expected_digest=DIGEST_B)) == "unknown-schema-or-version"
    assert verdicts.check_payload(payload(bundle_digest=DIGEST_A), expected_digest=DIGEST_A).ok
    assert verdicts.check_payload(payload(bundle_digest=DIGEST_A)).ok
    # A pinned digest and a reply without one is not the pinned bundle.
    assert mode_of(verdicts.check_payload(payload(), expected_digest=DIGEST_B)) == "unknown-schema-or-version"


# --- violation codes -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_violation",
    [
        {"code": "ksre:config-invariant/made-up", "category": UNSAT},
        {"code": CAT + "made-up", "category": CAT + "made-up"},
        {"code": ISR_EXCEEDS, "category": CAT + "availability-risk"},  # a rule code with another rule's category
        {"code": UNSAT, "category": CAT + "availability-risk"},  # a category id with another category
        {"code": CAT + "missing-precondition", "category": ISR_EXCEEDS.replace("config-invariant", "violation-category")},
        {"code": "ksre:violation-category/unsatisfiable-config/x", "category": UNSAT},
    ],
)
def test_unknown_or_mismatched_codes_are_malformed(bad_violation):
    check = verdicts.check_payload(payload(violations=[bad_violation]))
    assert mode_of(check) == "malformed-reply"
    assert "violations[0]" in check.problems[0]


def test_a_rule_code_with_its_own_category_is_accepted():
    ok = payload(violations=[{"code": ISR_EXCEEDS, "category": UNSAT, "rule": ISR_EXCEEDS}])
    assert verdicts.check_payload(ok).ok


@pytest.mark.parametrize(
    "gate, verdict, quarantined",
    [("tool-execution", "block", False), ("proposal", "repair", True)],
)
def test_resolve_reply_fails_closed_on_unknown_codes(gate, verdict, quarantined):
    bad = payload(gate_context=gate, violations=[{"code": "ksre:config-invariant/made-up", "category": UNSAT}])
    result = verdicts.resolve_reply(bad, gate)
    assert result["verdict"] == verdict
    assert result["deterministic_verdict"] == verdict
    assert result["claim_status"] == "unverified"
    assert result["quarantined"] is quarantined
    assert result["failure_mode"] == "malformed-reply"
    assert [v["code"] for v in result["violations"]] == [CAT + "verifier-failure"]


def test_known_violation_codes():
    codes = verdicts.known_violation_codes()
    assert len(codes) == 15 + 8
    assert codes[ISR_EXCEEDS] == UNSAT
    assert codes["ksre:config-invariant/min-isr-equals-replication-factor"] == CAT + "availability-risk"
    assert codes[CAT + "secret-exposure"] == CAT + "secret-exposure"
    assert codes[CAT + "verifier-failure"] == CAT + "verifier-failure"
    assert codes[PRECONDITION_FAILED] == PRECONDITION_FAILED
    assert codes[APPROVAL_REQUIRED] == APPROVAL_REQUIRED
    assert "unverified" not in codes
    codes.clear()
    assert len(verdicts.known_violation_codes()) == 23


# --- fail closed -----------------------------------------------------------------------------------------------------

# mode, gate context -> (verdict, code, quarantined)
FAIL_TABLE = [
    ("unknown-schema-or-version", "tool-execution", "block", CAT + "unknown-schema-or-version", False),
    ("unknown-schema-or-version", "proposal", "repair", CAT + "unknown-schema-or-version", False),
    ("malformed-reply", "tool-execution", "block", CAT + "verifier-failure", False),
    ("malformed-reply", "proposal", "repair", CAT + "verifier-failure", True),
    ("timeout", "tool-execution", "block", CAT + "verifier-failure", False),
    ("timeout", "proposal", "repair", CAT + "verifier-failure", True),
    ("verifier-unreachable", "tool-execution", "block", CAT + "verifier-failure", False),
    ("verifier-unreachable", "proposal", "repair", CAT + "verifier-failure", True),
]


@pytest.mark.parametrize("mode, gate, verdict, code, quarantined", FAIL_TABLE)
def test_fail_closed_table(mode, gate, verdict, code, quarantined):
    result = verdicts.fail_closed(mode, gate)
    assert result["gate_context"] == gate
    assert result["verdict"] == verdict
    assert result["deterministic_verdict"] == verdict
    assert result["violations"][0]["code"] == code
    assert result["violations"][0]["category"] == code
    assert len(result["violations"]) == 1
    assert result["claim_status"] == "unverified"
    assert result["quarantined"] is quarantined
    assert result["failure_mode"] == mode
    assert result["contract_version"] == "0.4.0"
    assert verdicts.check_payload(result).ok


@pytest.mark.parametrize("mode", ["exploded", "", None, 3, ["timeout"], {}, "TIMEOUT"])
@pytest.mark.parametrize("gate, verdict, quarantined", [("tool-execution", "block", False), ("proposal", "repair", True)])
def test_unknown_failure_mode_is_malformed_reply(mode, gate, verdict, quarantined):
    result = verdicts.fail_closed(mode, gate)
    assert (result["failure_mode"], result["verdict"], result["quarantined"]) == ("malformed-reply", verdict, quarantined)


@pytest.mark.parametrize("gate", [None, "", "http", 3, ["proposal"], "Proposal"])
def test_fail_closed_with_unknown_gate_context_is_tool_execution(gate):
    result = verdicts.fail_closed("timeout", gate)
    assert (result["gate_context"], result["verdict"], result["quarantined"]) == ("tool-execution", "block", False)


@pytest.mark.parametrize("value, expected", [("proposal", "proposal"), ("tool-execution", "tool-execution"), (None, "tool-execution"),
                                              ("", "tool-execution"), ("batch", "tool-execution"), (7, "tool-execution"), ([], "tool-execution")])
def test_resolve_gate_context(value, expected):
    assert verdicts.resolve_gate_context(value) == expected


def test_check_payload_enforces_failure_mode_consistency():
    good = verdicts.fail_closed("timeout", "proposal")
    assert verdicts.check_payload(good).ok
    for change in (
        {"quarantined": False},
        {"failure_mode": "unknown-schema-or-version"},  # quarantined would have to be false
        {"deterministic_verdict": "escalate", "verdict": "escalate"},  # below the row of the table
    ):
        assert mode_of(verdicts.check_payload({**good, **change})) == "malformed-reply", change
    stricter = {**good, "verdict": "block", "deterministic_verdict": "block"}
    assert verdicts.check_payload(stricter).ok  # a stricter verdict than the table's is valid
    tool = verdicts.fail_closed("timeout", "tool-execution")
    assert mode_of(verdicts.check_payload({**tool, "quarantined": True})) == "malformed-reply"
    assert mode_of(verdicts.check_payload({**tool, "verdict": "repair", "deterministic_verdict": "repair"})) == "malformed-reply"


def test_quarantine_without_a_failure_mode_is_allowed_only_for_a_proposal():
    unverified = {"claim_status": "unverified", "quarantined": True}
    assert verdicts.check_payload(payload(gate_context="proposal", **unverified)).ok
    assert mode_of(verdicts.check_payload(payload(gate_context="tool-execution", **unverified))) == "malformed-reply"


def test_quarantine_needs_an_unverified_claim_status_and_a_verdict_other_than_pass():
    assert mode_of(verdicts.check_payload(payload(gate_context="proposal", quarantined=True))) == "malformed-reply"
    assert mode_of(verdicts.check_payload(payload(gate_context="proposal", claim_status="cited", quarantined=True))) == "malformed-reply"
    assert mode_of(verdicts.check_payload(payload("pass", gate_context="proposal", quarantined=True, claim_status="unverified"))) == "malformed-reply"
    assert mode_of(verdicts.check_payload(payload("pass", gate_context="proposal", quarantined=True))) == "malformed-reply"


# --- resolve_reply -------------------------------------------------------------------------------------------------------


def test_resolve_reply_keeps_a_valid_reply_unchanged():
    reply = payload("repair", gate_context="proposal")
    snapshot = copy.deepcopy(reply)
    result = verdicts.resolve_reply(reply, "proposal")
    assert result == reply
    assert result is not reply  # a deep copy: the caller's object is never shared
    result["violations"][0]["code"] = "changed"
    assert reply == snapshot


def test_resolve_reply_keeps_a_valid_failure_payload():
    reply = verdicts.fail_closed("timeout", "proposal")
    result = verdicts.resolve_reply(reply, "proposal")
    assert result == reply
    assert result is not reply


@pytest.mark.parametrize(
    "reply_gate, caller_gate, verdict, quarantined",
    [("proposal", "tool-execution", "block", False), ("tool-execution", "proposal", "repair", True), ("proposal", None, "block", False)],
)
def test_a_gate_context_mismatch_is_malformed(reply_gate, caller_gate, verdict, quarantined):
    reply = payload("pass", gate_context=reply_gate)
    result = verdicts.resolve_reply(reply, caller_gate)
    assert (result["verdict"], result["failure_mode"], result["quarantined"]) == (verdict, "malformed-reply", quarantined)


def test_a_failure_payload_for_another_gate_context_is_replaced():
    result = verdicts.resolve_reply(verdicts.fail_closed("timeout", "tool-execution"), "proposal")
    assert (result["gate_context"], result["verdict"], result["failure_mode"]) == ("proposal", "repair", "malformed-reply")


def test_resolve_reply_applies_the_expected_digest():
    result = verdicts.resolve_reply(payload(bundle_digest=DIGEST_A), "tool-execution", expected_digest=DIGEST_B)
    assert (result["verdict"], result["failure_mode"]) == ("block", "unknown-schema-or-version")
    assert verdicts.resolve_reply(payload(bundle_digest=DIGEST_A), "tool-execution", expected_digest=DIGEST_A)["verdict"] == "block"


def _deep() -> list[Any]:
    value: list[Any] = []
    for _ in range(50_000):
        value = [value]
    return value


class Hostile:
    def __eq__(self, other: object) -> bool:
        raise RuntimeError("no comparing")

    __hash__ = None  # type: ignore[assignment]


JUNK = {
    "none": None,
    "string": "pass",
    "empty-string": "",
    "int": 5,
    "float-nan": math.nan,
    "bytes": b"pass",
    "empty-list": [],
    "list-of-lists": [[], [[]]],
    "empty-dict": {},
    "set": {1, 2},
    "tuple": ("pass",),
    "deep-list": _deep(),
    "unhashable-values": {"verdict": ["pass"], "deterministic_verdict": {"a": []}, "violations": [{"code": {}, "category": []}]},
    "nested-junk": {"contract_version": "0.4.0", "gate_context": [[]], "violations": {"x": {"y": [1, {}]}}, "claims": [[]]},
    "non-string-keys": {1: 2, None: [3], (1, 2): {}},
    "hostile-object": Hostile(),
    "hostile-in-payload": {**payload(), "judge": Hostile()},
    "claims-junk": payload(claims=[{"id": [], "status": {}}, 5, None]),
    "derived-junk": payload(claims=[{"id": "c1", "status": "inferred", "derived_from": [[], {}]}]),
}


@pytest.mark.parametrize("name", sorted(JUNK))
@pytest.mark.parametrize("gate", ["tool-execution", "proposal", None, [], Hostile()])
def test_resolve_reply_never_raises_and_never_passes_junk(name, gate):
    result = verdicts.resolve_reply(JUNK[name], gate)
    assert result["verdict"] in ("block", "repair")
    assert result["verdict"] != "pass"
    assert result["claim_status"] == "unverified"
    assert result["failure_mode"] == "malformed-reply"
    assert verdicts.check_payload(result).ok
    json.dumps(result)


@pytest.mark.parametrize("name", sorted(JUNK))
def test_check_payload_never_raises_on_junk(name):
    check = verdicts.check_payload(JUNK[name])
    assert not check.ok
    assert check.failure_mode == "malformed-reply"


# --- precedence --------------------------------------------------------------------------------------------------------------

CODE_EXEC = "ksre:forbidden-operation/code-execution"
SECRET_READ = "ksre:forbidden-operation/secret-read"
CRED_ARGS = "ksre:forbidden-operation/credential-in-arguments"
REDIRECT = "deny_and_redirect_to_gitops"
BLOCK_DESTRUCTIVE = "block_destructive"

# forbidden operations, on_violation, redirect target, expected verdict, expected codes, redirect expected in output
PRECEDENCE = [
    ([CODE_EXEC], None, None, "block", [FORBIDDEN], False),  # forbidden only
    ([], REDIRECT, GITOPS, "repair", [OWNERSHIP], True),  # redirect only
    ([CODE_EXEC], REDIRECT, GITOPS, "block", [FORBIDDEN], False),  # forbidden and redirect
    ([CODE_EXEC], BLOCK_DESTRUCTIVE, GITOPS, "block", [FORBIDDEN], False),  # forbidden and block_destructive
    ([SECRET_READ], None, None, "block", [FORBIDDEN, SECRET], False),
    ([CRED_ARGS], REDIRECT, GITOPS, "block", [FORBIDDEN, SECRET], False),
    ([CODE_EXEC, SECRET_READ], None, None, "block", [FORBIDDEN, SECRET], False),
    (["ksre:forbidden-operation/made-up"], None, None, "block", [FORBIDDEN], False),  # an unrecognised id still blocks
    (["not even an id"], REDIRECT, GITOPS, "block", [FORBIDDEN], False),
    ([42], None, None, "block", [FORBIDDEN], False),
    ([], BLOCK_DESTRUCTIVE, None, "block", [OWNERSHIP], False),
    ([], BLOCK_DESTRUCTIVE, GITOPS, "block", [OWNERSHIP], False),
    ([], None, GITOPS, "repair", [OWNERSHIP], True),  # a redirect target alone
    ([], REDIRECT, None, "repair", [OWNERSHIP], False),  # the redirect policy without a target
    ([], "deny_and_redirect_to_cr", None, "repair", [OWNERSHIP], False),  # an unrecognised policy still repairs
    ([], None, None, "pass", [], False),
    (None, None, None, "pass", [], False),
    ([], "", "", "block", [OWNERSHIP], False),  # an empty string is not null
]


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("forbidden, on_violation, target, verdict, codes, has_redirect", PRECEDENCE)
def test_operation_verdict_precedence(forbidden, on_violation, target, verdict, codes, has_redirect, gate):
    result = verdicts.operation_verdict(
        forbidden_operations=forbidden, on_violation=on_violation, redirect_target=target, gate_context=gate
    )
    assert result["verdict"] == verdict
    assert result["deterministic_verdict"] == verdict
    assert result["gate_context"] == gate
    assert [v["code"] for v in result["violations"]] == codes
    assert [v["category"] for v in result["violations"]] == codes
    assert any("redirect_target" in v for v in result["violations"]) is has_redirect
    if has_redirect:
        assert result["violations"][0]["redirect_target"] == GITOPS
    if forbidden:
        assert "redirect_target" not in json.dumps(result)
        assert GITOPS not in json.dumps(result)
    assert verdicts.check_payload(result).ok
    assert verdicts.resolve_reply(result, gate) == result


def test_operation_verdict_without_a_gate_context_is_tool_execution():
    result = verdicts.operation_verdict(forbidden_operations=[], on_violation=REDIRECT, redirect_target=GITOPS, gate_context=None)
    assert result["gate_context"] == "tool-execution"


def test_operation_verdict_accepts_a_single_string_and_other_iterables():
    for ops in (CODE_EXEC, (CODE_EXEC,), {CODE_EXEC}, iter([CODE_EXEC])):
        result = verdicts.operation_verdict(forbidden_operations=ops, on_violation=None, redirect_target=None, gate_context="proposal")
        assert result["verdict"] == "block"
    assert verdicts.operation_verdict(forbidden_operations=7, on_violation=None, redirect_target=None, gate_context="proposal")["verdict"] == "block"


@pytest.mark.parametrize("det", ["escalate", "repair"])
@pytest.mark.parametrize("category", [FORBIDDEN, SECRET])
def test_check_payload_requires_block_for_forbidden_and_secret_violations(det, category):
    check = verdicts.check_payload(payload(det, violations=[violation(category)]))
    assert mode_of(check) == "malformed-reply"
    assert "requires at least 'block'" in check.problems[0]
    assert verdicts.check_payload(payload("block", violations=[violation(category)])).ok


@pytest.mark.parametrize("det", ["escalate", "repair"])
def test_check_payload_requires_block_even_beside_other_violations(det):
    check = verdicts.check_payload(payload(det, violations=[violation(UNSAT), violation(SECRET)]))
    assert mode_of(check) == "malformed-reply"


# --- violations and the deterministic verdict --------------------------------------------------------------------------------------


def test_a_non_pass_verdict_needs_a_violation_and_pass_needs_none():
    assert mode_of(verdicts.check_payload(payload("block", violations=[]))) == "malformed-reply"
    assert mode_of(verdicts.check_payload(payload("repair", violations=[]))) == "malformed-reply"
    assert mode_of(verdicts.check_payload(payload("pass", violations=[violation()]))) == "malformed-reply"
    assert verdicts.check_payload(payload("pass")).ok


# --- claims --------------------------------------------------------------------------------------------------------------------------


def claim(cid: str, status: str, **extra: Any) -> dict[str, Any]:
    return {"id": cid, "status": status, **extra}


BAD_CLAIMS = {
    "duplicate-ids": [claim("c1", "observed"), claim("c1", "cited")],
    "derived-from-on-observed": [claim("c0", "observed"), claim("c1", "observed", derived_from=["c0"])],
    "derived-from-on-cited": [claim("c0", "observed"), claim("c1", "cited", derived_from=["c0"])],
    "derived-from-on-unverified": [claim("c0", "observed"), claim("c1", "unverified", derived_from=["c0"])],
    "inferred-without-derived-from": [claim("c1", "inferred")],
    "inferred-with-empty-derived-from": [claim("c1", "inferred", derived_from=[])],
    "dangling-reference": [claim("c1", "inferred", derived_from=["c9"])],
    "derived-from-unverified": [claim("c0", "unverified"), claim("c1", "inferred", derived_from=["c0"])],
    "self-cycle": [claim("c1", "inferred", derived_from=["c1"])],
    "two-cycle": [claim("c1", "inferred", derived_from=["c2"]), claim("c2", "inferred", derived_from=["c1"])],
    "three-cycle": [
        claim("c1", "inferred", derived_from=["c2"]),
        claim("c2", "inferred", derived_from=["c3"]),
        claim("c3", "inferred", derived_from=["c1"]),
    ],
    "cycle-behind-a-valid-claim": [
        claim("c0", "observed"),
        claim("c1", "inferred", derived_from=["c0", "c2"]),
        claim("c2", "inferred", derived_from=["c3"]),
        claim("c3", "inferred", derived_from=["c2"]),
    ],
}


@pytest.mark.parametrize("name", sorted(BAD_CLAIMS))
def test_bad_claims_are_rejected(name):
    check = verdicts.check_payload(payload("block", claims=copy.deepcopy(BAD_CLAIMS[name])))
    assert mode_of(check) == "malformed-reply"


def test_an_unverified_claim_with_pass_is_rejected():
    check = verdicts.check_payload(payload("pass", claims=[claim("c1", "unverified")]))
    assert mode_of(check) == "malformed-reply"
    assert "never pass" in check.problems[0]


def test_unverified_claim_status_with_pass_is_rejected():
    assert mode_of(verdicts.check_payload(payload("pass", claim_status="unverified"))) == "malformed-reply"


# gate context, deterministic verdict, accepted (an unverified claim is at least repair on a proposal, block on tool-execution)
UNVERIFIED_CASES = [
    ("tool-execution", "pass", False),
    ("tool-execution", "escalate", False),
    ("tool-execution", "repair", False),
    ("tool-execution", "block", True),
    ("proposal", "pass", False),
    ("proposal", "escalate", False),
    ("proposal", "repair", True),
    ("proposal", "block", True),
]


@pytest.mark.parametrize("gate, det, accepted", UNVERIFIED_CASES)
def test_an_unverified_claim_needs_repair_on_a_proposal_and_block_on_tool_execution(gate, det, accepted):
    by_claim = payload(det, gate_context=gate, claims=[claim("c1", "unverified")])
    by_status = payload(det, gate_context=gate, claim_status="unverified")
    for reply in (by_claim, by_status):
        check = verdicts.check_payload(reply)
        assert check.ok is accepted, check.problems
        if not accepted:
            assert mode_of(check) == "malformed-reply"
            assert "never pass or escalate" in check.problems[0]


def test_generated_results_with_unverified_claims_satisfy_the_rule():
    from ksre import config_invariants

    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        failed = verdicts.fail_closed("timeout", gate)
        assert (failed["claim_status"], failed["verdict"]) == ("unverified", verdict)
        assert verdicts.check_payload(failed).ok
        unknown = config_invariants.evaluate_config({"config": {"min.insync.replicas": 2}}, gate)
        assert (unknown["claim_status"], unknown["verdict"]) == ("unverified", verdict)
        assert verdicts.check_payload(unknown).ok


# ownership-violation and the other minimums (R9)


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("det, accepted", [("escalate", False), ("repair", True), ("block", True)])
def test_ownership_violation_requires_at_least_repair(gate, det, accepted):
    check = verdicts.check_payload(payload(det, gate_context=gate, violations=coded(OWNERSHIP)))
    assert check.ok is accepted
    if not accepted:
        assert "requires at least 'repair'" in check.problems[0]


@pytest.mark.parametrize(
    "gate, det, accepted",
    [("tool-execution", "escalate", False), ("tool-execution", "repair", False), ("tool-execution", "block", True),
     ("proposal", "escalate", False), ("proposal", "repair", True), ("proposal", "block", True)],
)
def test_unsupported_claim_requires_block_on_tool_execution_and_repair_on_proposal(gate, det, accepted):
    assert verdicts.check_payload(payload(det, gate_context=gate, violations=coded(CAT + "unsupported-claim"))).ok is accepted


@pytest.mark.parametrize("category", ["invented-config-key", "version-mismatch", "deprecated-or-removed", "dangerous-default", "availability-risk", "unsatisfiable-config"])
@pytest.mark.parametrize("gate", CONTEXTS)
def test_any_other_code_requires_at_least_escalate(category, gate):
    assert verdicts.required_verdict(CAT + category, gate) == "escalate"
    assert verdicts.check_payload(payload("escalate", gate_context=gate, violations=coded(CAT + category))).ok


# required_verdict is safe to call with anything


@pytest.mark.parametrize("gate", [None, "", "http", 5, ["proposal"], {}, "TOOL-EXECUTION"])
def test_required_verdict_treats_an_unknown_gate_context_as_tool_execution(gate):
    assert verdicts.required_verdict(ZK_FLAG, gate) == "block"
    assert verdicts.required_verdict(MISSING, gate) == "block"


@pytest.mark.parametrize("code", ["ksre:config-invariant/made-up", CAT + "made-up", "", "unverified", None, 5, ["x"], {}, b"x"])
def test_required_verdict_rejects_a_code_that_is_not_known(code):
    with pytest.raises(ValueError):
        verdicts.required_verdict(code, "proposal")


# resolve_reply returns plain data


def test_resolve_reply_returns_plain_dict_and_list_objects():
    class Mapping(dict):
        pass

    class Sequence(list):
        pass

    class Text(str):
        pass

    reply = Mapping(payload("repair", gate_context="proposal"))
    reply["violations"] = Sequence([Mapping({"code": Text(UNSAT), "category": Text(UNSAT)})])
    result = verdicts.resolve_reply(reply, "proposal")
    assert result["verdict"] == "repair"
    assert type(result) is dict
    assert type(result["violations"]) is list
    assert type(result["violations"][0]) is dict
    assert type(result["violations"][0]["code"]) is str
    assert type(result["gate_context"]) is str
    assert result == {**payload("repair", gate_context="proposal"), "violations": [{"code": UNSAT, "category": UNSAT}]}


def test_a_valid_chain_is_accepted():
    claims = [
        claim("c0", "observed", text="t", source="a scoped collector"),
        claim("c1", "cited", text="t", source="a pinned catalogue entry"),
        claim("c2", "inferred", derived_from=["c0", "c1"]),
        claim("c3", "inferred", derived_from=["c2", "c0"]),
    ]
    assert verdicts.check_payload(payload("pass", claims=claims, claim_status="observed")).ok


def test_a_long_chain_does_not_exhaust_the_stack():
    claims = [claim("c0", "observed")] + [claim(f"c{i}", "inferred", derived_from=[f"c{i - 1}"]) for i in range(1, 3000)]
    assert verdicts.check_payload(payload("pass", claims=claims)).ok
    claims[0] = claim("c0", "inferred", derived_from=["c2999"])
    assert mode_of(verdicts.check_payload(payload("block", claims=claims))) == "malformed-reply"


# --- integration with the ownership model ------------------------------------------------------------------------------------------------


def test_precedence_against_the_real_ownership_model():
    ownership_doc = yaml.safe_load((ROOT / "operational" / "ownership.yaml").read_text(encoding="utf-8"))
    facts = yaml.safe_load((ROOT / "tests" / "fixtures" / "ownership" / "known_owner.yaml").read_text(encoding="utf-8"))["facts"]
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )
    resolved = resolve_ownership(ownership_doc, target, facts, "2026-11-29T22:30:00Z")
    assert resolved.blocked is True
    assert resolved.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    assert resolved.prohibited_live_action == {"invariant_id": "ksre:ownership-invariant/R1", "on_violation": "block_destructive"}

    for gate in CONTEXTS:
        # The ownership model alone: block, and the redirect is a place to go, not a repair.
        owned = verdicts.operation_verdict(
            forbidden_operations=[],
            on_violation=resolved.prohibited_live_action["on_violation"],
            redirect_target=resolved.immediate_redirect,
            gate_context=gate,
        )
        assert owned["verdict"] == "block"
        # The same call also reads a Secret value: forbidden-operation wins and no redirect is offered.
        both = verdicts.operation_verdict(
            forbidden_operations=[SECRET_READ],
            on_violation=resolved.prohibited_live_action["on_violation"],
            redirect_target=resolved.immediate_redirect,
            gate_context=gate,
        )
        assert both["verdict"] == "block"
        assert [v["code"] for v in both["violations"]] == [FORBIDDEN, SECRET]
        assert "redirect_target" not in json.dumps(both)
        assert resolved.immediate_redirect not in json.dumps(both)
        assert verdicts.check_payload(both).ok


# --- required verdicts (R9), the check order, forbidden redirects, failure payloads, operation mapping ---------------------

ZK_FLAG = "ksre:config-invariant/zookeeper-flag-in-kraft-mode"
STRIMZI = "ksre:config-invariant/strimzi-removed-api-version"
EQUALS = "ksre:config-invariant/min-isr-equals-replication-factor"
MISSING = CAT + "missing-precondition"
FAILURE = CAT + "verifier-failure"
UNKNOWN_SCHEMA = CAT + "unknown-schema-or-version"
DEPRECATED = CAT + "deprecated-or-removed"
VERSION_MISMATCH = CAT + "version-mismatch"
AVAILABILITY = CAT + "availability-risk"


def coded(code: str, category: str | None = None, **extra: Any) -> list[dict[str, Any]]:
    return [{"code": code, "category": category or code, **extra}]


# code, category, gate context, deterministic verdict, accepted (R9: at least as strict as the code requires)
R9_CASES = [
    (ZK_FLAG, DEPRECATED, "tool-execution", "escalate", False),
    (ZK_FLAG, DEPRECATED, "tool-execution", "repair", False),
    (ZK_FLAG, DEPRECATED, "tool-execution", "block", True),
    (ZK_FLAG, DEPRECATED, "proposal", "escalate", False),
    (ZK_FLAG, DEPRECATED, "proposal", "repair", True),
    (ZK_FLAG, DEPRECATED, "proposal", "block", True),
    (STRIMZI, VERSION_MISMATCH, "tool-execution", "escalate", False),
    (STRIMZI, VERSION_MISMATCH, "tool-execution", "repair", False),
    (STRIMZI, VERSION_MISMATCH, "tool-execution", "block", True),
    (STRIMZI, VERSION_MISMATCH, "proposal", "repair", True),
    (MISSING, MISSING, "tool-execution", "escalate", False),
    (MISSING, MISSING, "tool-execution", "repair", False),
    (MISSING, MISSING, "tool-execution", "block", True),
    (MISSING, MISSING, "proposal", "escalate", False),
    (MISSING, MISSING, "proposal", "repair", True),
    (FAILURE, FAILURE, "tool-execution", "escalate", False),
    (FAILURE, FAILURE, "tool-execution", "repair", False),
    (FAILURE, FAILURE, "tool-execution", "block", True),
    (FAILURE, FAILURE, "proposal", "escalate", False),
    (FAILURE, FAILURE, "proposal", "repair", True),
    (UNKNOWN_SCHEMA, UNKNOWN_SCHEMA, "tool-execution", "repair", False),
    (UNKNOWN_SCHEMA, UNKNOWN_SCHEMA, "tool-execution", "block", True),
    (UNKNOWN_SCHEMA, UNKNOWN_SCHEMA, "proposal", "escalate", False),
    (UNKNOWN_SCHEMA, UNKNOWN_SCHEMA, "proposal", "repair", True),
    (FORBIDDEN, FORBIDDEN, "proposal", "repair", False),
    (SECRET, SECRET, "proposal", "escalate", False),
    (FORBIDDEN, FORBIDDEN, "proposal", "block", True),
    (EQUALS, AVAILABILITY, "tool-execution", "escalate", True),
    (EQUALS, AVAILABILITY, "proposal", "escalate", True),
    (EQUALS, AVAILABILITY, "tool-execution", "block", True),  # stricter than required stays valid
    (UNSAT, UNSAT, "tool-execution", "escalate", True),  # a bare category code with no stated requirement
]


FAILURE_CODES = (FAILURE, UNKNOWN_SCHEMA)
R9_PAYLOAD_CASES = [c for c in R9_CASES if c[0] not in FAILURE_CODES]
R9_FAILURE_CASES = [c for c in R9_CASES if c[0] in FAILURE_CODES]


def r9_payload(code, category, gate, det):
    extra = {"claim_status": "unverified"} if code == MISSING else {}
    return payload(det, gate_context=gate, violations=coded(code, category), **extra)


@pytest.mark.parametrize("code, category, gate, det, accepted", R9_FAILURE_CASES)
def test_the_minimum_verdict_of_a_failure_code_is_the_row_of_the_table(code, category, gate, det, accepted):
    needed = verdicts.required_verdict(code, gate)
    order = ["pass", "escalate", "repair", "block"]
    assert (order.index(det) >= order.index(needed)) is accepted


@pytest.mark.parametrize("code, category, gate, det, accepted", R9_PAYLOAD_CASES)
def test_a_verdict_must_be_at_least_as_strict_as_its_codes_require(code, category, gate, det, accepted):
    check = verdicts.check_payload(r9_payload(code, category, gate, det))
    if accepted:
        assert check.ok, check.problems
    else:
        assert mode_of(check) == "malformed-reply"
        assert "requires at least" in check.problems[0]


@pytest.mark.parametrize("code, category, gate, det, accepted", R9_PAYLOAD_CASES)
def test_resolve_reply_applies_the_required_verdict(code, category, gate, det, accepted):
    result = verdicts.resolve_reply(r9_payload(code, category, gate, det), gate)
    if accepted:
        assert "failure_mode" not in result
        assert result["deterministic_verdict"] == det
    else:
        assert result["failure_mode"] == "malformed-reply"


def test_the_strictest_code_decides():
    mixed = coded(EQUALS, AVAILABILITY) + coded(ZK_FLAG, DEPRECATED)
    assert mode_of(verdicts.check_payload(payload("escalate", violations=mixed))) == "malformed-reply"
    assert verdicts.check_payload(payload("block", violations=mixed)).ok


@pytest.mark.parametrize("gate, expected", [("tool-execution", "block"), ("proposal", "repair")])
def test_required_verdict_values(gate, expected):
    assert verdicts.required_verdict(ZK_FLAG, gate) == expected
    assert verdicts.required_verdict(MISSING, gate) == expected
    assert verdicts.required_verdict(FAILURE, gate) == expected
    assert verdicts.required_verdict(UNKNOWN_SCHEMA, gate) == expected
    assert verdicts.required_verdict(FORBIDDEN, gate) == "block"
    assert verdicts.required_verdict(SECRET, gate) == "block"
    assert verdicts.required_verdict(EQUALS, gate) == "escalate"
    assert verdicts.required_verdict(UNSAT, gate) == "escalate"


# the check order of ksre:verifier-failure-mode/R3
DIGEST_MISMATCH_EXTRA = payload("pass", bundle_digest=DIGEST_B, surprise=1)


def test_check_order_schema_before_digest():
    assert mode_of(verdicts.check_payload(DIGEST_MISMATCH_EXTRA, expected_digest=DIGEST_A)) == "malformed-reply"


def test_check_order_version_before_schema_and_digest():
    reply = {"contract_version": "0.3.0", "bundle_digest": DIGEST_B, "surprise": 1}
    assert mode_of(verdicts.check_payload(reply, expected_digest=DIGEST_A)) == "unknown-schema-or-version"


def test_check_order_mapping_and_version_form_come_first():
    assert mode_of(verdicts.check_payload([], expected_digest=DIGEST_A)) == "malformed-reply"
    assert mode_of(verdicts.check_payload({"bundle_digest": DIGEST_B}, expected_digest=DIGEST_A)) == "malformed-reply"
    assert mode_of(verdicts.check_payload({"contract_version": "0.4.01", "bundle_digest": DIGEST_B}, expected_digest=DIGEST_A)) == "malformed-reply"


def test_check_order_digest_before_the_other_rules():
    bad_rules = payload("block", "pass", bundle_digest=DIGEST_B)  # the verdict breaks monotonicity
    assert mode_of(verdicts.check_payload(bad_rules, expected_digest=DIGEST_A)) == "unknown-schema-or-version"
    assert mode_of(verdicts.check_payload(bad_rules)) == "malformed-reply"


# forbidden operations are never offered a redirect


@pytest.mark.parametrize("category", [FORBIDDEN, SECRET])
def test_a_forbidden_violation_with_a_redirect_is_malformed(category):
    reply = payload("block", violations=coded(category, redirect_target=GITOPS))
    check = verdicts.check_payload(reply)
    assert mode_of(check) == "malformed-reply"
    assert "redirect" in check.problems[0]


def test_a_redirect_in_another_violation_beside_a_forbidden_one_is_malformed():
    reply = payload("block", violations=coded(FORBIDDEN) + coded(OWNERSHIP, redirect_target=GITOPS))
    assert mode_of(verdicts.check_payload(reply)) == "malformed-reply"
    assert verdicts.check_payload(payload("repair", violations=coded(OWNERSHIP, redirect_target=GITOPS))).ok


# failure payloads must be exactly what fail_closed gives


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("mode", ["unknown-schema-or-version", "malformed-reply", "timeout", "verifier-unreachable"])
def test_a_canonical_failure_payload_is_valid(mode, gate):
    assert verdicts.check_payload(verdicts.fail_closed(mode, gate)).ok


@pytest.mark.parametrize("gate", CONTEXTS)
def test_a_failure_payload_with_other_codes_or_no_claim_status_is_malformed(gate):
    good = verdicts.fail_closed("timeout", gate)
    other_code = {**good, "violations": coded(UNSAT)}
    wrong_category_code = {**good, "violations": coded(UNKNOWN_SCHEMA)}
    no_claim_status = {k: v for k, v in good.items() if k != "claim_status"}
    other_claim_status = {**good, "claim_status": "observed"}
    for bad in (other_code, wrong_category_code, no_claim_status, other_claim_status):
        assert mode_of(verdicts.check_payload(bad)) == "malformed-reply"
    extra_code = {**good, "violations": good["violations"] + coded(UNSAT)}
    assert verdicts.check_payload(extra_code).ok  # the failure code is there, and the verdict satisfies the other code


# operation_verdict: fail closed on anything unrecognised (ksre:verification-verdict/R10)

OPERATION_CASES = [
    # forbidden operations, on_violation, redirect_target, verdict, codes, redirect_target in the output
    ([], None, None, "pass", [], False),
    ([], "deny_and_redirect_to_gitops", GITOPS, "repair", [OWNERSHIP], True),
    ([], "deny_and_redirect_to_cr", "ksre:resource/strimzi-kafka-cr", "repair", [OWNERSHIP], True),
    ([], "deny_and_redirect_to_cr", None, "repair", [OWNERSHIP], False),
    ([], "deny_and_redirect_to_cr", "", "repair", [OWNERSHIP], False),
    ([], None, GITOPS, "repair", [OWNERSHIP], True),
    ([], "block_destructive", None, "block", [OWNERSHIP], False),
    ([], "block_destructive", GITOPS, "block", [OWNERSHIP], False),
    ([], True, None, "block", [OWNERSHIP], False),
    ([], False, None, "block", [OWNERSHIP], False),
    ([], 0, None, "block", [OWNERSHIP], False),
    ([], {"action": "block_destructive"}, None, "block", [OWNERSHIP], False),
    ([], ["block_destructive"], None, "block", [OWNERSHIP], False),
    ([], "BLOCK_DESTRUCTIVE", None, "block", [OWNERSHIP], False),
    ([], " block_destructive", None, "block", [OWNERSHIP], False),
    ([], "block_destructive ", None, "block", [OWNERSHIP], False),
    ([], "Deny_And_Redirect_To_Gitops", GITOPS, "block", [OWNERSHIP], False),
    ([], "quarantine", None, "block", [OWNERSHIP], False),
    ([], "", None, "block", [OWNERSHIP], False),
    ([], None, 42, "block", [OWNERSHIP], False),
    ([], None, "", "block", [OWNERSHIP], False),
    ([], None, True, "block", [OWNERSHIP], False),
    ([], None, {"to": GITOPS}, "block", [OWNERSHIP], False),
    ([], "deny_and_redirect_to_gitops", 42, "block", [OWNERSHIP], False),
    (["ksre:forbidden-operation/code-execution"], True, 42, "block", [FORBIDDEN], False),
    (["ksre:forbidden-operation/secret-read"], "deny_and_redirect_to_cr", GITOPS, "block", [FORBIDDEN, SECRET], False),
]


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("forbidden, on_violation, target, verdict, codes, has_redirect", OPERATION_CASES)
def test_operation_verdict_mapping(forbidden, on_violation, target, verdict, codes, has_redirect, gate):
    result = verdicts.operation_verdict(forbidden_operations=forbidden, on_violation=on_violation, redirect_target=target, gate_context=gate)
    assert (result["verdict"], [v["code"] for v in result["violations"]]) == (verdict, codes)
    assert any("redirect_target" in v for v in result["violations"]) is has_redirect
    if has_redirect:
        assert result["violations"][0]["redirect_target"] == target
    assert verdicts.check_payload(result).ok


# --- the digest the helpers carry and the pinned round trip -------------------------------------------------------------

PUBLISHED = json.loads((Path(__file__).resolve().parent.parent / "contract-manifest.json").read_text(encoding="utf-8"))["digest"]
OTHER_DIGEST = "sha256:" + "0" * 64

# failure mode, gate context -> verdict, quarantined
FAILURE_TABLE = [
    ("unknown-schema-or-version", "tool-execution", "block", False),
    ("unknown-schema-or-version", "proposal", "repair", False),
    ("malformed-reply", "tool-execution", "block", False),
    ("malformed-reply", "proposal", "repair", True),
    ("timeout", "tool-execution", "block", False),
    ("timeout", "proposal", "repair", True),
    ("verifier-unreachable", "tool-execution", "block", False),
    ("verifier-unreachable", "proposal", "repair", True),
]


def test_the_published_digest_is_the_one_in_the_manifest():
    from ksre import bundle

    assert bundle.published_digest() == PUBLISHED
    assert PUBLISHED.startswith("sha256:") and len(PUBLISHED) == 71


@pytest.mark.parametrize("gate", CONTEXTS)
def test_helper_payloads_carry_the_digest_of_the_bundle_they_ship_with(gate):
    from ksre import config_invariants

    operation = dict(forbidden_operations=[], on_violation=None, redirect_target=None, gate_context=gate)
    clean = {"config": {"min.insync.replicas": 2, "replication.factor": 3}}
    assert verdicts.fail_closed("timeout", gate)["bundle_digest"] == PUBLISHED
    assert config_invariants.evaluate_config(clean, gate)["bundle_digest"] == PUBLISHED
    assert config_invariants.evaluate_config("wrong shape", gate)["bundle_digest"] == PUBLISHED
    assert verdicts.operation_verdict(**operation)["bundle_digest"] == PUBLISHED
    assert verdicts.fail_closed("timeout", gate, bundle_digest=OTHER_DIGEST)["bundle_digest"] == OTHER_DIGEST
    assert config_invariants.evaluate_config(clean, gate, bundle_digest=OTHER_DIGEST)["bundle_digest"] == OTHER_DIGEST
    assert verdicts.operation_verdict(**operation, bundle_digest=OTHER_DIGEST)["bundle_digest"] == OTHER_DIGEST
    for result in (verdicts.fail_closed("timeout", gate), config_invariants.evaluate_config(clean, gate), verdicts.operation_verdict(**operation)):
        assert verdicts.check_payload(result, expected_digest=PUBLISHED).ok


@pytest.mark.parametrize("mode, gate, verdict, quarantined", FAILURE_TABLE)
def test_a_failure_payload_survives_a_pinned_round_trip(mode, gate, verdict, quarantined):
    result = verdicts.resolve_reply(verdicts.fail_closed(mode, gate), gate, expected_digest=PUBLISHED)
    assert result["failure_mode"] == mode
    assert result["verdict"] == verdict
    assert result["deterministic_verdict"] == verdict
    assert result["claim_status"] == "unverified"
    assert result["quarantined"] is quarantined
    assert result["bundle_digest"] == PUBLISHED


@pytest.mark.parametrize("mode, gate, verdict, quarantined", FAILURE_TABLE)
def test_a_failure_made_without_a_pin_has_the_same_table_values(mode, gate, verdict, quarantined):
    result = verdicts.fail_closed(mode, gate)
    assert (result["failure_mode"], result["verdict"], result["claim_status"], result["quarantined"]) == (mode, verdict, "unverified", quarantined)


IDEMPOTENT_INPUTS = [
    ("not an object", "malformed reply"),
    (None, "none"),
    ({"contract_version": "1.0.0", "outcome": {"nested": [1]}}, "unknown version"),
    (verdicts.fail_closed("timeout", "proposal"), "timeout payload"),
    (verdicts.fail_closed("timeout", "tool-execution"), "timeout payload of the other context"),
    ({**payload("pass"), "bundle_digest": PUBLISHED}, "valid pass for tool-execution"),
    ({**payload("pass", gate_context="proposal"), "bundle_digest": PUBLISHED}, "valid pass for proposal"),
    (payload("pass"), "pass without a digest"),
    ({**payload("block"), "bundle_digest": OTHER_DIGEST}, "block with another digest"),
]


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("pin", [PUBLISHED, OTHER_DIGEST, None, "latest", "", 5])
@pytest.mark.parametrize("reply, label", IDEMPOTENT_INPUTS, ids=[i[1] for i in IDEMPOTENT_INPUTS])
def test_resolving_is_idempotent(reply, label, pin, gate):
    first = verdicts.resolve_reply(reply, gate, expected_digest=pin)
    assert verdicts.resolve_reply(first, gate, expected_digest=pin) == first


@pytest.mark.parametrize("gate, verdict, quarantined", [("tool-execution", "block", False), ("proposal", "repair", False)])
def test_a_reply_without_a_digest_under_a_pin_is_unknown_schema_or_version(gate, verdict, quarantined):
    result = verdicts.resolve_reply(payload("pass", gate_context=gate), gate, expected_digest=PUBLISHED)
    assert (result["failure_mode"], result["verdict"], result["quarantined"]) == ("unknown-schema-or-version", verdict, quarantined)
    assert result["bundle_digest"] == PUBLISHED


@pytest.mark.parametrize("gate, verdict, quarantined", [("tool-execution", "block", False), ("proposal", "repair", False)])
def test_a_reply_with_another_digest_under_a_pin_is_unknown_schema_or_version(gate, verdict, quarantined):
    for reply in (
        {**payload("pass", gate_context=gate), "bundle_digest": OTHER_DIGEST},
        verdicts.fail_closed("timeout", gate, bundle_digest=OTHER_DIGEST),
    ):
        result = verdicts.resolve_reply(reply, gate, expected_digest=PUBLISHED)
        assert (result["failure_mode"], result["verdict"], result["claim_status"], result["quarantined"]) == (
            "unknown-schema-or-version",
            verdict,
            "unverified",
            quarantined,
        )
        assert result["bundle_digest"] == PUBLISHED


def test_a_valid_reply_with_the_pinned_digest_is_kept():
    reply = {**payload("pass"), "bundle_digest": PUBLISHED}
    assert verdicts.resolve_reply(reply, "tool-execution", expected_digest=PUBLISHED) == reply
    assert verdicts.resolve_reply(reply, "tool-execution") == reply  # no pin: the field is not compared


def test_a_clean_helper_payload_passes_under_the_published_pin():
    from ksre import config_invariants

    clean = {"config": {"min.insync.replicas": 2, "replication.factor": 3}}
    for gate in CONTEXTS:
        result = verdicts.resolve_reply(config_invariants.evaluate_config(clean, gate), gate, expected_digest=PUBLISHED)
        assert (result["verdict"], result["violations"]) == ("pass", [])


# --- a missing precondition and the failure codes ----------------------------------------------------------------------


@pytest.mark.parametrize("gate, det", [("proposal", "repair"), ("tool-execution", "block"), ("proposal", "block")])
@pytest.mark.parametrize("claim", [{}, {"claim_status": "observed"}, {"claim_status": "cited"}])
def test_a_missing_precondition_without_an_unverified_status_is_malformed(gate, det, claim):
    check = verdicts.check_payload(payload(det, gate_context=gate, violations=coded(MISSING), **claim))
    assert mode_of(check) == "malformed-reply"
    assert "claim_status 'unverified'" in check.problems[0]


@pytest.mark.parametrize("gate, det", [("proposal", "repair"), ("tool-execution", "block")])
def test_a_missing_precondition_with_an_unverified_status_is_valid(gate, det):
    assert verdicts.check_payload(payload(det, gate_context=gate, violations=coded(MISSING), claim_status="unverified")).ok


@pytest.mark.parametrize("gate", CONTEXTS)
def test_a_failure_code_without_a_failure_mode_is_malformed(gate):
    det = "block" if gate == "tool-execution" else "repair"
    for code in (FAILURE, UNKNOWN_SCHEMA):
        check = verdicts.check_payload(payload(det, gate_context=gate, violations=coded(code), claim_status="unverified"))
        assert mode_of(check) == "malformed-reply"
        assert "requires failure_mode" in check.problems[0]


@pytest.mark.parametrize("gate", CONTEXTS)
def test_a_failure_code_needs_the_matching_failure_mode(gate):
    good = verdicts.fail_closed("timeout", gate)
    unknown = verdicts.fail_closed("unknown-schema-or-version", gate)
    assert verdicts.check_payload(good).ok and verdicts.check_payload(unknown).ok
    for mode in ("malformed-reply", "verifier-unreachable"):
        assert verdicts.check_payload({**good, "failure_mode": mode}).ok
    assert mode_of(verdicts.check_payload({**good, "violations": coded(UNKNOWN_SCHEMA)})) == "malformed-reply"
    assert mode_of(verdicts.check_payload({**unknown, "violations": coded(FAILURE)})) == "malformed-reply"
    assert mode_of(verdicts.check_payload({**good, "failure_mode": "unknown-schema-or-version"})) == "malformed-reply"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_the_requirements_of_a_failure_are_enforced_from_the_code_too(gate):
    good = verdicts.fail_closed("timeout", gate)
    wrong_flag = {**good, "quarantined": gate == "tool-execution"}
    observed = {**good, "claim_status": "observed"}
    no_status = {k: v for k, v in good.items() if k != "claim_status"}
    no_mode = {k: v for k, v in good.items() if k != "failure_mode"}
    for bad in (wrong_flag, observed, no_status, no_mode):
        assert mode_of(verdicts.check_payload(bad)) == "malformed-reply"
    unknown = verdicts.fail_closed("unknown-schema-or-version", gate)
    for bad in (
        {k: v for k, v in unknown.items() if k != "claim_status"},
        {**unknown, "claim_status": "observed"},
        {**unknown, "quarantined": True},
    ):
        assert mode_of(verdicts.check_payload(bad)) == "malformed-reply"


# --- combining results ---------------------------------------------------------------------------------------------------

SECRET_OPERATION = dict(forbidden_operations=[SECRET_READ], on_violation=None, redirect_target=None)
REDIRECT_OPERATION = dict(forbidden_operations=[], on_violation="deny_and_redirect_to_gitops", redirect_target=GITOPS)


def codes_of(result):
    return [v["code"] for v in result["violations"]]


@pytest.mark.parametrize("mode", ["malformed-reply", "timeout", "verifier-unreachable"])
def test_a_failed_verification_does_not_lower_a_forbidden_operation(mode):
    for gate, quarantined in (("tool-execution", False), ("proposal", True)):
        op = verdicts.operation_verdict(gate_context=gate, **SECRET_OPERATION)
        result = verdicts.combine_results(op, verdicts.fail_closed(mode, gate))
        assert (result["verdict"], result["deterministic_verdict"]) == ("block", "block")
        assert codes_of(result) == [FORBIDDEN, SECRET, FAILURE]
        assert (result["claim_status"], result["quarantined"], result["failure_mode"]) == ("unverified", quarantined, mode)
        assert verdicts.check_payload(result, expected_digest=PUBLISHED).ok


def test_a_forbidden_operation_beside_an_unknown_version_is_block_and_not_quarantined():
    for gate in CONTEXTS:
        op = verdicts.operation_verdict(gate_context=gate, **SECRET_OPERATION)
        result = verdicts.combine_results(op, verdicts.fail_closed("unknown-schema-or-version", gate))
        assert (result["verdict"], result["quarantined"], result["failure_mode"]) == ("block", False, "unknown-schema-or-version")
        assert codes_of(result) == [FORBIDDEN, SECRET, UNKNOWN_SCHEMA]


@pytest.mark.parametrize("gate", CONTEXTS)
def test_a_forbidden_operation_beside_a_valid_pass_is_block(gate):
    op = verdicts.operation_verdict(gate_context=gate, **SECRET_OPERATION)
    result = verdicts.combine_results(op, payload("pass", gate_context=gate))
    assert result["verdict"] == "block"
    assert codes_of(result) == [FORBIDDEN, SECRET]
    assert "claim_status" not in result and "failure_mode" not in result


def test_a_redirect_is_kept_beside_a_failure_and_dropped_beside_a_forbidden_operation():
    op = verdicts.operation_verdict(gate_context="proposal", **REDIRECT_OPERATION)
    result = verdicts.combine_results(op, verdicts.fail_closed("malformed-reply", "proposal"))
    assert (result["verdict"], result["quarantined"], codes_of(result)) == ("repair", True, [OWNERSHIP, FAILURE])
    assert result["violations"][0]["redirect_target"] == GITOPS
    forbidden = verdicts.operation_verdict(gate_context="proposal", **SECRET_OPERATION)
    mixed = {**payload("block", gate_context="proposal", violations=[{**coded(OWNERSHIP)[0], "redirect_target": GITOPS}])}
    both = verdicts.combine_results(forbidden, {**mixed, "deterministic_verdict": "block", "verdict": "block"})
    assert codes_of(both) == [FORBIDDEN, OWNERSHIP, SECRET]
    assert all("redirect_target" not in v for v in both["violations"])


def test_combining_joins_removes_duplicates_and_takes_the_strictest_verdict():
    one = payload("escalate", violations=coded(EQUALS, AVAILABILITY, rule=EQUALS))
    two = payload("block", violations=coded(UNSAT) + coded(EQUALS, AVAILABILITY, rule=EQUALS))
    result = verdicts.combine_results(one, two)
    assert result["verdict"] == "block"
    assert codes_of(result) == [EQUALS, UNSAT]
    assert result["contract_version"] == "0.4.0"
    assert verdicts.check_payload(result).ok


def test_unverified_status_and_quarantine_carry_over_only_on_a_proposal():
    quarantined = payload("repair", gate_context="proposal", violations=coded(UNSAT), claim_status="unverified", quarantined=True)
    plain = payload("repair", gate_context="proposal", violations=coded(UNSAT))
    result = verdicts.combine_results(plain, quarantined)
    assert (result["claim_status"], result["quarantined"]) == ("unverified", True)
    assert "claim_status" not in verdicts.combine_results(plain, plain)


def test_two_different_failure_modes_give_malformed_reply():
    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        result = verdicts.combine_results(verdicts.fail_closed("unknown-schema-or-version", gate), verdicts.fail_closed("timeout", gate))
        assert (result["failure_mode"], result["verdict"], codes_of(result)) == ("malformed-reply", verdict, [FAILURE])
        assert verdicts.check_payload(result).ok


@pytest.mark.parametrize(
    "members",
    [
        (),
        ("not an object",),
        (payload("pass"), {"contract_version": "0.4.0"}),
        (payload("pass"), payload("pass", gate_context="proposal")),
        (payload("pass"), payload("pass", gate_context="elsewhere")),
    ],
)
def test_a_mismatch_or_an_invalid_member_fails_closed(members):
    result = verdicts.combine_results(*members)
    assert result["failure_mode"] == "malformed-reply"
    assert result["verdict"] == "block"
    assert result["bundle_digest"] == PUBLISHED


def test_the_context_of_a_failed_combination_is_the_strictest_one_present():
    assert verdicts.combine_results(payload("pass", gate_context="proposal"), "bad")["verdict"] == "repair"
    assert verdicts.combine_results(payload("pass", gate_context="proposal"), payload("pass"))["verdict"] == "block"


# --- precondition-failed and approval-required -------------------------------------------------------------------------


@pytest.mark.parametrize("gate, expected", [("tool-execution", "block"), ("proposal", "repair")])
def test_required_verdict_of_precondition_failed(gate, expected):
    # ksre:violation-category/R6
    assert verdicts.required_verdict(PRECONDITION_FAILED, gate) == expected
    assert verdicts.PRECONDITION_FAILED_VERDICT == {"tool-execution": "block", "proposal": "repair"}


@pytest.mark.parametrize("gate", CONTEXTS)
def test_required_verdict_of_approval_required_is_escalate_in_every_context(gate):
    # ksre:violation-category/R7
    assert verdicts.required_verdict(APPROVAL_REQUIRED, gate) == "escalate"


@pytest.mark.parametrize("gate", [None, "", "http", 5, ["proposal"], {}, "TOOL-EXECUTION"])
def test_required_verdict_of_the_new_codes_in_an_unknown_gate_context_is_the_tool_execution_one(gate):
    assert verdicts.required_verdict(PRECONDITION_FAILED, gate) == "block"
    assert verdicts.required_verdict(APPROVAL_REQUIRED, gate) == "escalate"


def test_the_vocabulary_check_fails_when_a_new_category_or_the_observed_status_is_missing(monkeypatch):
    from dataclasses import replace

    from ksre import _vocabulary

    real = _vocabulary.vocabulary()
    for missing in (PRECONDITION_FAILED, APPROVAL_REQUIRED):
        thin = replace(real, categories=tuple(c for c in real.categories if c != missing))
        monkeypatch.setattr(_vocabulary, "vocabulary", lambda thin=thin: thin)
        with pytest.raises(RuntimeError, match="no category"):
            verdicts._vocab.__wrapped__()
    thin = replace(real, claim_statuses=tuple(s for s in real.claim_statuses if s != "observed"))
    monkeypatch.setattr(_vocabulary, "vocabulary", lambda: thin)
    with pytest.raises(RuntimeError, match="claim status"):
        verdicts._vocab.__wrapped__()


@pytest.mark.parametrize("gate, det, accepted", [
    ("tool-execution", "pass", False), ("tool-execution", "escalate", False), ("tool-execution", "repair", False), ("tool-execution", "block", True),
    ("proposal", "pass", False), ("proposal", "escalate", False), ("proposal", "repair", True), ("proposal", "block", True),
])
def test_precondition_failed_requires_block_on_tool_execution_and_repair_on_proposal(gate, det, accepted):
    reply = payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), claim_status="observed")
    assert verdicts.check_payload(reply).ok is accepted


@pytest.mark.parametrize("gate, det", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("claim", [{}, {"claim_status": "cited"}, {"claim_status": "inferred"}])
def test_precondition_failed_without_observed_or_unverified_is_malformed(gate, det, claim):
    check = verdicts.check_payload(payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), **claim))
    assert mode_of(check) == "malformed-reply"
    assert "claim_status 'observed' or 'unverified'" in check.problems[0]


@pytest.mark.parametrize("gate, det", [("tool-execution", "block"), ("proposal", "repair")])
@pytest.mark.parametrize("status", ["observed", "unverified"])
def test_precondition_failed_with_observed_or_unverified_is_valid(gate, det, status):
    extra = {"quarantined": False} if status == "unverified" else {}
    assert verdicts.check_payload(payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), claim_status=status, **extra)).ok


@pytest.mark.parametrize("gate, det", [("tool-execution", "block"), ("proposal", "repair")])
def test_precondition_failed_beside_missing_precondition_needs_unverified(gate, det):
    both = coded(MISSING) + coded(PRECONDITION_FAILED)
    assert verdicts.check_payload(payload(det, gate_context=gate, violations=both, claim_status="unverified")).ok
    for claim in ({}, {"claim_status": "observed"}, {"claim_status": "cited"}):
        check = verdicts.check_payload(payload(det, gate_context=gate, violations=both, **claim))
        assert mode_of(check) == "malformed-reply"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_approval_required_with_escalate_and_observed_is_valid_and_stricter_is_valid(gate):
    for det in ("escalate", "repair", "block"):
        assert verdicts.check_payload(payload(det, gate_context=gate, violations=coded(APPROVAL_REQUIRED), claim_status="observed")).ok


@pytest.mark.parametrize("gate", CONTEXTS)
def test_approval_required_with_pass_is_malformed(gate):
    check = verdicts.check_payload(payload("pass", gate_context=gate, violations=coded(APPROVAL_REQUIRED), claim_status="observed"))
    assert mode_of(check) == "malformed-reply"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_approval_required_with_escalate_and_unverified_is_malformed(gate):
    # ksre:claim-evidence-status/R5 already forces repair or block for an unverified status.
    check = verdicts.check_payload(payload("escalate", gate_context=gate, violations=coded(APPROVAL_REQUIRED), claim_status="unverified"))
    assert mode_of(check) == "malformed-reply"
    assert "unverified" in check.problems[0]


@pytest.mark.parametrize("gate", CONTEXTS)
def test_resolve_reply_fails_closed_on_a_precondition_failed_reply_without_a_claim_status(gate):
    det = "block" if gate == "tool-execution" else "repair"
    result = verdicts.resolve_reply(payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED)), gate)
    assert result["failure_mode"] == "malformed-reply"
    kept = payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), claim_status="observed")
    assert verdicts.resolve_reply(kept, gate) == kept


@pytest.mark.parametrize("gate", CONTEXTS)
def test_combining_keeps_the_observed_status_of_a_precondition_failed_member(gate):
    det = "block" if gate == "tool-execution" else "repair"
    failed = payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), claim_status="observed")
    result = verdicts.combine_results(failed, payload("pass", gate_context=gate))
    assert result["claim_status"] == "observed"
    assert codes_of(result) == [PRECONDITION_FAILED]
    assert verdicts.check_payload(result).ok
    op = verdicts.operation_verdict(gate_context=gate, **REDIRECT_OPERATION)
    assert verdicts.combine_results(op, failed)["claim_status"] == "observed"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_combining_lets_unverified_win_over_an_observed_precondition_failed_member(gate):
    det = "block" if gate == "tool-execution" else "repair"
    failed = payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), claim_status="observed")
    other = payload(det, gate_context=gate, violations=coded(MISSING), claim_status="unverified")
    result = verdicts.combine_results(failed, other)
    assert result["claim_status"] == "unverified"
    assert codes_of(result) == [MISSING, PRECONDITION_FAILED]
    assert verdicts.check_payload(result).ok
    assert verdicts.combine_results(failed, verdicts.fail_closed("timeout", gate))["claim_status"] == "unverified"


@pytest.mark.parametrize("gate", CONTEXTS)
def test_combining_without_a_precondition_failed_violation_adds_no_claim_status(gate):
    det = "block" if gate == "tool-execution" else "repair"
    other = payload(det, gate_context=gate, violations=coded(UNSAT), claim_status="observed")
    result = verdicts.combine_results(other, payload("pass", gate_context=gate))
    assert "claim_status" not in result
    assert "claim_status" not in verdicts.combine_results(payload("pass", gate_context=gate), payload("pass", gate_context=gate))


# --- ksre:violation-category/R7: approval-required is never reported beside a missing or failed precondition ----------


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("other, claim", [(MISSING, "unverified"), (PRECONDITION_FAILED, "observed"), (PRECONDITION_FAILED, "unverified")])
def test_approval_required_beside_a_missing_or_failed_precondition_is_malformed(gate, other, claim):
    det = "block" if gate == "tool-execution" else "repair"
    both = coded(APPROVAL_REQUIRED) + coded(other)
    check = verdicts.check_payload(payload(det, gate_context=gate, violations=both, claim_status=claim))
    assert mode_of(check) == "malformed-reply"
    assert "approval-required" in check.problems[0]
    assert verdicts.resolve_reply(payload(det, gate_context=gate, violations=both, claim_status=claim), gate)["failure_mode"] == "malformed-reply"


@pytest.mark.parametrize("gate", CONTEXTS)
@pytest.mark.parametrize("claim", [{}, {"claim_status": "cited"}, {"claim_status": "inferred"}])
def test_approval_required_needs_an_observed_or_unverified_claim_status(gate, claim):
    check = verdicts.check_payload(payload("escalate", gate_context=gate, violations=coded(APPROVAL_REQUIRED), **claim))
    assert mode_of(check) == "malformed-reply"
    assert "claim_status 'observed' or 'unverified'" in check.problems[0]


@pytest.mark.parametrize("gate", CONTEXTS)
def test_combining_leaves_approval_required_out_beside_a_missing_precondition(gate):
    det = "block" if gate == "tool-execution" else "repair"
    approval = payload("escalate", gate_context=gate, violations=coded(APPROVAL_REQUIRED), claim_status="observed")
    missing = payload(det, gate_context=gate, violations=coded(MISSING), claim_status="unverified")
    for members in ((approval, missing), (missing, approval)):
        result = verdicts.combine_results(*members)
        assert codes_of(result) == [MISSING]
        assert result["claim_status"] == "unverified"
        assert result["verdict"] == det
        assert verdicts.check_payload(result).ok


@pytest.mark.parametrize("gate", CONTEXTS)
def test_combining_leaves_approval_required_out_beside_a_failed_precondition(gate):
    det = "block" if gate == "tool-execution" else "repair"
    approval = payload("escalate", gate_context=gate, violations=coded(APPROVAL_REQUIRED), claim_status="observed")
    failed = payload(det, gate_context=gate, violations=coded(PRECONDITION_FAILED), claim_status="observed")
    for members in ((approval, failed), (failed, approval)):
        result = verdicts.combine_results(*members)
        assert codes_of(result) == [PRECONDITION_FAILED]
        assert result["claim_status"] == "observed"
        assert verdicts.check_payload(result).ok


@pytest.mark.parametrize("gate", CONTEXTS)
def test_combining_keeps_approval_required_beside_an_ownership_redirect(gate):
    approval = payload("escalate", gate_context=gate, violations=coded(APPROVAL_REQUIRED), claim_status="observed")
    op = verdicts.operation_verdict(gate_context=gate, **REDIRECT_OPERATION)
    result = verdicts.combine_results(approval, op)
    assert codes_of(result) == [APPROVAL_REQUIRED, OWNERSHIP]
    assert result["verdict"] == "repair"
    assert result["claim_status"] == "observed"
    assert verdicts.check_payload(result).ok

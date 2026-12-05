"""Verification verdicts: ordering, monotonicity, fail-closed replies and payload checks.

The vocabulary (verdict order, gate contexts, failure-mode table, claim statuses and
violation categories) is read from definitions/verification.yaml. The words this module
names itself are the ones the rules of the contract talk about; they are checked against
the YAML the first time they are used.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from typing import Any

from . import _vocabulary, schemas

CATEGORY_PREFIX = "ksre:violation-category/"

# Words the rules name. They are members of the terms in verification.yaml.
PASS = "pass"
ESCALATE = "escalate"
REPAIR = "repair"
BLOCK = "block"
PROPOSAL = "proposal"
UNVERIFIED = "unverified"
INFERRED = "inferred"
MALFORMED_REPLY = "malformed-reply"
UNKNOWN_SCHEMA = "unknown-schema-or-version"
UNREADABLE_FAILURES = ("malformed-reply", "timeout", "verifier-unreachable")
ALWAYS_BLOCK_CATEGORIES = ("forbidden-operation", "secret-exposure")
VERIFIER_FAILURE_CATEGORY = CATEGORY_PREFIX + "verifier-failure"
OWNERSHIP_CATEGORY = CATEGORY_PREFIX + "ownership-violation"
FORBIDDEN_CATEGORY = CATEGORY_PREFIX + "forbidden-operation"
SECRET_CATEGORY = CATEGORY_PREFIX + "secret-exposure"
SECRET_OPERATIONS = frozenset(
    {"ksre:forbidden-operation/secret-read", "ksre:forbidden-operation/credential-in-arguments"}
)
BLOCK_DESTRUCTIVE = "block_destructive"
REDIRECT_TO_GITOPS = "deny_and_redirect_to_gitops"
JUDGE_ANNOTATE = "annotate"
JUDGE_ESCALATE = "escalate"

# ksre:violation-category/R4: a check that cannot be evaluated is missing-precondition, block on
# tool-execution and repair on proposal. It is its own rule and does not borrow a failure-mode row.
MISSING_PRECONDITION_VERDICT = {"tool-execution": "block", "proposal": "repair"}

_SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


@cache
def _vocab() -> _vocabulary.Vocabulary:
    vocab = _vocabulary.vocabulary()
    for word in (PASS, ESCALATE, REPAIR, BLOCK):
        if word not in vocab.verdicts:
            raise RuntimeError(f"verification.yaml has no verdict {word!r}")
    if PROPOSAL not in vocab.gate_contexts:
        raise RuntimeError("verification.yaml has no gate context 'proposal'")
    for word in (UNVERIFIED, INFERRED):
        if word not in vocab.claim_statuses:
            raise RuntimeError(f"verification.yaml has no claim status {word!r}")
    for word in {MALFORMED_REPLY, UNKNOWN_SCHEMA, *UNREADABLE_FAILURES}:
        if word not in vocab.failure_modes:
            raise RuntimeError(f"verification.yaml has no failure mode {word!r}")
    for cat in (VERIFIER_FAILURE_CATEGORY, OWNERSHIP_CATEGORY, FORBIDDEN_CATEGORY, SECRET_CATEGORY):
        if cat not in vocab.categories:
            raise RuntimeError(f"verification.yaml has no category {cat!r}")
    return vocab


def contract_version() -> str:
    return _vocab().version


def _is_word(value: Any, words: Iterable[str]) -> bool:
    return isinstance(value, str) and value in tuple(words)


def strictest(verdicts: Iterable[str]) -> str:
    """The strictest of several verdicts (R2). Raises ValueError on no input or an unknown word."""
    order = _vocab().verdicts
    best = -1
    for verdict in verdicts:
        if not _is_word(verdict, order):
            raise ValueError(f"unknown verdict {verdict!r}")
        best = max(best, order.index(verdict))
    if best < 0:
        raise ValueError("no verdicts given")
    return order[best]


def apply_judge(deterministic: str, action: str | None) -> str:
    """The final verdict after a secondary evaluator acted (R3, monotonicity)."""
    vocab = _vocab()
    if not _is_word(deterministic, vocab.verdicts):
        raise ValueError(f"unknown deterministic verdict {deterministic!r}")
    if action is None or (isinstance(action, str) and action == JUDGE_ANNOTATE):
        return deterministic
    if isinstance(action, str) and action == JUDGE_ESCALATE:
        return ESCALATE if deterministic == PASS else deterministic
    raise ValueError(f"unknown judge action {action!r}")


def resolve_gate_context(value: Any) -> str:
    """A missing or unknown gate context is the strictest one (R8)."""
    contexts = _vocab().gate_contexts
    if _is_word(value, contexts):
        return value
    return contexts[-1]


@cache
def _known_codes() -> dict[str, str]:
    codes = {cat: cat for cat in _vocab().categories}
    for rule in _vocabulary.shipped_rules():
        codes[rule["id"]] = rule["category"]
    return codes


def known_violation_codes() -> dict[str, str]:
    """Every violation code the contract knows, mapped to its category."""
    return dict(_known_codes())


def fail_closed(failure_mode: Any, gate_context: Any) -> dict[str, Any]:
    """The canonical payload for a verifier failure. It is never a pass."""
    vocab = _vocab()
    mode = failure_mode if _is_word(failure_mode, vocab.failure_modes) else MALFORMED_REPLY
    context = resolve_gate_context(gate_context)
    verdict = vocab.failure_table[mode][context]
    category = CATEGORY_PREFIX + mode if CATEGORY_PREFIX + mode in vocab.categories else VERIFIER_FAILURE_CATEGORY
    return {
        "contract_version": vocab.version,
        "gate_context": context,
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": [{"code": category, "category": category, "message": f"verification failed: {mode}"}],
        "failure_mode": mode,
        "claim_status": UNVERIFIED,
        "quarantined": context == PROPOSAL and mode in UNREADABLE_FAILURES,
    }


@dataclass(frozen=True)
class PayloadCheck:
    ok: bool
    failure_mode: str | None = None
    problems: tuple[str, ...] = ()


def _fail(mode: str, *problems: str) -> PayloadCheck:
    return PayloadCheck(ok=False, failure_mode=mode, problems=tuple(problems))


def _version_is_supported(version: str) -> bool:
    major, minor, _ = _vocab().version.split(".")
    return re.fullmatch(rf"{major}\.{minor}\.[0-9]+", version) is not None


def _check_claims(payload: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    claims = payload.get("claims", [])
    by_id: dict[str, dict[str, Any]] = {}
    for claim in claims:
        if claim["id"] in by_id:
            problems.append(f"duplicate claim id {claim['id']!r}")
        by_id[claim["id"]] = claim
    for claim in claims:
        derived = claim.get("derived_from")
        if claim["status"] != INFERRED:
            if derived is not None:
                problems.append(f"claim {claim['id']!r} has derived_from but is not inferred")
            continue
        if not derived:
            problems.append(f"inferred claim {claim['id']!r} needs a non-empty derived_from")
            continue
        for ref in derived:
            if ref not in by_id:
                problems.append(f"claim {claim['id']!r} derives from unknown claim {ref!r}")
            elif by_id[ref]["status"] == UNVERIFIED:
                problems.append(f"claim {claim['id']!r} derives from unverified claim {ref!r}")
    # Cycles: iterative depth-first search over derived_from.
    state: dict[str, int] = {}
    for start in by_id:
        if state.get(start):
            continue
        stack = [(start, iter(by_id[start].get("derived_from") or []))]
        state[start] = 1
        while stack:
            node, children = stack[-1]
            advanced = False
            for child in children:
                if child not in by_id:
                    continue
                if state.get(child) == 1:
                    problems.append(f"derivation cycle through claim {child!r}")
                elif not state.get(child):
                    state[child] = 1
                    stack.append((child, iter(by_id[child].get("derived_from") or [])))
                    advanced = True
                    break
            if not advanced:
                state[node] = 2
                stack.pop()
    has_unverified = payload.get("claim_status") == UNVERIFIED or any(c["status"] == UNVERIFIED for c in claims)
    if has_unverified and payload["deterministic_verdict"] == PASS:
        problems.append("a result with an unverified claim is never pass")
    return problems


def check_payload(payload: Any, *, expected_digest: str | None = None) -> PayloadCheck:
    """Check a verdict payload. The first step that fails decides the failure mode."""
    try:
        return _check_payload(payload, expected_digest)
    except Exception as exc:  # noqa: BLE001 - a payload that breaks the checker is a bad payload
        return _fail(MALFORMED_REPLY, f"payload could not be checked: {type(exc).__name__}")


def _check_payload(payload: Any, expected_digest: str | None) -> PayloadCheck:
    # 1. Another contract version may have another shape, so the version is decided first.
    if isinstance(payload, dict):
        version = payload.get("contract_version")
        if isinstance(version, str) and _SEMVER.fullmatch(version) and not _version_is_supported(version):
            return _fail(UNKNOWN_SCHEMA, f"unsupported contract_version {version!r}")

    # 2. JSON Schema.
    errors = sorted(
        (e for e in schemas.validator(schemas.VERDICT).iter_errors(payload)),
        key=lambda e: [str(p) for p in e.absolute_path],
    )
    if errors:
        return _fail(MALFORMED_REPLY, *(e.message[:200] for e in errors[:10]))
    digest = payload.get("bundle_digest")
    if not _SEMVER.fullmatch(payload["contract_version"]):
        return _fail(MALFORMED_REPLY, "contract_version is not N.N.N")
    if digest is not None and not _DIGEST.fullmatch(digest):
        return _fail(MALFORMED_REPLY, "bundle_digest is not sha256:<64 lowercase hex>")

    # 3. Digest.
    if expected_digest is not None and digest is not None and digest != expected_digest:
        return _fail(UNKNOWN_SCHEMA, "bundle_digest differs from the expected digest")

    # 4. Violation codes and categories.
    codes = _known_codes()
    problems = []
    for i, violation in enumerate(payload["violations"]):
        code = violation["code"]
        if code not in codes:
            problems.append(f"violations[{i}]: unknown violation code {code!r}")
        elif codes[code] != violation["category"]:
            problems.append(f"violations[{i}]: category {violation['category']!r} does not match code {code!r}")
    if problems:
        return _fail(MALFORMED_REPLY, *problems)

    # 5. Monotonicity.
    det, final = payload["deterministic_verdict"], payload["verdict"]
    judge = payload.get("judge") or {}
    if final != det and not (det == PASS and final == ESCALATE and judge.get("action") == JUDGE_ESCALATE):
        return _fail(MALFORMED_REPLY, f"verdict {final!r} does not follow from {det!r}: only pass to escalate by a judge is allowed")

    # 6. Categories that are always block.
    always_block = {CATEGORY_PREFIX + name for name in ALWAYS_BLOCK_CATEGORIES}
    if det != BLOCK and any(v["category"] in always_block for v in payload["violations"]):
        return _fail(MALFORMED_REPLY, "a forbidden-operation or secret-exposure violation requires block")

    # 7. Violations against the deterministic verdict.
    if det != PASS and not payload["violations"]:
        return _fail(MALFORMED_REPLY, f"deterministic verdict {det!r} names no violation")
    if det == PASS and payload["violations"]:
        return _fail(MALFORMED_REPLY, "deterministic verdict 'pass' carries violations")

    # 8. Claims.
    problems = _check_claims(payload)
    if problems:
        return _fail(MALFORMED_REPLY, *problems)

    # 9. Failure mode and quarantine.
    context = payload["gate_context"]
    quarantined = payload.get("quarantined", False)
    mode = payload.get("failure_mode")
    if mode is not None:
        expected = fail_closed(mode, context)
        if det != expected["deterministic_verdict"] or final != expected["verdict"]:
            return _fail(MALFORMED_REPLY, f"failure mode {mode!r} requires verdict {expected['verdict']!r} in {context!r}")
        if quarantined != expected["quarantined"]:
            return _fail(MALFORMED_REPLY, f"failure mode {mode!r} requires quarantined {expected['quarantined']} in {context!r}")
    elif quarantined and context != PROPOSAL:
        return _fail(MALFORMED_REPLY, "quarantined is allowed only for a proposal")
    return PayloadCheck(ok=True)


def resolve_reply(reply: Any, gate_context: Any, *, expected_digest: str | None = None) -> dict[str, Any]:
    """The harness-side rule: a valid reply for this gate context is kept, anything else fails closed."""
    context = resolve_gate_context(gate_context)
    try:
        check = check_payload(reply, expected_digest=expected_digest)
        if not check.ok:
            return fail_closed(check.failure_mode, context)
        if reply["gate_context"] != context:
            return fail_closed(MALFORMED_REPLY, context)
        return reply
    except Exception:  # noqa: BLE001 - never raise on any input
        return fail_closed(MALFORMED_REPLY, context)


def operation_verdict(
    *,
    forbidden_operations: Any,
    on_violation: Any,
    redirect_target: Any,
    gate_context: Any,
) -> dict[str, Any]:
    """The verdict of one operation after the forbidden-operation and ownership checks (R6).

    The same in both gate contexts. A forbidden operation is block and the result carries no
    redirect, even when an ownership redirect also matches.
    """
    vocab = _vocab()
    if forbidden_operations is None:
        operations: list[Any] = []
    elif isinstance(forbidden_operations, str):
        operations = [forbidden_operations] if len(forbidden_operations) > 0 else []
    else:
        try:
            operations = list(forbidden_operations)
        except TypeError:
            operations = [forbidden_operations]  # not a list: still something forbidden was named
    violations: list[dict[str, Any]] = []
    if operations:
        verdict = BLOCK
        violations.append({"code": FORBIDDEN_CATEGORY, "category": FORBIDDEN_CATEGORY, "message": "forbidden operation"})
        if any(isinstance(op, str) and op in SECRET_OPERATIONS for op in operations):
            violations.append({"code": SECRET_CATEGORY, "category": SECRET_CATEGORY, "message": "credential or Secret exposure"})
    else:
        has_target = isinstance(redirect_target, str) and len(redirect_target) > 0
        has_violation = isinstance(on_violation, str) and len(on_violation) > 0
        if isinstance(on_violation, str) and on_violation == BLOCK_DESTRUCTIVE:
            verdict = BLOCK
            violations.append({"code": OWNERSHIP_CATEGORY, "category": OWNERSHIP_CATEGORY, "message": "change at a place that does not own the resource"})
        elif has_target or has_violation or (redirect_target is not None and not isinstance(redirect_target, str)):
            verdict = REPAIR
            violation: dict[str, Any] = {
                "code": OWNERSHIP_CATEGORY,
                "category": OWNERSHIP_CATEGORY,
                "message": "change at a place that does not own the resource",
            }
            if has_target:
                violation["redirect_target"] = redirect_target
            violations.append(violation)
        else:
            verdict = PASS
    return {
        "contract_version": vocab.version,
        "gate_context": resolve_gate_context(gate_context),
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": sorted(violations, key=lambda v: v["code"]),
    }

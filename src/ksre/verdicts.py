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

from . import _vocabulary, bundle, schemas

CATEGORY_PREFIX = "ksre:violation-category/"

# Words the rules name. They are members of the terms in verification.yaml.
PASS = "pass"
ESCALATE = "escalate"
REPAIR = "repair"
BLOCK = "block"
PROPOSAL = "proposal"
UNVERIFIED = "unverified"
INFERRED = "inferred"
OBSERVED = "observed"
MALFORMED_REPLY = "malformed-reply"
UNKNOWN_SCHEMA = "unknown-schema-or-version"
UNREADABLE_FAILURES = ("malformed-reply", "timeout", "verifier-unreachable")
ALWAYS_BLOCK_CATEGORIES = ("forbidden-operation", "secret-exposure")
VERIFIER_FAILURE_CATEGORY = CATEGORY_PREFIX + "verifier-failure"
OWNERSHIP_CATEGORY = CATEGORY_PREFIX + "ownership-violation"
FORBIDDEN_CATEGORY = CATEGORY_PREFIX + "forbidden-operation"
SECRET_CATEGORY = CATEGORY_PREFIX + "secret-exposure"
UNSUPPORTED_CLAIM_CATEGORY = CATEGORY_PREFIX + "unsupported-claim"
SECRET_OPERATIONS = frozenset(
    {"ksre:forbidden-operation/secret-read", "ksre:forbidden-operation/credential-in-arguments"}
)
BLOCK_DESTRUCTIVE = "block_destructive"
DENY_AND_REDIRECT = ("deny_and_redirect_to_gitops", "deny_and_redirect_to_cr")
UNKNOWN_SCHEMA_CATEGORY = CATEGORY_PREFIX + "unknown-schema-or-version"
MISSING_PRECONDITION_CATEGORY = CATEGORY_PREFIX + "missing-precondition"
PRECONDITION_FAILED_CATEGORY = CATEGORY_PREFIX + "precondition-failed"
APPROVAL_REQUIRED_CATEGORY = CATEGORY_PREFIX + "approval-required"
JUDGE_ANNOTATE = "annotate"
JUDGE_ESCALATE = "escalate"

# ksre:violation-category/R4: a check that cannot be evaluated is missing-precondition, block on
# tool-execution and repair on proposal. It is its own rule and does not borrow a failure-mode row.
MISSING_PRECONDITION_VERDICT = {"tool-execution": "block", "proposal": "repair"}

# ksre:violation-category/R6: a precondition that was evaluated and did not hold is block on
# tool-execution and repair on proposal. It is its own rule and does not borrow another table.
PRECONDITION_FAILED_VERDICT = {"tool-execution": "block", "proposal": "repair"}

# ksre:claim-evidence-status/R5: a result with an unverified claim is at least this strict. It is never pass or escalate.
UNVERIFIED_CLAIM_VERDICT = {"tool-execution": "block", "proposal": "repair"}

_PART = r"(?:0|[1-9][0-9]*)"
_SEMVER = re.compile(rf"{_PART}\.{_PART}\.{_PART}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


@cache
def _vocab() -> _vocabulary.Vocabulary:
    vocab = _vocabulary.vocabulary()
    for word in (PASS, ESCALATE, REPAIR, BLOCK):
        if word not in vocab.verdicts:
            raise RuntimeError(f"verification.yaml has no verdict {word!r}")
    if PROPOSAL not in vocab.gate_contexts:
        raise RuntimeError("verification.yaml has no gate context 'proposal'")
    for word in (UNVERIFIED, INFERRED, OBSERVED):
        if word not in vocab.claim_statuses:
            raise RuntimeError(f"verification.yaml has no claim status {word!r}")
    for word in {MALFORMED_REPLY, UNKNOWN_SCHEMA, *UNREADABLE_FAILURES}:
        if word not in vocab.failure_modes:
            raise RuntimeError(f"verification.yaml has no failure mode {word!r}")
    for cat in (
        VERIFIER_FAILURE_CATEGORY,
        OWNERSHIP_CATEGORY,
        FORBIDDEN_CATEGORY,
        SECRET_CATEGORY,
        PRECONDITION_FAILED_CATEGORY,
        APPROVAL_REQUIRED_CATEGORY,
    ):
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


def fail_closed(failure_mode: Any, gate_context: Any, *, bundle_digest: str | None = None) -> dict[str, Any]:
    """The canonical payload for a verifier failure. It is never a pass.

    It carries bundle_digest: the digest of the bundle this package ships with, or the one given.
    """
    payload = _failure(failure_mode, gate_context)
    payload["bundle_digest"] = bundle.published_digest() if bundle_digest is None else bundle_digest
    return payload


def _failure(failure_mode: Any, gate_context: Any) -> dict[str, Any]:
    """The fail-closed payload without a bundle digest."""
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
    return re.fullmatch(rf"{re.escape(major)}\.{re.escape(minor)}\.{_PART}", version) is not None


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
    if has_unverified:
        # ksre:claim-evidence-status/R5: at least repair on a proposal and block on tool-execution.
        needed = UNVERIFIED_CLAIM_VERDICT[payload["gate_context"]]
        order = _vocab().verdicts
        if order.index(payload["deterministic_verdict"]) < order.index(needed):
            problems.append(
                f"a result with an unverified claim is at least {needed!r} in {payload['gate_context']!r}, never pass or escalate"
            )
    return problems


def check_payload(payload: Any, *, expected_digest: str | None = None) -> PayloadCheck:
    """Check a verdict payload. The checks run in the order of ksre:verifier-failure-mode/R3."""
    try:
        return _check_payload(payload, expected_digest)
    except Exception as exc:  # noqa: BLE001 - a payload that breaks the checker is a bad payload
        return _fail(MALFORMED_REPLY, f"payload could not be checked: {type(exc).__name__}")


@cache
def _rule_verdicts() -> dict[str, dict[str, str]]:
    return {rule["id"]: dict(rule["verdict"]) for rule in _vocabulary.shipped_rules()}


def required_verdict(code: str, context: Any) -> str:
    """The least strict deterministic verdict a violation code allows in a gate context (R9).

    An unknown or missing gate context is handled as tool-execution. A value that is not a known
    violation code raises ValueError.
    """
    vocab = _vocab()
    if not isinstance(code, str) or code not in _known_codes():
        raise ValueError(f"unknown violation code {code!r}")
    gate = resolve_gate_context(context)
    rules = _rule_verdicts()
    if code in rules:
        return rules[code][gate]
    if code == MISSING_PRECONDITION_CATEGORY:
        return MISSING_PRECONDITION_VERDICT[gate]  # ksre:violation-category/R4
    if code == PRECONDITION_FAILED_CATEGORY:
        return PRECONDITION_FAILED_VERDICT[gate]  # ksre:violation-category/R6
    if code == APPROVAL_REQUIRED_CATEGORY:
        return ESCALATE  # ksre:violation-category/R7: at least escalate in every gate context
    if code in (FORBIDDEN_CATEGORY, SECRET_CATEGORY):
        return BLOCK
    if code == OWNERSHIP_CATEGORY:
        return REPAIR  # ksre:verification-verdict/R10 only ever gives repair or block
    if code == UNSUPPORTED_CLAIM_CATEGORY:
        return UNVERIFIED_CLAIM_VERDICT[gate]
    if code == UNKNOWN_SCHEMA_CATEGORY:
        return vocab.failure_table[UNKNOWN_SCHEMA][gate]
    if code == VERIFIER_FAILURE_CATEGORY:
        return strictest(vocab.failure_table[mode][gate] for mode in UNREADABLE_FAILURES)
    return ESCALATE  # any other code requires at least escalate


def _check_payload(payload: Any, expected_digest: str | None) -> PayloadCheck:
    vocab = _vocab()
    # 1. A mapping with a well-formed contract_version.
    if not isinstance(payload, dict):
        return _fail(MALFORMED_REPLY, "the reply is not a mapping")
    version = payload.get("contract_version")
    if not isinstance(version, str) or not _SEMVER.fullmatch(version):
        return _fail(MALFORMED_REPLY, "contract_version is missing or not a well-formed N.N.N")

    # 2. A supported contract version. Another version may have another shape.
    if not _version_is_supported(version):
        return _fail(UNKNOWN_SCHEMA, f"unsupported contract_version {version!r}")

    # 3. The schema.
    errors = sorted(
        (e for e in schemas.validator(schemas.VERDICT).iter_errors(payload)),
        key=lambda e: [str(p) for p in e.absolute_path],
    )
    if errors:
        return _fail(MALFORMED_REPLY, *(e.message[:200] for e in errors[:10]))
    digest = payload.get("bundle_digest")
    if digest is not None and not _DIGEST.fullmatch(digest):
        return _fail(MALFORMED_REPLY, "bundle_digest is not sha256:<64 lowercase hex>")

    # 4. The expected bundle digest.
    if expected_digest is not None and digest != expected_digest:
        return _fail(UNKNOWN_SCHEMA, "bundle_digest is missing or differs from the expected digest")

    # 5. Every other rule.
    violations = payload["violations"]
    det, final, context = payload["deterministic_verdict"], payload["verdict"], payload["gate_context"]
    codes = _known_codes()
    problems = []
    for i, violation in enumerate(violations):
        code = violation["code"]
        if code not in codes:
            problems.append(f"violations[{i}]: unknown violation code {code!r}")
        elif codes[code] != violation["category"]:
            problems.append(f"violations[{i}]: category {violation['category']!r} does not match code {code!r}")
    if problems:
        return _fail(MALFORMED_REPLY, *problems)

    # R9: the deterministic verdict is at least as strict as every code requires.
    order = vocab.verdicts
    for i, violation in enumerate(violations):
        needed = required_verdict(violation["code"], context)
        if order.index(det) < order.index(needed):
            problems.append(f"violations[{i}]: code {violation['code']!r} requires at least {needed!r} in {context!r}")
    if problems:
        return _fail(MALFORMED_REPLY, *problems)

    # R3 of the verdict term: the final verdict is what the judge rule gives.
    judge = payload.get("judge")
    action = judge["action"] if judge is not None else None
    if final != apply_judge(det, action):
        return _fail(MALFORMED_REPLY, f"verdict {final!r} does not follow from {det!r} and judge action {action!r}")

    # R1 of the category term: forbidden-operation and secret-exposure are block, and no redirect beside them.
    always_block = {CATEGORY_PREFIX + name for name in ALWAYS_BLOCK_CATEGORIES}
    if det != BLOCK and any(v["category"] in always_block for v in violations):
        return _fail(MALFORMED_REPLY, "a forbidden-operation or secret-exposure violation requires block")
    if any(v["category"] in always_block for v in violations) and any("redirect_target" in v for v in violations):
        return _fail(MALFORMED_REPLY, "a forbidden operation is never offered a redirect")

    # Violations against the deterministic verdict.
    if det != PASS and not violations:
        return _fail(MALFORMED_REPLY, f"deterministic verdict {det!r} names no violation")
    if det == PASS and violations:
        return _fail(MALFORMED_REPLY, "deterministic verdict 'pass' carries violations")

    # R4 of the violation-category term: a missing precondition leaves the result unverified.
    if any(v["category"] == MISSING_PRECONDITION_CATEGORY for v in violations) and payload.get("claim_status") != UNVERIFIED:
        return _fail(MALFORMED_REPLY, "a missing-precondition violation requires claim_status 'unverified'")

    # R6 of the violation-category term: a failed precondition is observed, or unverified for another reason.
    if any(v["category"] == PRECONDITION_FAILED_CATEGORY for v in violations) and payload.get("claim_status") not in (OBSERVED, UNVERIFIED):
        return _fail(MALFORMED_REPLY, "a precondition-failed violation requires claim_status 'observed' or 'unverified'")

    # R7 of the violation-category term: approval-required is never reported beside a missing or failed
    # precondition, and its result is observed, or unverified for another reason.
    if any(v["category"] == APPROVAL_REQUIRED_CATEGORY for v in violations):
        if any(v["category"] in (MISSING_PRECONDITION_CATEGORY, PRECONDITION_FAILED_CATEGORY) for v in violations):
            return _fail(MALFORMED_REPLY, "an approval-required violation is never reported beside a missing-precondition or precondition-failed violation")
        if payload.get("claim_status") not in (OBSERVED, UNVERIFIED):
            return _fail(MALFORMED_REPLY, "an approval-required violation requires claim_status 'observed' or 'unverified'")

    # R4 of the failure-mode term: the failure codes belong to a failure payload.
    mode_of_payload = payload.get("failure_mode")
    for i, violation in enumerate(violations):
        if violation["code"] == VERIFIER_FAILURE_CATEGORY:
            allowed: tuple[str, ...] = UNREADABLE_FAILURES
        elif violation["code"] == UNKNOWN_SCHEMA_CATEGORY:
            allowed = (UNKNOWN_SCHEMA,)
        else:
            continue
        if mode_of_payload not in allowed:
            return _fail(MALFORMED_REPLY, f"violations[{i}]: code {violation['code']!r} requires failure_mode {' or '.join(allowed)}")

    # Claims.
    problems = _check_claims(payload)
    if problems:
        return _fail(MALFORMED_REPLY, *problems)

    # Failure mode and quarantine.
    quarantined = payload.get("quarantined", False)
    mode = payload.get("failure_mode")
    if mode is not None:
        expected = _failure(mode, context)
        if order.index(det) < order.index(expected["deterministic_verdict"]):
            return _fail(MALFORMED_REPLY, f"failure mode {mode!r} requires at least {expected['deterministic_verdict']!r} in {context!r}")
        if quarantined != expected["quarantined"]:
            return _fail(MALFORMED_REPLY, f"failure mode {mode!r} requires quarantined {expected['quarantined']} in {context!r}")
        if not {v["code"] for v in expected["violations"]} <= {v["code"] for v in violations}:
            return _fail(MALFORMED_REPLY, f"failure mode {mode!r} requires the violation codes of its fail-closed result")
        if payload.get("claim_status") != UNVERIFIED:
            return _fail(MALFORMED_REPLY, f"failure mode {mode!r} requires claim_status 'unverified'")
    elif quarantined and context != PROPOSAL:
        return _fail(MALFORMED_REPLY, "quarantined is allowed only for a proposal")
    if quarantined and (payload.get("claim_status") != UNVERIFIED or det == PASS):
        return _fail(MALFORMED_REPLY, "quarantined requires claim_status 'unverified' and a verdict other than pass")
    return PayloadCheck(ok=True)


def _plain(value: Any) -> Any:
    """A copy made only of dict, list, str, int, float, bool and None, so no subclass comes back."""
    if isinstance(value, dict):
        return {_plain(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, str):
        return str(value)
    if value is None:
        return None
    raise TypeError(f"not plain data: {type(value).__name__}")


def resolve_reply(reply: Any, gate_context: Any, *, expected_digest: str | None = None) -> dict[str, Any]:
    """The harness-side rule: a valid reply for this gate context is kept, anything else fails closed.

    A valid reply comes back as a copy made of plain dict and list objects, so the caller's object is
    never shared and no subclass of the caller comes back.
    """
    context = resolve_gate_context(gate_context)
    if expected_digest is not None and not (isinstance(expected_digest, str) and _DIGEST.fullmatch(expected_digest)):
        # A pin that is not a digest matches nothing, and no failure payload can carry it.
        return _failure(UNKNOWN_SCHEMA, context)

    def failed(mode: str) -> dict[str, Any]:
        return fail_closed(mode, context, bundle_digest=expected_digest)

    try:
        check = check_payload(reply, expected_digest=expected_digest)
        if not check.ok:
            return failed(check.failure_mode or MALFORMED_REPLY)
        if reply["gate_context"] != context:
            return failed(MALFORMED_REPLY)
        return _plain(reply)
    except Exception:  # noqa: BLE001 - never raise on any input
        return failed(MALFORMED_REPLY)


def combine_results(*payloads: Any, bundle_digest: str | None = None) -> dict[str, Any]:
    """Combine results for the same content in the same gate context (R11 of the verdict term).

    The deterministic and the final verdict are the strictest of the members. The violations are joined,
    de-duplicated by code and rule, and sorted. An unverified claim status and a quarantine carry over
    (a quarantine only on a proposal). When the joined violations include missing-precondition or
    precondition-failed, approval-required is left out (ksre:violation-category/R7). When no member is
    unverified and the joined violations include precondition-failed or approval-required, the claim status
    is observed (ksre:violation-category/R6 and R7). One failure mode is kept; two different modes give malformed-reply,
    and the code unknown-schema-or-version is then dropped, because it belongs only to its own mode. When a
    forbidden-operation or secret-exposure violation is present, no violation carries a redirect_target.
    Claims are not joined. A member that is not a valid payload, no members, or members from different
    gate contexts fail closed as malformed-reply for the strictest gate context present.
    """
    vocab = _vocab()
    contexts = [p.get("gate_context") for p in payloads if isinstance(p, dict)]
    resolved = [resolve_gate_context(c) for c in contexts]
    strictest_context = max(resolved, key=vocab.gate_contexts.index) if resolved else vocab.gate_contexts[-1]

    def failed() -> dict[str, Any]:
        return fail_closed(MALFORMED_REPLY, strictest_context, bundle_digest=bundle_digest)

    try:
        if not payloads or len(resolved) != len(payloads) or len(set(resolved)) != 1 or set(resolved) != set(contexts):
            return failed()
        if not all(check_payload(p).ok for p in payloads):
            return failed()
        context = resolved[0]
        det = strictest(p["deterministic_verdict"] for p in payloads)
        final = strictest(p["verdict"] for p in payloads)
        seen: dict[tuple[str, str], dict[str, Any]] = {}
        for p in payloads:
            for violation in p["violations"]:
                seen.setdefault((violation["code"], violation.get("rule", "")), dict(violation))
        modes = {p["failure_mode"] for p in payloads if "failure_mode" in p}
        mode = None
        if len(modes) == 1:
            mode = next(iter(modes))
        elif len(modes) > 1:
            mode = MALFORMED_REPLY
            seen = {k: v for k, v in seen.items() if k[0] != UNKNOWN_SCHEMA_CATEGORY}
            seen.setdefault((VERIFIER_FAILURE_CATEGORY, ""), _failure(MALFORMED_REPLY, context)["violations"][0])
        if any(v["category"] in (MISSING_PRECONDITION_CATEGORY, PRECONDITION_FAILED_CATEGORY) for v in seen.values()):
            seen = {k: v for k, v in seen.items() if v["category"] != APPROVAL_REQUIRED_CATEGORY}  # R7
        violations = [seen[k] for k in sorted(seen)]
        if any(v["category"] in {CATEGORY_PREFIX + n for n in ALWAYS_BLOCK_CATEGORIES} for v in violations):
            violations = [{k: val for k, val in v.items() if k != "redirect_target"} for v in violations]
        result: dict[str, Any] = {
            "contract_version": vocab.version,
            "gate_context": context,
            "deterministic_verdict": det,
            "verdict": final,
            "violations": violations,
            "bundle_digest": bundle.published_digest() if bundle_digest is None else bundle_digest,
        }
        if final != det:
            actions = [p["judge"] for p in payloads if "judge" in p and apply_judge(det, p["judge"]["action"]) == final]
            if not actions:
                return failed()
            result["judge"] = dict(actions[0])
        if mode is not None:
            result["failure_mode"] = mode
        if any(p.get("claim_status") == UNVERIFIED or any(c["status"] == UNVERIFIED for c in p.get("claims", [])) for p in payloads):
            result["claim_status"] = UNVERIFIED
        elif any(v["category"] in (PRECONDITION_FAILED_CATEGORY, APPROVAL_REQUIRED_CATEGORY) for v in violations):
            result["claim_status"] = OBSERVED  # ksre:violation-category/R6 and R7
        if any("quarantined" in p for p in payloads):
            result["quarantined"] = context == PROPOSAL and any(p.get("quarantined", False) for p in payloads)
        return result if check_payload(result).ok else failed()
    except Exception:  # noqa: BLE001 - never raise on any input
        return failed()


def operation_verdict(
    *,
    forbidden_operations: Any,
    on_violation: Any,
    redirect_target: Any,
    gate_context: Any,
    bundle_digest: str | None = None,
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
        # ksre:verification-verdict/R10. Only exact, known words are repaired; anything else that is not null blocks.
        redirect_is_text = isinstance(redirect_target, str)
        ownership = {"code": OWNERSHIP_CATEGORY, "category": OWNERSHIP_CATEGORY, "message": "change at a place that does not own the resource"}
        if on_violation is None and redirect_target is None:
            verdict = PASS
        elif isinstance(on_violation, str) and on_violation in DENY_AND_REDIRECT and (redirect_target is None or redirect_is_text):
            verdict = REPAIR
            violation = dict(ownership)
            if redirect_is_text and len(redirect_target) > 0:
                violation["redirect_target"] = redirect_target
            violations.append(violation)
        elif on_violation is None and redirect_is_text and len(redirect_target) > 0:
            verdict = REPAIR
            violations.append({**ownership, "redirect_target": redirect_target})
        else:
            verdict = BLOCK
            violations.append(ownership)
    return {
        "contract_version": vocab.version,
        "gate_context": resolve_gate_context(gate_context),
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": sorted(violations, key=lambda v: v["code"]),
        "bundle_digest": bundle.published_digest() if bundle_digest is None else bundle_digest,
    }


def missing_precondition_verdict(message: str, gate_context: Any, *, bundle_digest: str | None = None) -> dict[str, Any]:
    """The payload of a check that cannot be evaluated (ksre:violation-category/R4).

    One missing-precondition violation, claim_status unverified, and the verdict that rule gives in the gate
    context (block on tool-execution, repair on proposal).
    """
    gate = resolve_gate_context(gate_context)
    verdict = required_verdict(MISSING_PRECONDITION_CATEGORY, gate)
    return {
        "contract_version": contract_version(),
        "gate_context": gate,
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": [{"code": MISSING_PRECONDITION_CATEGORY, "category": MISSING_PRECONDITION_CATEGORY, "message": message}],
        "claim_status": UNVERIFIED,
        "bundle_digest": bundle.published_digest() if bundle_digest is None else bundle_digest,
    }

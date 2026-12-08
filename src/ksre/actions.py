"""Deterministic action gate and precondition evaluator.

Evaluates proposed actions against operational preconditions, required collectors,
human approval invariants, and related ownership invariants.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import bundle, identity, verdicts


@dataclass(frozen=True)
class ActionTarget:
    """Explicitly scoped target resource for an action."""
    cluster: str
    namespace: str
    kind: str
    name: str
    broker_id: str | int | None = None
    kafka_cluster: str | None = None
    pvc_broker_binding: str | None = None
    api_group: str = ""


@dataclass(frozen=True)
class OwnershipClearance:
    """Gateway-verified control-loop ownership clearance record."""
    action_id: str
    target: ActionTarget | dict[str, Any]
    plan_revision: str
    verdict: str  # e.g. "cleared", "permitted", "safe"
    verified_by_gateway: bool = False


@dataclass(frozen=True)
class BoundApproval:
    """Per-call cryptographically or administratively bound human approval record."""
    action_id: str
    target: ActionTarget | dict[str, Any]
    plan_revision: str
    preconditions: list[str]
    expires_at: str | datetime
    approver: str
    verified_by_gateway: bool = False


@dataclass(frozen=True)
class ActionEvaluationResult:
    action_id: str
    status: str  # "ready_for_execution" | "blocked_precondition" | "pending_gateway_verification" | "pending_verification" | "blocked_by_ownership" | "requires_approval" | "approval_mismatch" | "approval_expired" | "preconditions_unmet"
    grants_write_authority: bool = False  # Invariant: read-only evaluation NEVER grants write authority
    action_class: str = ""
    reversibility: str = ""
    requires_human_approval: bool = False
    missing_preconditions: list[str] = field(default_factory=list)
    required_collectors: list[str] = field(default_factory=list)
    stale_collectors: list[str] = field(default_factory=list)
    related_ownership_invariants: list[str] = field(default_factory=list)
    evidence_present: list[str] = field(default_factory=list)
    verified_preconditions: list[str] = field(default_factory=list)
    failed_preconditions: list[str] = field(default_factory=list)
    unverified_checks: list[str] = field(default_factory=list)
    explanation: str = ""
    # Set only on blocked_precondition: "target-shape", "ownership-invariant" or "observed-evidence".
    failure_basis: str = ""
    # Set only for an action whose model declares target_binding.cluster_identity and a target was supplied.
    target_kafka_cluster: str | None = None
    cluster_identity_source: str | None = None
    rejected_evidence: list[str] = field(default_factory=list)


BASIS_TARGET_SHAPE = "target-shape"
BASIS_OWNERSHIP_INVARIANT = "ownership-invariant"
BASIS_OBSERVED_EVIDENCE = "observed-evidence"
# The collector authorized to observe that a custom resource is GitOps-managed (R3).
_GITOPS_COLLECTOR = "ksre:collector/inspect-argocd-sync-drift"
# The API group registered for ksre:resource/strimzi-kafka-cr. A patch-gitops target that does not state
# a group is this resource, not every Kafka of the same name.
_STRIMZI_KAFKA_GROUP = "kafka.strimzi.io"

_OVERWRITE_CA_SECRET_FAILURE = (
    "Live mutation prohibited under ownership invariant R1; CA secrets are managed exclusively by Strimzi cluster operator."
)

ACTION_DECLARED_TARGET_KINDS: dict[str, str | tuple[str, ...]] = {
    "ksre:action/delete-broker-pvc": "PersistentVolumeClaim",
    "ksre:action/restart-broker": "Pod",
    "ksre:action/patch-gitops-managed-cr": "Kafka",
    "ksre:action/overwrite-ca-secret": "Secret",
    "ksre:action/reset-consumer-offsets": ("KafkaConsumerGroup", "ConsumerGroup"),
    "ksre:action/delete-topic": "KafkaTopic",
    "ksre:action/enable-unclean-leader-election": ("Kafka", "KafkaTopic"),
    "ksre:action/alter-topic-retention-down": "KafkaTopic",
}


def _parse_time(t: str | datetime) -> datetime:
    if isinstance(t, datetime):
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    t_str = t.strip()
    if t_str.endswith("Z"):
        t_str = t_str[:-1] + "+00:00"
    return datetime.fromisoformat(t_str).astimezone(timezone.utc)


def _target_to_dict(t: Any) -> dict[str, Any]:
    if isinstance(t, dict):
        return t
    d: dict[str, Any] = {}
    for attr in (
        "cluster",
        "namespace",
        "kind",
        "name",
        "broker_id",
        "kafka_cluster",
        "pvc_broker_binding",
        "action",
        "api_group",
        "verb",
    ):
        val = getattr(t, attr, None)
        if val is not None:
            d[attr] = val
    return d


def _normalize_target(t: Any) -> ActionTarget | None:
    if t is None:
        return None
    d = _target_to_dict(t)
    cluster = str(d.get("cluster") or "").strip()
    namespace = str(d.get("namespace") or "").strip()
    kind = str(d.get("kind") or "").strip()
    name = str(d.get("name") or "").strip()
    broker_id = d.get("broker_id")
    kafka_cluster = d.get("kafka_cluster")
    if kafka_cluster is not None:
        kafka_cluster = str(kafka_cluster).strip() or None
    pvc_broker_binding = d.get("pvc_broker_binding")
    if pvc_broker_binding is not None:
        pvc_broker_binding = str(pvc_broker_binding).strip() or None
    raw_group = d.get("api_group")
    api_group = raw_group.strip() if isinstance(raw_group, str) else ""
    if not (cluster and namespace and kind and name):
        return None
    return ActionTarget(
        cluster=cluster,
        namespace=namespace,
        kind=kind,
        name=name,
        broker_id=broker_id,
        kafka_cluster=kafka_cluster,
        pvc_broker_binding=pvc_broker_binding,
        api_group=api_group,
    )


def load_actions_doc() -> dict[str, Any]:
    try:
        from ksre import schemas
        import yaml
        path = schemas.operational_dir() / "actions.yaml"
        if path.is_file():
            with open(path, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                seen_ids: set[str] = set()
                for a in doc.get("actions", []):
                    aid = a.get("id")
                    if aid in seen_ids:
                        raise ValueError(f"Duplicate action id {aid!r} in actions document")
                    seen_ids.add(aid)
                return doc
    except ValueError:
        raise
    except Exception:
        pass
    return {}



_UNUSABLE_BINDING = object()


def _cluster_identity_binding(action: dict[str, Any]) -> dict[str, Any] | None | object:
    """The target_binding.cluster_identity declaration of an action document.

    None when the action declares no target_binding. _UNUSABLE_BINDING when a target_binding member is present
    but is not the documented shape (the caller fails closed). Otherwise the declaration."""
    if "target_binding" not in action:
        return None
    tb = action["target_binding"]
    ci = tb.get("cluster_identity") if isinstance(tb, dict) else None
    if not isinstance(ci, dict):
        return _UNUSABLE_BINDING
    collector, bound, label = ci.get("identity_collector"), ci.get("bound_collectors"), ci.get("label")
    if (
        not isinstance(label, str)
        or not label.strip()
        or not isinstance(collector, str)
        or not collector
        or not isinstance(bound, list)
        or not bound
        or not all(isinstance(b, str) and b for b in bound)
    ):
        return _UNUSABLE_BINDING
    return {
        "label": label,
        "identity_collector": collector,
        "bound_collectors": list(bound),
    }


def _identity_precondition(action: dict[str, Any], label: str) -> str | None:
    """The precondition sentence of the action document that states the Kafka cluster identity binding.

    It is the one precondition that names the declared identity label; None when there is not exactly one."""
    matches = [p for p in action.get("preconditions", []) if isinstance(p, str) and label and label in p]
    return matches[0] if len(matches) == 1 else None


def _kafka_name_claim(fact_t: dict[str, Any]) -> tuple[str, bool]:
    """The name of a target of kind Kafka or KafkaCluster (kind compared after strip and casefold) in the group ""
    or kafka.strimzi.io: such an object names its own Kafka cluster. Returns (name, malformed): the name is empty
    for any other target, and the claim is malformed when the kind or the group is present but not a string, or the
    name is not a usable cluster name (identity.is_cluster_name)."""
    kind = fact_t.get("kind")
    if kind is not None and not isinstance(kind, str):
        return "", True
    if not identity._is_kafka_kind(kind):
        return "", False
    raw_group = fact_t.get("api_group")
    if raw_group is not None and not isinstance(raw_group, str):
        return "", True
    if not identity._is_kafka_group(raw_group):
        return "", False
    name = fact_t.get("name")
    if not identity.is_cluster_name(name):
        return "", True
    return name, False


def _stated_kafka_claims(fact: dict[str, Any], fact_t: dict[str, Any]) -> tuple[set[str], bool]:
    """Every Kafka cluster a fact states: top-level kafka_cluster, target.kafka_cluster and the name of a Kafka
    or KafkaCluster target. Each value is one claim; the claims may disagree. The second value says that a claim
    is malformed: a kafka_cluster that is present (not None) but is not a usable cluster name (identity.is_cluster_name,
    exactly as given), or a Kafka target whose kind, group or name is not usable. A malformed value is never
    turned into a name."""
    claims: set[str] = set()
    malformed = False
    for container in (fact, fact_t):
        value = container.get("kafka_cluster")
        if value is None:
            continue
        if identity.is_cluster_name(value):
            claims.add(value)
        else:
            malformed = True
    name, bad_name = _kafka_name_claim(fact_t)
    if name:
        claims.add(name)
    return claims, malformed or bad_name


def _join_clusters(names: list[str]) -> str:
    quoted = [repr(n) for n in names]
    return quoted[0] if len(quoted) == 1 else ", ".join(quoted[:-1]) + " and " + quoted[-1]


def _bind_bound_evidence(
    observed: identity.ClusterIdentity, claims: set[str], malformed: bool, bound_kc: str
) -> tuple[str, str]:
    """One decision over the Kafka cluster identity claims of a fact of a bound collector (not the identity
    collector). Returns (outcome, rejection sentence): "binds", "ignored" (positively another Kafka cluster)
    or "unestablished"."""
    resolved = observed.status == identity.RESOLVED
    if not resolved and observed.reason == identity.CONFLICTING_IDENTITY:
        return "unestablished", "evidence for an object whose Kafka cluster identity is conflicting"
    if not resolved and observed.reason == identity.MALFORMED_IDENTITY:
        return "unestablished", "evidence for an object whose Kafka cluster identity evidence is malformed"
    all_claims = set(claims)
    if resolved:
        all_claims.add(observed.kafka_cluster or "")
    if malformed:
        return "unestablished", "evidence states a Kafka cluster identity that is not a usable name"
    if not all_claims:
        return "unestablished", "evidence states no Kafka cluster identity"
    if all_claims == {bound_kc}:
        return "binds", ""
    others = sorted(c for c in claims if c != bound_kc)
    if bound_kc not in all_claims:
        if resolved:
            return "ignored", f"evidence for an object of Kafka cluster {observed.kafka_cluster!r}, not {bound_kc!r}"
        if len(claims) == 1:
            return "ignored", f"evidence for Kafka cluster {next(iter(claims))!r}, not {bound_kc!r}"
        return "unestablished", (
            f"evidence states contradicting Kafka clusters, none of them {bound_kc!r}, for an object "
            "whose Kafka cluster is not observed"
        )
    # Some claim is the target's Kafka cluster and some claim is not.
    if resolved and observed.kafka_cluster == bound_kc:
        return "unestablished", (
            f"evidence states Kafka cluster {_join_clusters(others)} for an object of Kafka cluster {bound_kc!r}"
        )
    if resolved:
        return "unestablished", (
            f"evidence states Kafka cluster {bound_kc!r} for an object of Kafka cluster {observed.kafka_cluster!r}"
        )
    return "unestablished", f"evidence states contradicting Kafka clusters, one of them {bound_kc!r}"


def _identity_chain(
    facts: Any,
    *,
    cluster: str,
    namespace: str,
    kind: str,
    name: str,
    api_group: str,
    now: datetime,
    collector: str,
) -> list[tuple[str, str, str, str, str]]:
    """The target and each owner the identity resolver would follow from fresh identity-collector evidence.

    Parents are the resolver's merged parents: two references that name the same object are one parent,
    and the walk uses that parent's canonical API group. A second object of the same kind and name in
    another group is not that parent, so the chain does not depend on which reference was collected
    first. These are the objects whose ownership evidence establishes the target. A stated cluster on
    one of them is held to the same claim-consistency rule as any other bound collector."""
    objects: list[tuple[str, str, str, str, str]] = []
    try:
        fresh = identity._fresh_identity_facts(facts, collector, now)
    except Exception:  # noqa: BLE001 - a chain that cannot be read still includes the target
        fresh = []
    stack: list[tuple[str, str, str, str, str, int]] = [(cluster, namespace, kind, name, api_group or "", 0)]
    # The same visited key as the resolver: the group is not part of it, because only the canonical
    # parent is pushed. Pushing both references and letting the first popped win this key is what made
    # the verdict depend on collection order.
    seen: set[tuple[str, str, str, str]] = set()
    while stack:
        c, ns, k, n, g, links = stack.pop()
        marker = (c, ns, k.casefold(), n)
        if marker in seen:
            continue
        seen.add(marker)
        objects.append((c, ns, k, n, g))
        if links >= identity.MAX_CHAIN_LINKS:
            continue
        parents, _malformed = identity._merged_parents(fresh, c, ns, k, n, g)
        # The resolver follows one parent. Several remaining parents are a conflict and are not a chain.
        if len(parents) != 1:
            continue
        (p_key, p_ref), = parents
        if p_key[0] != c or p_key[1] != ns:
            continue
        if (p_key[0], p_key[1], p_key[3], p_key[4]) in seen:
            continue
        kind_text = p_ref.get("kind")
        if not isinstance(kind_text, str) or not kind_text.strip():
            continue
        raw_g = p_ref.get("api_group")
        stack.append((p_key[0], p_key[1], kind_text.strip(), p_key[4], raw_g if isinstance(raw_g, str) else "", links + 1))
    return objects


def _on_identity_chain(fact_t: Any, chain: list[tuple[str, str, str, str, str]]) -> bool:
    return any(identity.target_matches(fact_t, c, ns, k, n, g) for c, ns, k, n, g in chain)


def _validate_bound_approval(
    approval: Any,
    expected_action_id: str,
    expected_target: ActionTarget,
    expected_plan_revision: str | None,
    verified_preconditions: list[str],
    eval_time: datetime,
) -> tuple[bool, str, str]:
    """Validate human approval record against trust boundary rules.

    Returns (is_valid, error_reason, status_code).
    """
    if approval is None or isinstance(approval, bool):
        return False, "Approval is required but was not provided or was passed as a bare boolean", "requires_approval"

    if isinstance(approval, BoundApproval):
        app_act_id = approval.action_id
        app_target = _target_to_dict(approval.target)
        app_rev = approval.plan_revision
        app_preconds = approval.preconditions
        app_expires = approval.expires_at
        app_approver = approval.approver
        app_gw = approval.verified_by_gateway
    elif isinstance(approval, dict):
        app_act_id = approval.get("action_id")
        raw_t = approval.get("target")
        app_target = _target_to_dict(raw_t) if raw_t else {}
        app_rev = approval.get("plan_revision")
        app_preconds = approval.get("preconditions")
        app_expires = approval.get("expires_at")
        app_approver = approval.get("approver") or approval.get("approved_by")
        app_gw = approval.get("verified_by_gateway", False)
    else:
        return False, "Approval must be a BoundApproval or dictionary", "requires_approval"

    # Attestation comes before mismatch and expiry. A supplied record the gateway has not
    # verified is missing-precondition even when the same record is also expired or mismatched (R8).
    if app_gw is not True:
        return False, "Approval is not verified by gateway (verified_by_gateway is False)", "pending_gateway_verification"

    # 1. Action ID match
    if not app_act_id or app_act_id != expected_action_id:
        return False, f"Approval action_id mismatch: expected {expected_action_id!r}, got {app_act_id!r}", "approval_mismatch"

    # 2. Target check: all 4 fields mandatory and non-empty
    for key in ("cluster", "namespace", "kind", "name"):
        val = str(app_target.get(key) or "").strip()
        exp_val = getattr(expected_target, key)
        if not val or val != exp_val:
            return False, f"Approval target mismatch on {key}: expected {exp_val!r}, got {val!r}", "approval_mismatch"

    # Action-specific target binding: broker_id and kafka_cluster
    if expected_action_id == "ksre:action/delete-broker-pvc":
        exp_bid = getattr(expected_target, "broker_id", None)
        app_bid = app_target.get("broker_id")
        if exp_bid is None or app_bid is None or str(app_bid) != str(exp_bid):
            return False, f"Approval target mismatch on broker_id: expected {exp_bid!r}, got {app_bid!r}", "approval_mismatch"

        exp_kc = getattr(expected_target, "kafka_cluster", None)
        app_kc = app_target.get("kafka_cluster")
        if not exp_kc or not app_kc or str(app_kc).strip() != str(exp_kc).strip():
            return False, f"Approval target mismatch on kafka_cluster: expected {exp_kc!r}, got {app_kc!r}", "approval_mismatch"
    else:
        exp_bid = getattr(expected_target, "broker_id", None)
        if exp_bid is not None:
            app_bid = app_target.get("broker_id")
            if app_bid is None or str(app_bid) != str(exp_bid):
                return False, f"Approval target mismatch on broker_id: expected {exp_bid!r}, got {app_bid!r}", "approval_mismatch"

        exp_kc = getattr(expected_target, "kafka_cluster", None)
        if exp_kc is not None:
            app_kc = app_target.get("kafka_cluster")
            if not app_kc or str(app_kc).strip() != str(exp_kc).strip():
                return False, f"Approval target mismatch on kafka_cluster: expected {exp_kc!r}, got {app_kc!r}", "approval_mismatch"

    # 3. Plan revision check: mandatory non-empty string, exact match
    if not expected_plan_revision or not str(expected_plan_revision).strip():
        # The approval cannot be checked at all without it: a missing input, not an approval that does not match.
        return False, "Plan revision was omitted from evaluation call; mandatory for approval binding", "pending_gateway_verification"
    if not app_rev or str(app_rev).strip() != str(expected_plan_revision).strip():
        return False, f"Approval plan revision mismatch: expected {expected_plan_revision!r}, got {app_rev!r}", "approval_mismatch"

    # 4. Approver check: mandatory non-empty string
    if not app_approver or not str(app_approver).strip():
        return False, "Approval approver identity is missing or empty", "approval_mismatch"

    # 5. Preconditions check: must match verified preconditions
    if app_preconds is None:
        return False, "Approval is missing preconditions list", "approval_mismatch"
    if sorted(app_preconds) != sorted(verified_preconditions):
        return False, "Approval preconditions do not match verified preconditions", "approval_mismatch"

    # 6. Expiration check
    if not app_expires:
        return False, "Approval is missing expires_at timestamp", "approval_mismatch"
    try:
        exp_dt = _parse_time(app_expires)
        if exp_dt <= eval_time:
            return False, f"Approval expired at {exp_dt.isoformat()} (eval time {eval_time.isoformat()})", "approval_expired"
    except Exception as exc:
        return False, f"Invalid expires_at in approval: {exc}", "approval_mismatch"

    return True, "", ""


def _validate_ownership(
    ownership: Any,
    action_id: str,
    target: ActionTarget | None,
    plan_revision: str | None,
) -> tuple[str, str]:
    """Validate control-loop ownership clearance.

    Returns (status, reason):
    - ("blocked", reason) if explicitly prohibited / redirected
    - ("cleared", reason) if gateway-attested and valid
    - ("pending", reason) if omitted, unassessed, mismatched, or unattested
    """
    if ownership is None:
        return "pending", "Control-loop ownership clearance was omitted."

    # Check bare boolean
    if isinstance(ownership, bool):
        return "pending", "Bare boolean ownership clearance is prohibited; requires structured OwnershipClearance."

    # Check explicit blockage
    is_blocked = (
        getattr(ownership, "blocked", False)
        or getattr(ownership, "action_verdict", "") == "prohibited"
        or (isinstance(ownership, dict) and ownership.get("blocked") is True)
        or (isinstance(ownership, dict) and ownership.get("action_verdict") == "prohibited")
        or (isinstance(ownership, dict) and ownership.get("verdict") == "prohibited")
        or getattr(ownership, "safe_change_target", None) == "ksre:resource/gitops-kafka-repo"
        or (isinstance(ownership, dict) and ownership.get("safe_change_target") == "ksre:resource/gitops-kafka-repo")
        or "ksre:ownership-invariant/R3" in (getattr(ownership, "invariants_violated", []) or [])
        or (isinstance(ownership, dict) and "ksre:ownership-invariant/R3" in (ownership.get("invariants_violated") or []))
    )
    if is_blocked:
        return "blocked", "Ownership resolution prohibits live mutation (redirected to GitOps repository)."

    if target is None:
        return "pending", "Target was omitted; cannot verify ownership target binding."

    # Structured clearance validation
    act_id = getattr(ownership, "action_id", None) or (ownership.get("action_id") if isinstance(ownership, dict) else None)
    if not act_id or act_id != action_id:
        return "pending", f"Ownership clearance action_id mismatch: expected {action_id!r}, got {act_id!r}."

    raw_t = getattr(ownership, "target", None) or (ownership.get("target") if isinstance(ownership, dict) else None)
    t_dict = _target_to_dict(raw_t) if raw_t else {}
    for k in ("cluster", "namespace", "kind", "name"):
        val = str(t_dict.get(k) or "").strip()
        exp_val = getattr(target, k)
        if not val or val != exp_val:
            return "pending", f"Ownership clearance target mismatch on {k}: expected {exp_val!r}, got {val!r}."

    # Action-specific target binding: broker_id and kafka_cluster
    if action_id == "ksre:action/delete-broker-pvc":
        exp_bid = getattr(target, "broker_id", None)
        own_bid = t_dict.get("broker_id")
        if exp_bid is None or own_bid is None or str(own_bid) != str(exp_bid):
            return "pending", f"Ownership clearance target mismatch on broker_id: expected {exp_bid!r}, got {own_bid!r}."

        exp_kc = getattr(target, "kafka_cluster", None)
        own_kc = t_dict.get("kafka_cluster")
        if not exp_kc or not own_kc or str(own_kc).strip() != str(exp_kc).strip():
            return "pending", f"Ownership clearance target mismatch on kafka_cluster: expected {exp_kc!r}, got {own_kc!r}."
    else:
        exp_bid = getattr(target, "broker_id", None)
        if exp_bid is not None:
            own_bid = t_dict.get("broker_id")
            if own_bid is None or str(own_bid) != str(exp_bid):
                return "pending", f"Ownership clearance target mismatch on broker_id: expected {exp_bid!r}, got {own_bid!r}."

        exp_kc = getattr(target, "kafka_cluster", None)
        if exp_kc is not None:
            own_kc = t_dict.get("kafka_cluster")
            if not own_kc or str(own_kc).strip() != str(exp_kc).strip():
                return "pending", f"Ownership clearance target mismatch on kafka_cluster: expected {exp_kc!r}, got {own_kc!r}."

    if not plan_revision or not str(plan_revision).strip():
        return "pending", "Plan revision omitted from evaluation call; mandatory for ownership binding."
    rev = getattr(ownership, "plan_revision", None) or (ownership.get("plan_revision") if isinstance(ownership, dict) else None)
    if not rev or str(rev).strip() != str(plan_revision).strip():
        return "pending", f"Ownership clearance plan_revision mismatch: expected {plan_revision!r}, got {rev!r}."

    verdict = getattr(ownership, "verdict", None) or (ownership.get("verdict") if isinstance(ownership, dict) else None)
    if verdict not in ("cleared", "permitted", "safe"):
        return "pending", f"Ownership clearance verdict {verdict!r} does not permit live mutation."

    gw = getattr(ownership, "verified_by_gateway", False) or (ownership.get("verified_by_gateway", False) if isinstance(ownership, dict) else False)
    if gw is not True:
        return "pending", "Ownership clearance is not attested by execution gateway (verified_by_gateway is False)."

    return "cleared", ""


def evaluate_action_preconditions(
    actions_doc: dict[str, Any] | None,
    action_id: str,
    observed_facts: list[dict[str, Any]],
    now: str | datetime,
    target: ActionTarget | Any | None = None,
    approval: BoundApproval | dict[str, Any] | bool | None = None,
    ownership: OwnershipClearance | dict[str, Any] | Any | None = None,
    ownership_result: Any | None = None,
    ownership_cleared: bool = False,
    ownership_blocked: bool = False,
    approved_by_human: Any | None = None,
    plan_revision: str | None = None,
) -> ActionEvaluationResult:
    """Evaluate whether an action meets all preconditions and trust boundary requirements."""
    if actions_doc is None:
        actions_doc = load_actions_doc()
    eval_time = _parse_time(now)

    actions_by_id: dict[str, dict[str, Any]] = {}
    for a in actions_doc.get("actions", []):
        aid = a["id"]
        if aid in actions_by_id:
            raise ValueError(f"Duplicate action id {aid!r} in actions document")
        actions_by_id[aid] = a

    if action_id not in actions_by_id:
        return ActionEvaluationResult(
            action_id=action_id,
            status="preconditions_unmet",
            grants_write_authority=False,
            missing_preconditions=[f"Action {action_id} not found in actions model"],
            explanation=f"Unknown action {action_id}",
        )

    action = actions_by_id[action_id]
    act_class = action.get("action_class", "")
    reversibility = action.get("reversibility", "")
    requires_approval = action.get("requires_human_approval", False)
    required_collectors = list(action.get("required_collectors", []))
    related_invariants = list(action.get("related_ownership_invariants", []))

    # Normalize action target
    norm_target = _normalize_target(target)

    # Check explicit ownership blockage first
    eff_ownership = ownership if ownership is not None else ownership_result
    own_status, own_reason = _validate_ownership(eff_ownership, action_id, norm_target, plan_revision)
    if ownership_blocked or own_status == "blocked":
        return ActionEvaluationResult(
            action_id=action_id,
            status="blocked_by_ownership",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            related_ownership_invariants=related_invariants,
            required_collectors=required_collectors,
            failed_preconditions=[own_reason] if own_reason else ["Action is blocked by control-loop ownership invariants."],
            explanation=f"Action {action_id} is blocked by control-loop ownership: {own_reason or 'invariants violated'}",
        )

    # Target kind validation if target was supplied
    if norm_target is not None:
        expected_kinds = ACTION_DECLARED_TARGET_KINDS.get(action_id)
        if expected_kinds is not None:
            allowed = (expected_kinds,) if isinstance(expected_kinds, str) else expected_kinds
            if norm_target.kind not in allowed:
                return ActionEvaluationResult(
                    action_id=action_id,
                    status="blocked_precondition",
                    grants_write_authority=False,
                    action_class=act_class,
                    reversibility=reversibility,
                    requires_human_approval=requires_approval,
                    required_collectors=required_collectors,
                    failed_preconditions=[
                        f"Action {action_id} requires target of kind {expected_kinds!r}, but got {norm_target.kind!r}."
                    ],
                    explanation=f"Target kind {norm_target.kind!r} does not match required kind {expected_kinds!r} for action {action_id}.",
                    failure_basis=BASIS_TARGET_SHAPE,
                )

    # Kafka cluster identity binding, read from the action document (only when a target was supplied)
    raw_binding = _cluster_identity_binding(action) if norm_target is not None else None
    binding: dict[str, Any] | None = None if raw_binding is _UNUSABLE_BINDING else raw_binding  # type: ignore[assignment]
    bound_kc: str | None = None
    identity_source: str | None = None
    binding_failure: str | None = None
    rejected: set[str] = set()
    unidentified: set[str] = set()  # bound collectors with evidence whose Kafka cluster identity is not established
    if raw_binding is _UNUSABLE_BINDING:
        binding_failure = (
            f"The target binding declaration of action {action_id} is unusable (it is not the documented shape), "
            "so the Kafka cluster identity of the target cannot be established"
        )
    elif binding is not None and norm_target is not None:
        resolved_id = identity.resolve_kafka_cluster(
            observed_facts,
            cluster=norm_target.cluster,
            namespace=norm_target.namespace,
            kind=norm_target.kind,
            name=norm_target.name,
            now=eval_time,
            identity_collector=binding["identity_collector"],
        )
        if resolved_id.status != identity.RESOLVED:
            binding_failure = (
                "Kafka cluster identity of the target is not established "
                f"(reason: {resolved_id.reason}{'; the identity evidence is malformed' if resolved_id.reason == identity.MALFORMED_IDENTITY else ''}); it comes from the {binding['label']} label or the owner chain "
                f"observed by {binding['identity_collector']}"
            )
        elif norm_target.kafka_cluster and norm_target.kafka_cluster != resolved_id.kafka_cluster:
            binding_failure = (
                f"Declared target kafka_cluster {norm_target.kafka_cluster!r} does not match the Kafka cluster "
                f"identity observed for the target ({resolved_id.kafka_cluster!r})"
            )
            bound_kc, identity_source = resolved_id.kafka_cluster, resolved_id.source
        else:
            bound_kc, identity_source = resolved_id.kafka_cluster, resolved_id.source
    filter_kc = bound_kc if bound_kc else (norm_target.kafka_cluster if norm_target is not None else None)
    identity_chain: list[tuple[str, str, str, str, str]] = []
    if binding is not None and bound_kc and norm_target is not None:
        identity_chain = _identity_chain(
            observed_facts,
            cluster=norm_target.cluster,
            namespace=norm_target.namespace,
            kind=norm_target.kind,
            name=norm_target.name,
            api_group="",
            now=eval_time,
            collector=binding["identity_collector"],
        )

    # Scope and freshness filtering of observed facts
    observed_collectors: set[str] = set()
    stale_collectors: set[str] = set()
    fresh_facts: list[dict[str, Any]] = []

    for fact in observed_facts:
        col_id = fact.get("evidence_ref", {}).get("collector_id")
        if not col_id:
            continue
        try:
            obs_time = _parse_time(fact["observed_at"])
            max_age = fact.get("max_age_seconds", 300)
            age = (eval_time - obs_time).total_seconds()
            if not (0 <= age <= max_age):
                stale_collectors.add(col_id)
                continue
        except Exception:
            stale_collectors.add(col_id)
            continue

        fact_t = fact.get("target")

        if binding_failure is not None:
            # The identity of the target is not established: no evidence binds.
            continue

        # If a target was provided, perform strict full-scope filtering
        if norm_target is not None:
            if not isinstance(fact_t, dict):
                continue
            fact_cluster = str(fact_t.get("cluster") or "").strip()
            if not fact_cluster or fact_cluster != norm_target.cluster:
                # Different cluster or missing cluster: REJECT
                continue

            fact_ns = str(fact_t.get("namespace") or fact.get("namespace") or "").strip()
            if not fact_ns or fact_ns != norm_target.namespace:
                # Different namespace or missing namespace: REJECT
                continue

            fact_kind = fact_t.get("kind")
            fact_name = str(fact_t.get("name") or "").strip()
            raw_fact_kc = fact.get("kafka_cluster")
            raw_target_kc = fact_t.get("kafka_cluster")

            fact_ns_kind = str(fact_kind or "")
            fact_group = fact_t["api_group"] if isinstance(fact_t.get("api_group"), str) else ""

            if (
                binding is not None
                and bound_kc
                and col_id == binding["identity_collector"]
                and _on_identity_chain(fact_t, identity_chain)
            ):
                # Ownership evidence used for the target or its owner chain follows the same claim-consistency
                # rule as every other bound collector: the observed identity and each stated cluster must be
                # the target's. A label (or an owner) and a different stated cluster leaves the evidence
                # unestablished, so it neither satisfies the collector nor leaves the restart assessment ready.
                observed = identity.resolve_kafka_cluster(
                    observed_facts,
                    cluster=fact_cluster,
                    namespace=fact_ns,
                    kind=fact_ns_kind,
                    name=fact_name,
                    api_group=fact_group,
                    now=eval_time,
                    identity_collector=binding["identity_collector"],
                )
                stated, malformed = _stated_kafka_claims(fact, fact_t)
                outcome, sentence = _bind_bound_evidence(observed, stated, malformed, bound_kc)
                if outcome == "binds":
                    observed_collectors.add(col_id)
                    fresh_facts.append(fact)
                    continue
                rejected.add(f"{col_id}: {sentence}")
                if outcome == "unestablished":
                    unidentified.add(col_id)
                continue

            if (
                binding is not None
                and bound_kc
                and col_id in binding["bound_collectors"]
                and col_id != binding["identity_collector"]
            ):
                # One rule for the evidence of every bound collector but the identity collector: it binds only
                # when every identity claim it carries (the identity observed for its own object and each Kafka
                # cluster it states) is the target's. Claims that are all another Kafka cluster's are ignored;
                # anything else leaves the identity of the evidence not established.
                observed = identity.resolve_kafka_cluster(
                    observed_facts,
                    cluster=fact_cluster,
                    namespace=fact_ns,
                    kind=fact_ns_kind,
                    name=fact_name,
                    api_group=fact_group,
                    now=eval_time,
                    identity_collector=binding["identity_collector"],
                )
                stated, malformed = _stated_kafka_claims(fact, fact_t)
                outcome, sentence = _bind_bound_evidence(observed, stated, malformed, bound_kc)
                if outcome == "binds":
                    observed_collectors.add(col_id)
                    fresh_facts.append(fact)
                    continue
                rejected.add(f"{col_id}: {sentence}")
                if outcome == "unestablished":
                    # The evidence could concern the target's Kafka cluster: it is not ignorable.
                    unidentified.add(col_id)
                continue

            # Check internal consistency between fact top-level and fact.target fields
            # Note: For inspect-storage-status, do NOT drop the record here so that
            # _eval_delete_broker_pvc can evaluate internal contradictions and poison the binding.
            if col_id != "ksre:collector/inspect-storage-status":
                if raw_fact_kc is not None and raw_target_kc is not None:
                    if str(raw_fact_kc).strip() != str(raw_target_kc).strip():
                        continue

            # For Kafka CR observations (kind == "Kafka" / "KafkaCluster"):
            # If both resource name and kafka_cluster are specified, they MUST match exactly.
            explicit_kc = str(raw_fact_kc or raw_target_kc or "").strip()
            if fact_kind in ("Kafka", "KafkaCluster"):
                if explicit_kc and fact_name and explicit_kc != fact_name:
                    # Internally inconsistent Kafka CR observation (e.g. name="analytics" and kafka_cluster="payments")
                    continue
                fact_kc = explicit_kc or fact_name
            else:
                fact_kc = explicit_kc

            if binding is not None and bound_kc and col_id in binding["bound_collectors"]:
                # Ownership evidence that is not the target and not on its owner chain: it binds only when
                # the object it describes resolves to the target's Kafka cluster, and is otherwise ignored.
                observed = identity.resolve_kafka_cluster(
                    observed_facts,
                    cluster=fact_cluster,
                    namespace=fact_ns,
                    kind=fact_ns_kind,
                    name=fact_name,
                    api_group=fact_group,
                    now=eval_time,
                    identity_collector=binding["identity_collector"],
                )
                if observed.status != identity.RESOLVED:
                    rejected.add(
                        f"{col_id}: evidence for an object whose Kafka cluster identity is "
                        + (
                            "conflicting"
                            if observed.reason == identity.CONFLICTING_IDENTITY
                            else "malformed"
                            if observed.reason == identity.MALFORMED_IDENTITY
                            else "not established"
                        )
                    )
                    continue
                if observed.kafka_cluster != bound_kc:
                    rejected.add(
                        f"{col_id}: evidence for an object of Kafka cluster {observed.kafka_cluster!r}, not {bound_kc!r}"
                    )
                    continue
                observed_collectors.add(col_id)
                fresh_facts.append(fact)
                continue

            if filter_kc:
                if col_id == "ksre:collector/inspect-storage-status":
                    # For storage status:
                    # If this record targets our PVC (PersistentVolumeClaim with matching name),
                    # do NOT pre-filter by kafka_cluster here! Let _eval_delete_broker_pvc
                    # collect ALL records for this exact PVC to detect cross-deployment conflicts.
                    # Records for DIFFERENT PVC names will still be passed through to fresh_facts
                    # (where _eval_delete_broker_pvc ignores them by pvc_name != target.name).
                    pass
                elif fact_kind in ("Kafka", "KafkaCluster") or col_id in (
                    "ksre:collector/inspect-isr-status",
                ):
                    if not fact_kc or fact_kc != filter_kc:
                        continue
                elif fact_kc and fact_kc != filter_kc:
                    continue

            observed_collectors.add(col_id)
            fresh_facts.append(fact)
        else:
            # When target is not supplied, facts are registered for collector presence check
            observed_collectors.add(col_id)
            fresh_facts.append(fact)

    missing_collectors = [c for c in required_collectors if c not in observed_collectors]
    evidence_present = [c for c in required_collectors if c in observed_collectors]
    unidentified_checks = [
        f"Evidence of collector {c} in the target's namespace has no established Kafka cluster identity "
        "and could concern the target's Kafka cluster"
        for c in sorted(unidentified)
    ]
    binding_fields: dict[str, Any] = {
        "target_kafka_cluster": bound_kc,
        "cluster_identity_source": identity_source,
        "rejected_evidence": sorted(rejected),
    }

    if binding_failure is not None:
        return ActionEvaluationResult(
            action_id=action_id,
            status="preconditions_unmet",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            missing_preconditions=[binding_failure],
            required_collectors=required_collectors,
            stale_collectors=sorted(stale_collectors),
            related_ownership_invariants=related_invariants,
            explanation=f"Action {action_id} has unmet preconditions: {binding_failure}.",
            **binding_fields,
        )

    if missing_collectors:
        missing_preconditions = [f"Missing fresh telemetry from required collector {c}" for c in missing_collectors]
        missing_preconditions.extend(unidentified_checks)
        return ActionEvaluationResult(
            action_id=action_id,
            status="preconditions_unmet",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            missing_preconditions=missing_preconditions,
            required_collectors=required_collectors,
            stale_collectors=sorted(stale_collectors),
            related_ownership_invariants=related_invariants,
            evidence_present=evidence_present,
            explanation=f"Action {action_id} has unmet preconditions: {len(missing_preconditions)} requirements missing.",
            **binding_fields,
        )

    # Evaluate domain preconditions from fresh, scope-matched observations
    verified_preconditions: list[str] = []
    failed_preconditions: list[str] = []
    unverified_checks: list[str] = []
    # How many failed preconditions were recorded as an ownership invariant, by the evaluator that found them.
    ownership_failures = 0

    if norm_target is None:
        unverified_checks.append("Proposed target was omitted; requires ActionTarget with non-empty cluster, namespace, kind, and name.")
    else:
        if action_id == "ksre:action/restart-broker":
            _eval_restart_broker(fresh_facts, norm_target, verified_preconditions, failed_preconditions, unverified_checks)
        elif action_id == "ksre:action/delete-broker-pvc":
            _eval_delete_broker_pvc(fresh_facts, norm_target, verified_preconditions, failed_preconditions, unverified_checks)
        elif action_id == "ksre:action/patch-gitops-managed-cr":
            if (
                _eval_patch_gitops_managed_cr(
                    fresh_facts, norm_target, eff_ownership, verified_preconditions, failed_preconditions, unverified_checks
                )
                == BASIS_OWNERSHIP_INVARIANT
            ):
                ownership_failures += 1
        elif action_id == "ksre:action/overwrite-ca-secret":
            failed_preconditions.append(_OVERWRITE_CA_SECRET_FAILURE)
            ownership_failures += 1
        elif action_id == "ksre:action/reset-consumer-offsets":
            _eval_reset_consumer_offsets(fresh_facts, norm_target, verified_preconditions, failed_preconditions, unverified_checks)
        elif action_id == "ksre:action/enable-unclean-leader-election":
            _eval_enable_unclean_leader_election(fresh_facts, norm_target, verified_preconditions, failed_preconditions, unverified_checks)
        else:
            for p in action.get("preconditions", []):
                unverified_checks.append(f"Precondition unverified from facts: {p}")

    for check in unidentified_checks:
        if check not in unverified_checks:
            unverified_checks.append(check)

    if binding is not None and bound_kc and norm_target is not None:
        # The identity of the target was established and matches: the precondition the model states for it holds.
        sentence = _identity_precondition(action, binding["label"])
        if sentence is not None and sentence not in verified_preconditions:
            verified_preconditions.append(sentence)

    # If any precondition failed, immediately return blocked_precondition
    if failed_preconditions:
        only_ownership_invariant = ownership_failures == len(failed_preconditions)
        return ActionEvaluationResult(
            action_id=action_id,
            status="blocked_precondition",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            required_collectors=required_collectors,
            stale_collectors=sorted(stale_collectors),
            related_ownership_invariants=related_invariants,
            evidence_present=evidence_present,
            verified_preconditions=verified_preconditions,
            failed_preconditions=failed_preconditions,
            unverified_checks=unverified_checks,
            explanation=f"Action {action_id} is blocked by unmet preconditions: {'; '.join(failed_preconditions)}",
            failure_basis=BASIS_OWNERSHIP_INVARIANT if only_ownership_invariant else BASIS_OBSERVED_EVIDENCE,
            **binding_fields,
        )

    # Check ownership clearance status
    if own_status == "pending":
        unverified_checks.append(own_reason)

    # If there are any unverified checks (from telemetry or ownership), return pending_gateway_verification
    if unverified_checks:
        return ActionEvaluationResult(
            action_id=action_id,
            status="pending_gateway_verification",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            required_collectors=required_collectors,
            stale_collectors=sorted(stale_collectors),
            related_ownership_invariants=related_invariants,
            evidence_present=evidence_present,
            verified_preconditions=verified_preconditions,
            failed_preconditions=[],
            unverified_checks=unverified_checks,
            explanation=f"Action {action_id} has unverified requirements: {'; '.join(unverified_checks)}",
            **binding_fields,
        )

    # Human approval check
    if requires_approval:
        effective_approval = approval if approval is not None else approved_by_human
        valid_app, app_err, app_status = _validate_bound_approval(
            effective_approval, action_id, norm_target, plan_revision, verified_preconditions, eval_time
        )
        if not valid_app:
            return ActionEvaluationResult(
                action_id=action_id,
                status=app_status,
                grants_write_authority=False,
                action_class=act_class,
                reversibility=reversibility,
                requires_human_approval=True,
                required_collectors=required_collectors,
                stale_collectors=sorted(stale_collectors),
                related_ownership_invariants=related_invariants,
                evidence_present=evidence_present,
                verified_preconditions=verified_preconditions,
                explanation=f"Action {action_id} requires bound human approval: {app_err}",
                **binding_fields,
            )

    # Positive readiness verdict: ALL criteria met, write authority strictly False
    return ActionEvaluationResult(
        action_id=action_id,
        status="ready_for_execution",
        grants_write_authority=False,  # strictly false
        action_class=act_class,
        reversibility=reversibility,
        requires_human_approval=requires_approval,
        required_collectors=required_collectors,
        stale_collectors=sorted(stale_collectors),
        related_ownership_invariants=related_invariants,
        evidence_present=evidence_present,
        verified_preconditions=verified_preconditions,
        failed_preconditions=[],
        unverified_checks=[],
        explanation=f"Action {action_id} satisfied all preconditions and approval requirements.",
        **binding_fields,
    )


_APPROVAL_STATUSES = ("requires_approval", "approval_mismatch", "approval_expired")
_UNVERIFIED_STATUSES = ("preconditions_unmet", "pending_gateway_verification", "pending_verification")
_FIXED_MESSAGES = {
    verdicts.PRECONDITION_FAILED_CATEGORY: "a precondition was evaluated from fresh evidence and did not hold",
    verdicts.MISSING_PRECONDITION_CATEGORY: "a precondition could not be evaluated or the input does not have the documented shape",
    verdicts.APPROVAL_REQUIRED_CATEGORY: "all deterministic preconditions held and a person must approve",
}


def _build_action_payload(result: Any, gate: str, digest: str) -> dict[str, Any]:
    if isinstance(result, ActionEvaluationResult):
        status, basis = result.status, result.failure_basis
        unverified = bool(result.unverified_checks)
        # The status alone is not trusted: a clean result has no failed, missing or unverified precondition.
        clean = not (result.failed_preconditions or result.missing_preconditions or result.unverified_checks)
        failed_observed = bool(result.failed_preconditions)
        write_authority = result.grants_write_authority is not False
    else:
        status, basis, unverified, clean, failed_observed, write_authority = None, "", False, False, False, False
    if status == "blocked_by_ownership" or (status == "blocked_precondition" and basis == BASIS_OWNERSHIP_INVARIANT):
        # ksre:verification-verdict/R10: no redirect target, so the operation helper gives block.
        return verdicts.operation_verdict(
            forbidden_operations=None,
            on_violation=verdicts.BLOCK_DESTRUCTIVE,
            redirect_target=None,
            gate_context=gate,
            bundle_digest=digest,
        )
    claim = verdicts.UNVERIFIED
    if status == "ready_for_execution" and clean and not write_authority:
        codes: list[str] = []
        claim = verdicts.OBSERVED
    elif status in _APPROVAL_STATUSES and clean:
        codes = [verdicts.APPROVAL_REQUIRED_CATEGORY]
        claim = verdicts.OBSERVED
    elif status == "blocked_precondition" and basis == BASIS_OBSERVED_EVIDENCE and failed_observed:
        codes = [verdicts.PRECONDITION_FAILED_CATEGORY]
        if unverified:
            codes.append(verdicts.MISSING_PRECONDITION_CATEGORY)
        else:
            claim = verdicts.OBSERVED
    else:
        # target-shape, an unknown or empty basis, the unverified statuses, anything else: fail closed.
        codes = [verdicts.MISSING_PRECONDITION_CATEGORY]
    verdict = verdicts.strictest(verdicts.required_verdict(c, gate) for c in codes) if codes else verdicts.PASS
    return {
        "contract_version": verdicts.contract_version(),
        "gate_context": gate,
        "deterministic_verdict": verdict,
        "verdict": verdict,
        "violations": sorted(
            ({"code": c, "category": c, "message": _FIXED_MESSAGES[c]} for c in codes), key=lambda v: v["code"]
        ),
        "bundle_digest": digest,
        "claim_status": claim,
    }


def action_verdict(result: ActionEvaluationResult, gate_context: Any, *, bundle_digest: str | None = None) -> dict[str, Any]:
    """The verdict payload for the result of evaluate_action_preconditions.

    The status is not trusted alone (ksre:violation-category/R8). Only ready_for_execution with no failed,
    missing or unverified precondition and no write authority is a pass. The three approval statuses with
    none of those are approval-required (escalate in every gate context), an observed failed precondition
    that is listed is precondition-failed, and every status or input that is not understood or whose lists
    contradict its status is missing-precondition (block on tool-execution, repair on proposal). The
    result never raises. A payload that does not pass verdicts.check_payload is malformed-reply.
    """
    try:
        gate = verdicts.resolve_gate_context(gate_context)
        digest = bundle.published_digest() if bundle_digest is None else bundle_digest
    except Exception:  # noqa: BLE001 - never raise on any input
        return verdicts.fail_closed(verdicts.MALFORMED_REPLY, None, bundle_digest=bundle_digest)
    try:
        payload = _build_action_payload(result, gate, digest)
        if verdicts.check_payload(payload).ok:
            return payload
    except Exception:  # noqa: BLE001 - never raise on any input
        pass
    return verdicts.fail_closed(verdicts.MALFORMED_REPLY, gate, bundle_digest=digest)


def _eval_restart_broker(
    facts: list[dict[str, Any]],
    target: ActionTarget,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    # 1. UnderReplicatedPartitions (URP) == 0 across cluster
    # Strict collector binding: ksre:collector/inspect-isr-status
    urp_values: set[int] = set()
    for f in facts:
        if f.get("evidence_ref", {}).get("collector_id") != "ksre:collector/inspect-isr-status":
            continue
        for k in ("urp_count", "under_replicated_partitions"):
            val = f.get(k)
            if val is not None and not isinstance(val, bool) and isinstance(val, (int, float)):
                urp_values.add(int(val))

    if len(urp_values) > 1:
        unverified.append(f"Contradictory observations for UnderReplicatedPartitions count: {sorted(urp_values)}")
    elif len(urp_values) == 1:
        val = next(iter(urp_values))
        if val == 0:
            verified.append("UnderReplicatedPartitions (URP) metric is 0 across the entire cluster.")
        else:
            failed.append(f"UnderReplicatedPartitions metric is > 0 (found {val}) across cluster.")
    else:
        unverified.append("UnderReplicatedPartitions metric is unverified (telemetry missing typed URP count).")

    # 2. No other broker in the cluster is restarting or in a degraded state
    # Strict collector binding: ksre:collector/inspect-broker-health
    target_name = target.name
    other_restarting_values: set[bool] = set()
    other_degraded_values: set[bool] = set()
    cluster_healthy_values: set[bool] = set()

    for f in facts:
        if f.get("evidence_ref", {}).get("collector_id") != "ksre:collector/inspect-broker-health":
            continue

        f_target = f.get("target", {})
        f_name = f_target.get("name")
        f_kind = f_target.get("kind")

        for k in ("other_brokers_restarting", "other_broker_restarting"):
            if k in f and isinstance(f[k], bool):
                other_restarting_values.add(f[k])

        if "restarting_brokers" in f and isinstance(f["restarting_brokers"], list):
            rb = [str(b) for b in f["restarting_brokers"]]
            if any(b != target_name for b in rb):
                other_restarting_values.add(True)
            elif rb == [target_name] or not rb:
                other_restarting_values.add(False)

        for k in ("cluster_brokers_healthy", "cluster_healthy", "all_brokers_healthy", "healthy_peers"):
            if k in f and isinstance(f[k], bool):
                cluster_healthy_values.add(f[k])

        # Peer broker pod telemetry (ONLY peer pods within same namespace/cluster, never target pod)
        if f_name and f_name != target_name and f_kind == "Pod":
            if f.get("restarting") is True or f.get("phase") in ("CrashLoopBackOff", "Pending", "Terminating"):
                other_restarting_values.add(True)
            if f.get("degraded") is True or f.get("ready") is False or f.get("containers_ready") is False:
                other_degraded_values.add(True)

    # Order-independent contradiction evaluation
    peer_contradictions = []
    if len(other_restarting_values) > 1:
        peer_contradictions.append(f"peer broker restarting status: {sorted(other_restarting_values)}")
    if len(other_degraded_values) > 1:
        peer_contradictions.append(f"peer broker degraded status: {sorted(other_degraded_values)}")
    if len(cluster_healthy_values) > 1:
        peer_contradictions.append(f"cluster broker health: {sorted(cluster_healthy_values)}")

    if peer_contradictions:
        unverified.append(f"Contradictory observations for {'; '.join(peer_contradictions)}")
    elif True in other_restarting_values:
        failed.append("Another broker in the cluster is restarting.")
    elif True in other_degraded_values:
        failed.append("Another broker in the cluster is in a degraded state.")
    elif cluster_healthy_values == {False}:
        failed.append("Cluster brokers are reported as unhealthy.")
    elif (cluster_healthy_values == {True} or (False in other_restarting_values and not cluster_healthy_values)):
        if not other_restarting_values.intersection({True}) and not other_degraded_values.intersection({True}):
            verified.append("No other broker in the cluster is restarting or in a degraded state.")
        else:
            unverified.append("No other broker restarting/degraded check is unverified (telemetry missing explicit peer broker status).")
    else:
        unverified.append("No other broker restarting/degraded check is unverified (telemetry missing explicit peer broker status).")

    # 3. Target broker pod is in Running phase with all containers ready
    # Strict collector binding: ksre:collector/inspect-broker-health, target pod ONLY
    target_facts = [
        f for f in facts
        if f.get("evidence_ref", {}).get("collector_id") == "ksre:collector/inspect-broker-health"
        and f.get("target", {}).get("name") == target_name
        and f.get("target", {}).get("kind") == "Pod"
    ]
    if not target_facts:
        unverified.append("Broker pod Running and containers ready check is unverified (target pod telemetry missing).")
        return

    containers_ready_values: set[bool] = set()
    phase_values: set[str] = set()

    for f in target_facts:
        if "containers_ready" in f and isinstance(f["containers_ready"], bool):
            containers_ready_values.add(f["containers_ready"])
        elif "ready" in f and isinstance(f["ready"], bool):
            containers_ready_values.add(f["ready"])
        elif "pod_ready" in f and isinstance(f["pod_ready"], bool):
            containers_ready_values.add(f["pod_ready"])
        elif "ready_containers" in f and "total_containers" in f:
            rc = f["ready_containers"]
            tc = f["total_containers"]
            if isinstance(rc, int) and isinstance(tc, int) and tc > 0:
                containers_ready_values.add(rc == tc)

        if "phase" in f and isinstance(f["phase"], str):
            phase_values.add(f["phase"])
        elif "pod_phase" in f and isinstance(f["pod_phase"], str):
            phase_values.add(f["pod_phase"])

    if len(containers_ready_values) > 1:
        unverified.append(f"Contradictory observations for target broker container readiness: {sorted(containers_ready_values)}")
    elif False in containers_ready_values:
        failed.append("Target broker pod containers are not ready.")
    elif containers_ready_values == {True} and phase_values == {"Running"}:
        verified.append("Broker pod is in Running phase with all containers ready.")
    elif phase_values and "Running" not in phase_values:
        failed.append(f"Target broker pod is not in Running phase (found {sorted(phase_values)}).")
    else:
        unverified.append("Broker pod Running and containers ready check is unverified (incomplete typed status fields).")


def _eval_delete_broker_pvc(
    facts: list[dict[str, Any]],
    target: ActionTarget,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    # 0. Validate PVC -> broker -> Kafka CR target binding requirements
    # Strictly require explicit non-empty kafka_cluster and non-null broker_id directly on target (NO name-suffix inference!)
    target_broker_id = target.broker_id
    binding_missing = False
    if target.kafka_cluster is None or not str(target.kafka_cluster).strip():
        unverified.append("Action delete-broker-pvc requires target with explicit non-empty kafka_cluster.")
        binding_missing = True
    if target_broker_id is None:
        unverified.append("Action delete-broker-pvc requires target with explicit non-null broker_id.")
        binding_missing = True

    # Validate confirmed PVC-to-broker binding across ALL fresh inspect-storage-status observations
    # Reject conflicting bindings across all fresh observations in ANY input order!
    confirmed_pvc_binding = False
    binding_conflict = False
    pvc_storage_facts = []

    if not binding_missing:
        for f in facts:
            if f.get("evidence_ref", {}).get("collector_id") != "ksre:collector/inspect-storage-status":
                continue
            f_t = f.get("target", {})
            if f_t.get("kind") != "PersistentVolumeClaim" or f_t.get("name") != target.name:
                continue
            pvc_storage_facts.append(f)

        if not pvc_storage_facts:
            unverified.append(
                f"PVC to broker binding unconfirmed: missing inspect-storage-status evidence binding PVC {target.name} to broker {target_broker_id}."
            )
        else:
            observed_bindings: set[tuple[str, str]] = set()
            for f in pvc_storage_facts:
                f_t = f.get("target") if isinstance(f.get("target"), dict) else {}
                f_facts = f.get("facts") if isinstance(f.get("facts"), dict) else {}
                f_payload = f.get("payload") if isinstance(f.get("payload"), dict) else {}

                # 1. Resolve and check broker_id across all locations within this single record
                bid_locations: list[Any] = []
                for source in (f, f_t, f_facts, f_payload):
                    for k in ("broker_id", "target_broker_id"):
                        if k in source and source[k] is not None:
                            bid_locations.append(source[k])

                # Check for internal contradiction within this record for broker_id
                distinct_bids = {str(b).strip() for b in bid_locations}
                if len(distinct_bids) > 1:
                    binding_conflict = True
                    unverified.append(
                        f"Internal broker_id contradiction in storage record {f.get('id')!r}: {sorted(distinct_bids)}."
                    )
                    continue
                f_bid = next(iter(distinct_bids)) if distinct_bids else None

                # 2. Resolve and check kafka_cluster across all locations within this single record
                kc_locations: list[Any] = []
                for source in (f, f_t, f_facts, f_payload):
                    for k in ("kafka_cluster", "cluster_name"):
                        if k in source and source[k] is not None:
                            kc_locations.append(source[k])

                distinct_kcs = {str(k).strip() for k in kc_locations}
                if len(distinct_kcs) > 1:
                    binding_conflict = True
                    unverified.append(
                        f"Internal kafka_cluster contradiction in storage record {f.get('id')!r}: {sorted(distinct_kcs)}."
                    )
                    continue
                f_kc = next(iter(distinct_kcs)) if distinct_kcs else None

                if f_bid is None or f_kc is None:
                    # Missing explicit broker_id or kafka_cluster
                    binding_conflict = True
                    continue

                observed_bindings.add((f_kc, f_bid))

            if len(observed_bindings) > 1:
                binding_conflict = True
                unverified.append(
                    f"Conflicting PVC to broker bindings for PVC {target.name}: {sorted(observed_bindings)}."
                )
            elif len(observed_bindings) == 1:
                obs_kc, obs_bid = next(iter(observed_bindings))
                if obs_kc == str(target.kafka_cluster).strip() and obs_bid == str(target_broker_id).strip():
                    if not binding_conflict:
                        confirmed_pvc_binding = True
                else:
                    binding_conflict = True
                    unverified.append(
                        f"PVC binding mismatch for PVC {target.name}: expected (kafka_cluster={target.kafka_cluster!r}, broker_id={target_broker_id!r}), got (kafka_cluster={obs_kc!r}, broker_id={obs_bid!r})."
                    )
            elif binding_conflict:
                unverified.append(
                    f"Incomplete or conflicting PVC storage telemetry for PVC {target.name}."
                )

    # 1. UnderReplicatedPartitions across cluster == 0
    # Strict collector binding: ksre:collector/inspect-isr-status
    urp_values: set[int] = set()
    for f in facts:
        if f.get("evidence_ref", {}).get("collector_id") != "ksre:collector/inspect-isr-status":
            continue
        for k in ("urp_count", "under_replicated_partitions"):
            val = f.get(k)
            if val is not None and not isinstance(val, bool) and isinstance(val, (int, float)):
                urp_values.add(int(val))

    urp_zero = False
    if len(urp_values) > 1:
        unverified.append(f"Contradictory observations for UnderReplicatedPartitions: {sorted(urp_values)}")
    elif len(urp_values) == 1:
        val = next(iter(urp_values))
        if val == 0:
            urp_zero = True
        else:
            failed.append(f"Under-replicated partitions present across cluster (URP == {val}); PVC deletion causes permanent data loss.")
    else:
        unverified.append("UnderReplicatedPartitions count is unverified.")

    # 2. Per-partition survivor evidence
    # Strict collector binding: ksre:collector/inspect-isr-status
    if not confirmed_pvc_binding or target_broker_id is None:
        unverified.append("Per-partition survivor inventory is unverified (unresolved PVC-to-broker binding).")
        unverified.append("Zero partitions on target broker without surviving in-sync replica check is unverified.")
    else:
        partition_facts = [
            f for f in facts
            if f.get("evidence_ref", {}).get("collector_id") == "ksre:collector/inspect-isr-status"
            and f.get("complete_partition_inventory") is True
        ]

        if not partition_facts:
            unverified.append(
                "Per-partition survivor inventory is unverified (telemetry missing complete_partition_inventory: True, target_broker_id, healthy_surviving_brokers, and per-partition replica/isr records)."
            )
            unverified.append(
                "Zero partitions on target broker without surviving in-sync replica check is unverified."
            )
        else:
            survivor_checks_passed = True
            found_target_broker_inventory = False

            for pf in partition_facts:
                f_broker_id = pf.get("target_broker_id")
                if f_broker_id is None or str(f_broker_id) != str(target_broker_id):
                    # Missing or mismatched target_broker_id in partition inventory: cannot verify
                    continue
                found_target_broker_inventory = True

                hpc = pf.get("hosted_partition_count")
                if hpc is None or isinstance(hpc, bool) or not isinstance(hpc, int) or hpc < 0:
                    unverified.append("Partition inventory missing explicit non-negative integer hosted_partition_count.")
                    survivor_checks_passed = False
                    continue

                partitions = pf.get("partitions")
                if partitions is None or not isinstance(partitions, list):
                    unverified.append("Partition inventory 'partitions' field is missing or not a list.")
                    survivor_checks_passed = False
                    continue

                if len(partitions) != hpc:
                    unverified.append(
                        f"Partition inventory count mismatch: declared hosted_partition_count is {hpc}, but found {len(partitions)} partition(s)."
                    )
                    survivor_checks_passed = False
                    continue

                surviving_brokers = set(pf.get("healthy_surviving_brokers") or [])
                surviving_brokers.discard(target_broker_id)
                surviving_brokers.discard(str(target_broker_id))
                if isinstance(target_broker_id, str) and target_broker_id.isdigit():
                    surviving_brokers.discard(int(target_broker_id))
                surviving_brokers_str = {str(b) for b in surviving_brokers}

                seen_partitions: set[tuple[str, int]] = set()

                for p in partitions:
                    if not isinstance(p, dict):
                        unverified.append("Invalid partition record in inventory.")
                        survivor_checks_passed = False
                        continue

                    topic = p.get("topic")
                    partition_idx = p.get("partition")
                    if not topic or partition_idx is None or isinstance(partition_idx, bool) or not isinstance(partition_idx, int):
                        unverified.append("Partition record missing or invalid topic or partition index.")
                        survivor_checks_passed = False
                        continue

                    pkey = (str(topic), partition_idx)
                    if pkey in seen_partitions:
                        unverified.append(f"Duplicate partition entry {pkey} in inventory.")
                        survivor_checks_passed = False
                        continue
                    seen_partitions.add(pkey)

                    p_desc = f"{topic}-{partition_idx}"
                    replicas = p.get("replicas")
                    isr = p.get("isr")
                    offline = p.get("offline")

                    if not isinstance(replicas, list) or not isinstance(isr, list):
                        unverified.append(f"Partition {p_desc} is missing typed replicas or isr list.")
                        survivor_checks_passed = False
                        continue

                    # target_broker_id must be in replicas
                    if not any(str(r) == str(target_broker_id) for r in replicas):
                        unverified.append(f"Partition {p_desc} does not include target broker {target_broker_id} in replicas ({replicas}).")
                        survivor_checks_passed = False
                        continue

                    # ISR members must be a subset of replicas
                    replicas_str = {str(r) for r in replicas}
                    isr_str = {str(i) for i in isr}
                    if not isr_str.issubset(replicas_str):
                        unverified.append(
                            f"Partition {p_desc} inventory inconsistent: ISR member(s) {sorted(isr_str - replicas_str)} not in replicas ({replicas})."
                        )
                        survivor_checks_passed = False
                        continue

                    if offline is None or not isinstance(offline, bool):
                        unverified.append(f"Partition {p_desc} is missing explicit boolean 'offline' field.")
                        survivor_checks_passed = False
                        continue
                    if offline is True:
                        failed.append(f"Partition {p_desc} on target broker is offline.")
                        survivor_checks_passed = False
                        continue

                    if len(replicas) < 2:
                        failed.append(f"Partition {p_desc} has replication_factor < 2 ({replicas}); PVC deletion causes permanent data loss.")
                        survivor_checks_passed = False
                        continue

                    surviving_isr = [
                        b for b in isr_str
                        if b in surviving_brokers_str and b in replicas_str and b != str(target_broker_id)
                    ]
                    if not surviving_isr:
                        failed.append(
                            f"Partition {p_desc} has no surviving in-sync replica on healthy surviving brokers (replicas={replicas}, isr={isr}, healthy_surviving_brokers={list(surviving_brokers)})."
                        )
                        survivor_checks_passed = False
                        continue

            if not found_target_broker_inventory:
                unverified.append(f"Partition inventory for target broker {target_broker_id} is missing.")
            elif survivor_checks_passed and urp_zero:
                verified.append("All partition replicas hosted on target broker have in-sync copies on remaining healthy brokers (URP == 0 and min_replication_factor >= 2).")
                verified.append("Zero partitions on the target broker are without a surviving in-sync replica elsewhere (zero single-replica or offline partitions).")

    # 3. Decommissioned check
    # Strict collector binding: ksre:collector/inspect-broker-health
    # Strict target broker binding: pod or broker observation MUST declare explicit broker_id == target.broker_id
    # AND explicit kafka_cluster == target.kafka_cluster! No name-suffix inference!
    if not confirmed_pvc_binding or target_broker_id is None:
        unverified.append("Broker decommissioned or replaced check unverified (unresolved PVC-to-broker binding).")
    else:
        decom_values: set[bool] = set()
        for f in facts:
            col = f.get("evidence_ref", {}).get("collector_id")
            if col != "ksre:collector/inspect-broker-health":
                continue

            f_t = f.get("target") if isinstance(f.get("target"), dict) else {}
            f_facts = f.get("facts") if isinstance(f.get("facts"), dict) else {}
            f_payload = f.get("payload") if isinstance(f.get("payload"), dict) else {}

            # Check internal consistency for broker_id
            bid_locs = []
            for src in (f, f_t, f_facts, f_payload):
                for k in ("broker_id", "target_broker_id"):
                    if k in src and src[k] is not None:
                        bid_locs.append(src[k])
            distinct_bids = {str(b).strip() for b in bid_locs}
            if len(distinct_bids) > 1:
                # Internally contradictory broker_id
                continue
            f_bid = next(iter(distinct_bids)) if distinct_bids else None

            # Check internal consistency for kafka_cluster
            kc_locs = []
            for src in (f, f_t, f_facts, f_payload):
                for k in ("kafka_cluster", "cluster_name"):
                    if k in src and src[k] is not None:
                        kc_locs.append(src[k])
            distinct_kcs = {str(k).strip() for k in kc_locs}
            if len(distinct_kcs) > 1:
                # Internally contradictory kafka_cluster
                continue
            f_kc = next(iter(distinct_kcs)) if distinct_kcs else None

            # Must have explicit broker_id and kafka_cluster matching target
            if f_bid is None or f_kc is None:
                continue

            if str(f_kc).strip() != str(target.kafka_cluster).strip():
                continue

            if str(f_bid).strip() != str(target_broker_id).strip():
                continue

            if "decommissioned" in f and isinstance(f["decommissioned"], bool):
                decom_values.add(f["decommissioned"])

        if len(decom_values) > 1:
            unverified.append(f"Contradictory observations for broker decommissioned status: {sorted(decom_values)}")
        elif True in decom_values:
            verified.append("Target broker has been decommissioned or replaced in Strimzi KafkaNodePool specification.")
        elif False in decom_values:
            failed.append("Target broker has not been decommissioned or replaced in Strimzi KafkaNodePool specification.")
        else:
            unverified.append(f"Broker decommissioned or replaced check unverified for target broker {target_broker_id} (missing broker decommissioning telemetry).")


def _eval_patch_gitops_managed_cr(
    facts: list[dict[str, Any]],
    target: ActionTarget,
    ownership: Any,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> str:
    """Evaluate the GitOps-managed CR preconditions.

    Returns the failure basis of an ownership prohibition recorded from this evaluation (R3 from a supplied
    ownership decision or from fresh telemetry), or "" when this evaluation did not record one. The basis is
    structured so the caller does not have to recognize the prohibition by its message."""
    is_gitops = False
    if ownership is not None:
        if getattr(ownership, "safe_change_target", None) == "ksre:resource/gitops-kafka-repo":
            is_gitops = True
        if "ksre:ownership-invariant/R3" in (getattr(ownership, "invariants_violated", []) or []):
            is_gitops = True
        if isinstance(ownership, dict):
            if ownership.get("safe_change_target") == "ksre:resource/gitops-kafka-repo":
                is_gitops = True
            if "ksre:ownership-invariant/R3" in (ownership.get("invariants_violated") or []):
                is_gitops = True

    # R3 is observed only from GitOps evidence of this exact target, from the collector authorized to
    # report it. The caller's API group is kept. When the caller does not state one, the target is the
    # registered Strimzi Kafka group, not every custom resource of the same name. A fresh observation of
    # another Kafka custom resource, in another group or under another name, is not a determination, and
    # neither is the same flag from any other collector.
    target_group = target.api_group.strip() or _STRIMZI_KAFKA_GROUP
    for f in facts:
        if f.get("gitops_managed") is not True and f.get("argo_synced") is not True:
            continue
        ref = f.get("evidence_ref")
        if not isinstance(ref, dict) or ref.get("collector_id") != _GITOPS_COLLECTOR:
            continue
        if identity.target_matches(
            f.get("target"), target.cluster, target.namespace, target.kind, target.name, target_group
        ):
            is_gitops = True

    ownership_basis = ""
    if is_gitops:
        failed.append(
            "Live mutation prohibited under ownership invariant R3; resource is GitOps-managed and must redirect to Git repository commit."
        )
        # R3 is a hard ownership prohibition. Telemetry carries no verified redirect, so the basis is the
        # ownership invariant (block), not an observed precondition that a proposal could repair.
        ownership_basis = BASIS_OWNERSHIP_INVARIANT
    else:
        unverified.append("Live mutation ownership check unverified.")

    lossless_scope = False
    for f in facts:
        if f.get("lossless_rollback_verified") is True or f.get("patch_scope") == "lossless_operational_annotation":
            lossless_scope = True
    if lossless_scope:
        verified.append("Scope of patch is strictly restricted to lossless, reversible non-structural fields with explicit rollback plan.")
    else:
        unverified.append("Scope of patch check unverified.")

    git_staged = False
    for f in facts:
        if f.get("git_staged") is True or f.get("git_commit_staged") is True:
            git_staged = True
    if git_staged:
        verified.append("Desired changes are staged concurrently in Git repository for reconciliation alignment.")
    else:
        unverified.append("Staging in Git repository check unverified.")
    return ownership_basis


def _eval_reset_consumer_offsets(
    facts: list[dict[str, Any]],
    target: ActionTarget,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    cg_states: set[str] = set()
    for f in facts:
        if "consumer_group_state" in f and isinstance(f["consumer_group_state"], str):
            cg_states.add(f["consumer_group_state"])

    if len(cg_states) > 1:
        unverified.append(f"Contradictory observations for consumer group state: {sorted(cg_states)}")
    elif cg_states.issubset({"Empty", "Dead"}) and len(cg_states) == 1:
        st = next(iter(cg_states))
        verified.append(f"Target consumer group state is verified as {st} (no active consumer instances running).")
    elif cg_states:
        failed.append(f"Target consumer group state is {sorted(cg_states)}; offsets cannot be reset on active group.")
    else:
        unverified.append("Target consumer group state Empty or Dead check unverified.")

    unverified.append("Target offsets and timestamp bounds exported and verified check unverified.")
    unverified.append("Downstream application team approval check unverified.")


def _eval_enable_unclean_leader_election(
    facts: list[dict[str, Any]],
    target: ActionTarget,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    unverified.append("Cluster availability takes precedence over strict zero data loss per explicit incident commander sign-off unverified.")
    unverified.append("Partition leader is unavailable and no in-sync replicas remain unverified.")
    unverified.append("Offline data divergence risk acknowledged unverified.")

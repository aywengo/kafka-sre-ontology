"""Deterministic control-loop ownership resolver for Kafka SRE resources.

Determines the reconciling controller, checks mutation invariants, detects stale
or conflicting evidence, and identifies safe GitOps mutation paths.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Target:
    cluster: str
    namespace: str
    kind: str
    name: str
    action: str = ""
    api_group: str = ""
    verb: str = ""


@dataclass(frozen=True)
class ResolutionResult:
    status: str  # "resolved" | "ownership_unresolved"
    ownership_status: str = "ownership_unresolved"  # "resolved" | "ownership_unresolved"
    action_verdict: str = "unassessed"  # "prohibited" | "unassessed"
    grants_write_authority: bool = False  # Invariant: read-only records NEVER grant write authority
    canonical_mutation_path: str | None = None
    safe_change_target: str | None = None
    immediate_redirect: str | None = None
    ultimate_desired_state_owner: str | None = None
    blocked: bool = False
    invariants_violated: list[str] = field(default_factory=list)
    prohibited_actions: list[str] = field(default_factory=list)
    prohibited_live_action: dict[str, str] | None = None
    missing_evidence: list[str] = field(default_factory=list)
    reason: str | None = None
    explanation: str = ""


def parse_datetime(dt_val: str | datetime) -> datetime:
    if isinstance(dt_val, datetime):
        return dt_val if dt_val.tzinfo else dt_val.replace(tzinfo=timezone.utc)
    dt_str = dt_val.strip()
    if dt_str.endswith("Z"):
        dt_str = dt_str[:-1] + "+00:00"
    return datetime.fromisoformat(dt_str).astimezone(timezone.utc)


from . import identity, schemas
from .identity import target_matches


def load_collector_catalog() -> dict[str, set[str]]:
    import yaml

    try:
        op_dir = schemas.operational_dir()
        cat_file = op_dir / "collectors.yaml"
        if cat_file.is_file():
            with open(cat_file, encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if isinstance(data, dict):
                    return {c["id"]: set(c.get("emits_telemetry_types", [])) for c in data.get("collectors", [])}
    except Exception:
        pass
    return {}


def load_ownership_doc() -> dict[str, Any] | None:
    import yaml

    try:
        op_dir = schemas.operational_dir()
        own_file = op_dir / "ownership.yaml"
        if own_file.is_file():
            with open(own_file, encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if isinstance(data, dict):
                    return data
    except Exception:
        pass
    return None


# kubectl rollout status and rollout history only read the workload. restart, and any other
# rollout subcommand, mutates it. The catalog records the mutating form as the bare verb rollout.
_ROLLOUT_READ_SUBCOMMANDS = frozenset({"status", "history"})
_R5 = "ksre:ownership-invariant/R5"
_PARENT_REDIRECT = {
    "kafka": "ksre:resource/strimzi-kafka-cr",
    "kafkacluster": "ksre:resource/strimzi-kafka-cr",
    "kafkanodepool": "ksre:resource/strimzi-nodepool-cr",
}


_CLI = frozenset({"kubectl", "k8s", "oc"})


def _namespace_option(token: str) -> str:
    """How a token states the namespace: 'inline' carries the value, 'bare' takes the next token, '' is not one."""
    if token in ("-n", "--namespace"):
        return "bare"
    if token.startswith("--namespace=") or token.startswith("-n="):
        return "inline"
    return ""


def _rollout_subcommand(tokens: list[str]) -> str | None:
    """The subcommand after `rollout`, skipping a namespace option.

    None when no subcommand is stated, or when some other option makes the subcommand ambiguous. An
    ambiguous action stays the bare verb `rollout`, which is the mutation."""
    i = 0
    while i < len(tokens):
        token = tokens[i]
        form = _namespace_option(token)
        if form == "inline":
            i += 1
            continue
        if form == "bare":
            if i + 1 >= len(tokens) or tokens[i + 1].startswith("-"):
                return None
            i += 2
            continue
        if token.startswith("-"):
            return None
        return token
    return None


def _verb_from_action(action: str) -> str:
    """The verb an action string states. A rollout subcommand is kept; a namespace option is not that subcommand."""
    parts = action.strip().lower().split()
    if not parts:
        return ""
    if len(parts) >= 2 and parts[0] in _CLI:
        if parts[1] == "rollout":
            sub = _rollout_subcommand(parts[2:])
            return f"rollout {sub}" if sub else "rollout"
        return parts[1]
    if ":" in action:
        return action.split(":", 1)[1].strip().lower()
    if len(parts) == 1:
        return parts[0]
    if parts[0] == "rollout":
        sub = _rollout_subcommand(parts[1:])
        return f"rollout {sub}" if sub else "rollout"
    return ""


def _normalized_verb(target: Target) -> str:
    """The verb of an operation, keeping a rollout subcommand when one was given.

    `verb` may already be `rollout status`, `rollout history` or `rollout restart`. When only an action
    string is given, `kubectl rollout status statefulset` keeps the subcommand instead of the bare verb.
    A namespace option between `rollout` and the subcommand (`kubectl rollout -n kafka status`) is not
    the subcommand. A bare `verb` of `rollout` does not discard a `status` or `history` subcommand the
    action states. An action that does not state a subcommand, or that states one only after some other
    option, stays the bare verb."""
    raw = " ".join(target.verb.strip().lower().split()) if isinstance(target.verb, str) and target.verb.strip() else ""
    action_verb = _verb_from_action(target.action) if isinstance(target.action, str) and target.action.strip() else ""
    if not raw:
        return action_verb
    # The bare verb discards the action. When the action is the same rollout and states the subcommand, keep it.
    if raw == "rollout" and action_verb.startswith("rollout "):
        return action_verb
    return raw


def _verb_matches(given: str, prohibited: str) -> bool:
    """Whether a requested verb is the prohibited one.

    The bare verb `rollout` is the mutating form. `rollout restart` is that same mutation. `rollout status`
    and `rollout history` are reads and do not match it. Any other rollout subcommand is mutating."""
    if not given or not prohibited:
        return False
    if given == prohibited:
        return True
    if prohibited != "rollout" or not given.startswith("rollout "):
        return False
    return given.split(" ", 1)[1] not in _ROLLOUT_READ_SUBCOMMANDS


def _catalog_group(resources: Any, resource_id: str) -> str | None:
    """The API group registered for one resource id, or None when the catalog has no such resource."""
    if not isinstance(resources, list):
        return None
    for resource in resources:
        if isinstance(resource, dict) and resource.get("id") == resource_id:
            group = resource.get("group")
            return group if isinstance(group, str) else ""
    return None


def _specific_redirect(
    inv: dict[str, Any],
    parent_kind: str | None,
    parent_group: str | None,
    resources: Any,
) -> str | None:
    """The redirect of one violated invariant.

    R5's catalog names a KafkaNodePool. A StrimziPodSet may instead be owned by a Kafka resource, and
    that is the resource the change belongs on. With no observed parent the specific redirect is withheld.
    Both registered destinations belong to kafka.strimzi.io. When the observed parent states an API group
    that conflicts with the group registered for that destination, the prohibition stands and the specific
    redirect is withheld. A parent group that was not stated stays compatible. Every other invariant keeps
    the redirect written in the catalog."""
    catalog = inv.get("redirect_target")
    catalog = catalog if isinstance(catalog, str) and catalog else None
    if inv.get("id") != _R5:
        return catalog
    kind = parent_kind.strip().casefold() if isinstance(parent_kind, str) else ""
    if not kind:
        return None
    dest = _PARENT_REDIRECT.get(kind)
    if not dest:
        return None
    stated = parent_group.strip() if isinstance(parent_group, str) else ""
    if not stated:
        return dest
    registered = _catalog_group(resources, dest)
    # The group is carried through the catalog when the destination is registered. A stated group that
    # cannot be checked against that registration does not name the Strimzi resource.
    if registered is None or not _groups_compatible(kind, registered, stated):
        return None
    return dest


def _reconciled_parent_group(child_group: str | None, parent_facts: list[dict[str, Any]]) -> str | None:
    """The parent API group from the child reference and the matched parent observations.

    A group the reference omits is taken from a matched parent fact that states one. When those
    statements disagree, the result is one that is not the registered destination, so the specific
    redirect is withheld. When the group is absent on the reference and on every matched parent fact,
    the result stays empty and the kind-based redirect remains compatible."""
    stated: list[str] = []
    if isinstance(child_group, str) and child_group.strip():
        stated.append(child_group.strip())
    for fact in parent_facts:
        target = fact.get("target") if isinstance(fact, dict) else None
        if not isinstance(target, dict):
            continue
        group = target.get("api_group")
        if isinstance(group, str) and group.strip():
            stated.append(group.strip())
    folded = {group.lower() for group in stated}
    if not folded:
        return None
    if len(folded) == 1:
        return stated[0]
    registered = "kafka.strimzi.io"
    foreign = next((group for group in stated if group.lower() != registered), None)
    return foreign if foreign is not None else stated[0]


def is_operation_prohibited(target: Target, invariant: dict[str, Any]) -> bool:
    # 1. Structured prohibited_operations matching
    prohibited_ops = invariant.get("prohibited_operations", [])
    verb = _normalized_verb(target)

    for pop in prohibited_ops:
        if isinstance(pop, dict):
            p_verb = pop.get("verb", "").strip().lower()
            p_kind = pop.get("resource_kind", "").strip().lower()
            p_group = pop.get("api_group", "").strip().lower()
            if _verb_matches(verb, p_verb):
                kind_match = (not p_kind) or (p_kind == target.kind.strip().lower())
                group_match = (not p_group) or (not target.api_group) or (p_group == target.api_group.strip().lower())
                if kind_match and group_match:
                    return True

    # 2. String matching for backward compatibility
    prohibited_actions = invariant.get("prohibited_actions", [])
    if target.action:
        act_norm = " ".join(target.action.strip().lower().split())
        for proh in prohibited_actions:
            proh_norm = " ".join(proh.strip().lower().split())
            if act_norm == proh_norm or act_norm.startswith(proh_norm):
                return True

    return False


@dataclass(frozen=True)
class OperationRule:
    """What the ownership invariants say about one live operation, from the model alone."""

    status: str  # "prohibited" | "permitted" | "unresolved" | "unregistered"
    resource: str | None = None  # the registered resource id (prohibited, permitted, unresolved)
    invariant: str | None = None  # the ownership invariant id (prohibited)
    on_violation: str | None = None
    redirect_target: str | None = None
    reason: str | None = None  # "missing_reconciler_evidence" | "conflicting_reconciliation" (unresolved)


_UNREGISTERED = OperationRule(status="unregistered")


def _groups_compatible(kind: str, model_group: str, given_group: str) -> bool:
    mg, gg = model_group.strip().lower(), given_group.strip().lower()
    if kind.casefold() in identity._CORE_KINDS:
        mg = "core" if mg in ("", "core") else mg
        gg = "core" if gg in ("", "core") else gg
    return not (mg and gg and mg != gg)


def operation_rule(
    ownership_doc: dict[str, Any] | None = None,
    *,
    verb: str,
    resource_kind: str,
    api_group: str = "",
    reconciling_controller: str | None = None,
    parent_kind: str | None = None,
    parent_api_group: str | None = None,
) -> OperationRule:
    """What the ownership invariants say about a live operation on a registered, operator-managed workload.

    A resource matches when its kind equals resource_kind (case-insensitive) and the API groups are compatible
    (the rule of identity.target_matches). When no resource of that kind has a compatible group, a resource of the
    kind still matches if one of its invariants prohibits the verb with the group ignored (a wrong group never hides
    a prohibition); a verb that nothing prohibits stays "unregistered". No match is "unregistered".

    reconciling_controller is the reconciler that fresh ownership evidence observes for the workload. After the
    match, the status is "unresolved" (the invariants are not consulted) when the resource has
    requires_reconciler_evidence and no reconciler is given (reason "missing_reconciler_evidence"), when the
    given reconciler differs from the reconciled_by of a resource that declares one (reason
    "conflicting_reconciliation", as resolve_ownership does), or when the value is neither a string nor None
    (reason "missing_reconciler_evidence").

    Otherwise the first invariant, in document order, that prohibits the verb gives "prohibited". "permitted"
    means only that no ownership invariant prohibits the operation; it is not a decision that the call may run.
    When several resources match, "prohibited" wins, then "unresolved". Any input that is not understood is
    "unregistered"; it never raises.

    verb may name a rollout subcommand (`rollout status`, `rollout history`, `rollout restart`). status and
    history are reads. The bare verb rollout and rollout restart are the mutation R4 and R5 prohibit.

    parent_kind is the kind of the owning custom resource when the caller has observed one (`Kafka`,
    `KafkaCluster` or `KafkaNodePool`). R5's redirect follows that kind. parent_api_group is that parent's
    API group when the caller has observed one. It is compared with the group registered for the redirect
    destination. A stated group that conflicts withholds the specific redirect; a group that was not stated
    stays compatible. With no parent evidence the specific redirect is withheld (redirect_target is None)
    rather than naming a node pool that may not exist.
    """
    try:
        if not all(isinstance(v, str) for v in (verb, resource_kind, api_group)) or not verb.strip():
            return _UNREGISTERED
        doc = load_ownership_doc() if ownership_doc is None else ownership_doc
        if not isinstance(doc, dict):
            return _UNREGISTERED
        by_kind = [
            r
            for r in doc.get("resources", [])
            if isinstance(r, dict)
            and isinstance(r.get("kind"), str)
            and isinstance(r.get("id"), str)
            and r["kind"].casefold() == resource_kind.casefold()
        ]
        invariants = [inv for inv in doc.get("invariants", []) if isinstance(inv, dict)]
        probe = Target(cluster="", namespace="", kind=resource_kind, name="", api_group=api_group, verb=verb)
        matching = [
            r for r in by_kind if _groups_compatible(resource_kind, r.get("group") if isinstance(r.get("group"), str) else "", api_group)
        ]
        if not matching:
            # No resource of the kind has a compatible group. A wrong group never hides a prohibition: a resource of
            # the kind is still matched when one of its invariants prohibits the verb with the group ignored. A verb
            # that nothing prohibits stays unregistered, so a wrong group can only lead to a block or a hold.
            probe = replace(probe, api_group="")
            matching = [
                r
                for r in by_kind
                if any(inv.get("target_resource") == r["id"] and is_operation_prohibited(probe, inv) for inv in invariants)
            ]
        if not matching:
            return _UNREGISTERED
        unresolved: OperationRule | None = None
        permitted: OperationRule | None = None
        for resource in matching:
            reason = _reconciliation_problem(resource, reconciling_controller)
            if reason is not None:
                unresolved = unresolved or OperationRule(status="unresolved", resource=resource["id"], reason=reason)
                continue
            permitted = permitted or OperationRule(status="permitted", resource=resource["id"])
            for inv in invariants:
                if inv.get("target_resource") == resource["id"] and is_operation_prohibited(probe, inv):
                    return OperationRule(
                        status="prohibited",
                        resource=resource["id"],
                        invariant=inv.get("id"),
                        on_violation=inv.get("on_violation"),
                        redirect_target=_specific_redirect(
                            inv, parent_kind, parent_api_group, doc.get("resources")
                        ),
                    )
        return unresolved or permitted or _UNREGISTERED
    except Exception:  # noqa: BLE001 - never raise on odd input
        return _UNREGISTERED


def _reconciliation_problem(resource: dict[str, Any], reconciling_controller: Any) -> str | None:
    """The reason a resource is not established for a workload, given the reconciler that evidence observes."""
    if reconciling_controller is not None and not isinstance(reconciling_controller, str):
        return "missing_reconciler_evidence"
    observed = reconciling_controller.strip() if isinstance(reconciling_controller, str) else ""
    if not observed:
        return "missing_reconciler_evidence" if resource.get("requires_reconciler_evidence") is True else None
    expected = resource.get("reconciled_by")
    expected = expected.strip() if isinstance(expected, str) else ""
    if expected and observed != expected:
        return "conflicting_reconciliation"
    return None


def _obs(fact: dict[str, Any]) -> dict[str, Any]:
    """The ownership_observation of a fact when it is an object, else an empty one (never raises)."""
    value = fact.get("ownership_observation") if isinstance(fact, dict) else None
    return value if isinstance(value, dict) else {}


def _obs_strings(facts: list[dict[str, Any]], key: str, *, nonblank: bool = False) -> list[str]:
    """The string values of one ownership_observation field over facts; a value that is not a string is skipped
    (it is reported as malformed evidence by _malformed_observation)."""
    values = [_obs(f).get(key) for f in facts]
    return [v for v in values if isinstance(v, str) and (v.strip() if nonblank else True)]


_STRING_FIELDS = ("reconciling_controller", "owned_live_resource", "git_source", "gitops_application", "sync_state", "kafka_cluster")


def _malformed_observation(fact: dict[str, Any]) -> bool:
    """Whether the evidence of a fact is present but not well-formed: an applies_when that is not an object, an
    ownership_observation that is not an object, a parent_reference that identity.parent_malformed rejects, or a
    string field that is not a string."""
    if not isinstance(fact, dict):
        return False
    if fact.get("applies_when") is not None and not isinstance(fact["applies_when"], dict):
        return True
    raw = fact.get("ownership_observation")
    if raw is None:
        return False
    if not isinstance(raw, dict):
        return True
    if raw.get("parent_reference") is not None and identity.parent_malformed(raw["parent_reference"]):
        return True
    return any(raw.get(k) is not None and not isinstance(raw[k], str) for k in _STRING_FIELDS)


def resolve_ownership(
    ownership_doc: dict[str, Any] | None = None,
    target: Target | dict[str, Any] | None = None,
    facts: list[dict[str, Any]] | None = None,
    now: str | datetime | None = None,
    collectors_doc: dict[str, Any] | None = None,
) -> ResolutionResult:
    """Resolve resource ownership against conditional facts and invariants. Never raises.

    Malformed ownership evidence of the target's facts (an ownership_observation that is not an object, a
    parent_reference that is not well-formed, a string field that is not a string) is not read: the invariants are
    still evaluated, so a prohibited operation returns its prohibition and redirect, and an operation that nothing
    prohibits is ownership_unresolved with the reason malformed_cluster_identity. An entry of facts that is not an
    object is not a fact and is dropped."""
    try:
        return _resolve_ownership(ownership_doc, target, facts, now, collectors_doc)
    except Exception:  # noqa: BLE001
        # A backstop, not the handling path: malformed evidence is handled above. Anything unexpected fails closed.
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="evidence_unreadable",
            missing_evidence=["ksre:collector/inspect-resource-ownership"],
            explanation="The request or the ownership evidence could not be read, so ownership is not resolved.",
        )


def _resolve_ownership(
    ownership_doc: dict[str, Any] | None,
    target: Target | dict[str, Any] | None,
    facts: list[dict[str, Any]] | None,
    now: str | datetime | None,
    collectors_doc: dict[str, Any] | None,
) -> ResolutionResult:
    if ownership_doc is None:
        ownership_doc = load_ownership_doc()
    if ownership_doc is None:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="missing_ownership_doc",
            missing_evidence=[],
            explanation="Operational ownership model document is missing or could not be loaded.",
        )

    if facts is None:
        facts = []
    facts = [f for f in facts if isinstance(f, dict)]

    if now is None:
        eval_time = datetime.now(timezone.utc)
    else:
        eval_time = parse_datetime(now)

    if isinstance(target, dict):
        target = Target(
            cluster=target.get("cluster", ""),
            namespace=target.get("namespace", ""),
            kind=target.get("kind", ""),
            name=target.get("name", ""),
            action=target.get("action", ""),
            api_group=target.get("api_group", ""),
            verb=target.get("verb", ""),
        )
    elif target is None:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="missing_target",
            missing_evidence=[],
            explanation="No target resource specified for ownership resolution.",
        )

    # Index resources by ID and kind
    resources_by_id = {r["id"]: r for r in ownership_doc.get("resources", [])}
    invariants_by_target: dict[str, list[dict[str, Any]]] = {}
    for inv in ownership_doc.get("invariants", []):
        invariants_by_target.setdefault(inv["target_resource"], []).append(inv)

    # Collector telemetry dictionary
    if collectors_doc:
        collector_telemetry = {
            c["id"]: set(c.get("emits_telemetry_types", [])) for c in collectors_doc.get("collectors", [])
        }
    else:
        collector_telemetry = load_collector_catalog()

    if not collector_telemetry:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="missing_collector_catalog",
            missing_evidence=[],
            explanation="Operational collectors catalog is missing or empty; cannot verify evidence telemetry binding.",
        )

    def check_fact_validity(fact: dict[str, Any], required_role: str) -> tuple[bool, str, list[str], str]:
        # Freshness
        try:
            obs_time = parse_datetime(fact["observed_at"])
            age = (eval_time - obs_time).total_seconds()
            max_age = fact.get("max_age_seconds", 300)
            if age < 0 or age > max_age:
                col_id = fact.get("evidence_ref", {}).get("collector_id", "ksre:collector/unknown")
                return False, "evidence_stale", [col_id], f"Evidence from {col_id!r} is stale."
        except Exception:
            col_id = fact.get("evidence_ref", {}).get("collector_id", "ksre:collector/unknown")
            return False, "evidence_stale", [col_id], "Malformed observed_at timestamp."

        # Collector telemetry binding for the required observation role
        col_id = fact.get("evidence_ref", {}).get("collector_id")
        if not col_id or col_id not in collector_telemetry:
            return (
                False,
                "unknown_collector",
                [col_id or "ksre:collector/unknown"],
                f"Collector {col_id!r} is not registered in the collectors catalog.",
            )

        emitted = collector_telemetry.get(col_id, set())
        if required_role == "controller_ownership":
            if "ksre:telemetry/owner-reference" not in emitted and "ksre:telemetry/controller-reconciler" not in emitted:
                return (
                    False,
                    "invalid_collector_telemetry",
                    ["ksre:collector/inspect-resource-ownership"],
                    f"Collector {col_id!r} does not declare controller ownership telemetry.",
                )
        elif required_role == "gitops_binding":
            if "ksre:telemetry/gitops-source-binding" not in emitted and "ksre:telemetry/argocd-sync-status" not in emitted:
                return (
                    False,
                    "invalid_collector_telemetry",
                    ["ksre:collector/inspect-argocd-sync-drift"],
                    f"Collector {col_id!r} does not declare GitOps telemetry.",
                )

        # Sync state: ONLY read observed state from ownership_observation.sync_state
        obs = _obs(fact)
        applies_when = fact.get("applies_when") if isinstance(fact.get("applies_when"), dict) else {}
        observed_sync = obs.get("sync_state")

        if required_role == "gitops_binding":
            if not observed_sync or observed_sync != "Synced":
                return (
                    False,
                    "gitops_out_of_sync",
                    ["ksre:collector/inspect-argocd-sync-drift"],
                    f"Observed sync_state {observed_sync!r} is absent or not 'Synced' for GitOps binding.",
                )

        # If this observation asserts GitOps or requires Synced condition:
        expected_sync = applies_when.get("sync_state")
        if expected_sync is not None:
            if not observed_sync or observed_sync != expected_sync:
                return (
                    False,
                    "gitops_out_of_sync",
                    ["ksre:collector/inspect-argocd-sync-drift"],
                    f"Observed sync_state {observed_sync!r} does not satisfy condition {expected_sync!r}.",
                )

        if observed_sync in ("OutOfSync", "Unknown"):
            return (
                False,
                "gitops_out_of_sync",
                ["ksre:collector/inspect-argocd-sync-drift"],
                f"Observed sync_state is {observed_sync}.",
            )

        return True, "", [], ""

    # Match target identity (shared with the Kafka cluster identity resolver)
    target_facts = [
        f for f in facts if target_matches(f.get("target", {}), target.cluster, target.namespace, target.kind, target.name, target.api_group)
    ]
    if not target_facts:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="no_evidence_for_target",
            missing_evidence=["ksre:collector/inspect-resource-ownership"],
            explanation="No fresh conditional fact evidence found matching the target resource.",
        )

    # 1. Identify Target Resource in Model & Determine Role
    malformed_evidence = any(_malformed_observation(f) for f in target_facts)
    observed_resource_ids = set(_obs_strings(target_facts, "owned_live_resource"))
    # A registered resource is the matched resource only when it is of the target's kind and its API group is
    # compatible with every group that the target and its matched facts state. The one exception: when no resource of
    # the kind has a compatible group, a resource of the kind is still matched if one of its invariants prohibits the
    # operation with the groups ignored, so a wrong group never hides a prohibition. A verb that nothing prohibits is
    # never matched this way, so a wrong group can lead to a block or a hold, never to a permit.
    fact_groups = [(f.get("target") or {}).get("api_group", "") for f in target_facts]
    fact_groups = [g for g in fact_groups if isinstance(g, str)]
    stated_groups = ([target.api_group] if isinstance(target.api_group, str) else []) + fact_groups
    group_free_target = replace(target, api_group="")

    def kind_matches(r: dict[str, Any]) -> bool:
        return isinstance(r.get("kind"), str) and r["kind"].casefold() == target.kind.casefold()

    def fits_target(r: dict[str, Any]) -> bool:
        group = r.get("group") if isinstance(r.get("group"), str) else ""
        return kind_matches(r) and all(_groups_compatible(target.kind, group, g) for g in stated_groups)

    def prohibited_without_group(r: dict[str, Any]) -> bool:
        return kind_matches(r) and any(
            is_operation_prohibited(group_free_target, inv) for inv in invariants_by_target.get(r.get("id"), [])
        )

    def prohibits(r: dict[str, Any], tgt: Target) -> bool:
        return any(is_operation_prohibited(tgt, inv) for inv in invariants_by_target.get(r.get("id"), []))

    resources = ownership_doc.get("resources", [])
    matched_resource = None
    named_mismatch = False
    named = [resources_by_id[i] for i in sorted(map(str, observed_resource_ids)) if i in resources_by_id]
    if named:
        compatible = [r for r in named if fits_target(r)] or [r for r in named if prohibited_without_group(r)]
        if compatible:
            matched_resource = compatible[0]
        else:
            # No named resource fits (another kind, or another group with nothing prohibited). The kind-based
            # candidates below are still consulted, but only for a resource that prohibits the verb: a named
            # resource of another kind never hides a prohibition and never gives a permit.
            named_mismatch = True
    if not matched_resource:
        candidates = [r for r in resources if fits_target(r)]
        if named_mismatch:
            candidates = [r for r in candidates if prohibits(r, target)]
        if len(candidates) == 1:
            matched_resource = candidates[0]
        elif candidates:
            # Several resources of the kind fit: the first in document order that prohibits the verb, as
            # operation_rule does. When none prohibits, nothing is matched.
            matched_resource = next((r for r in candidates if prohibits(r, target)), None)
        else:
            # The wrong-group path. When several resources of the kind prohibit the verb the first in document
            # order is taken, as operation_rule does: the choice is deterministic and the same in both functions.
            wrong_group = [r for r in resources if prohibited_without_group(r)]
            matched_resource = wrong_group[0] if wrong_group else None
    if not matched_resource and named_mismatch:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="resource_kind_mismatch",
            missing_evidence=["ksre:collector/inspect-resource-ownership"],
            explanation=(
                f"Evidence names {named[0]['id']} for {target.kind}/{target.name}, "
                f"which is not a resource of that kind and API group."
            ),
        )

    # The operation's API group is ignored for the match, and for the invariants below, only on this path.
    ignore_operation_group = matched_resource is not None and not fits_target(matched_resource)

    if not matched_resource:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="unregistered_resource",
            missing_evidence=[],
            explanation=f"Resource {target.kind}/{target.name} is not registered in the operational ownership model.",
        )

    target_tier = matched_resource.get("tier", "")
    is_operator_cr = target_tier == "ksre:tier/operator-cr"
    observed_parent_kind: str | None = None
    observed_parent_group: str | None = None
    target_role = "gitops_binding" if is_operator_cr else "controller_ownership"

    for tf in target_facts:
        valid, r_reason, r_missing, r_expl = check_fact_validity(tf, target_role)
        if not valid:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                reason=r_reason,
                missing_evidence=r_missing,
                explanation=r_expl,
            )

    observed_reconcilers = set(_obs_strings(target_facts, "reconciling_controller"))
    if len(observed_reconcilers) > 1 or len(observed_resource_ids) > 1:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="conflicting_reconciliation",
            missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
            explanation="Conflicting reconciling controllers or resource IDs observed for target.",
        )

    if matched_resource.get("reconciled_by") and observed_reconcilers:
        actual_reconciler = next(iter(observed_reconcilers))
        if isinstance(actual_reconciler, str):
            actual_reconciler = actual_reconciler.strip()
        expected_reconciler = matched_resource["reconciled_by"]
        if isinstance(expected_reconciler, str):
            expected_reconciler = expected_reconciler.strip()
        if actual_reconciler != expected_reconciler:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                reason="conflicting_reconciliation",
                missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                explanation=f"Observed reconciling controller {actual_reconciler!r} conflicts with expected {matched_resource['reconciled_by']!r}.",
            )

    # A kind that the operator manages only in some cases (requires_reconciler_evidence) is matched only when fresh
    # evidence observes its reconciling controller. Without that observation the workload may belong to someone else.
    if matched_resource.get("requires_reconciler_evidence") is True and not observed_reconcilers:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="missing_reconciler_evidence",
            missing_evidence=["ksre:collector/inspect-resource-ownership"],
            explanation=(
                f"No fresh evidence observes the reconciling controller of {target.kind}/{target.name}; "
                f"{matched_resource['id']} is matched only when it is reconciled by {matched_resource.get('reconciled_by')!r}."
            ),
        )

    # 2. Trace Deployment-Specific Chain Step-by-Step
    ultimate_desired_state_owner: str | None = None
    gitops_app_id: str | None = None
    observed_git_source: str | None = None

    if malformed_evidence:
        # The chain is not traced from evidence that is not well-formed; the invariants below still apply.
        pass
    elif is_operator_cr:
        # Direct query on CR: must have git_source
        git_sources = _obs_strings(target_facts, "git_source", nonblank=True)
        if not git_sources:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                reason="missing_gitops_evidence",
                missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                explanation=f"GitOps desired state sync evidence is missing for {target.kind}/{target.name}.",
            )
        if len(set(git_sources)) > 1:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                reason="conflicting_git_source",
                missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                explanation=f"Conflicting Git sources observed for {target.kind}/{target.name}: {sorted(set(git_sources))}.",
            )
        observed_git_source = git_sources[0]
        apps = _obs_strings(target_facts, "gitops_application", nonblank=True)
        if not apps:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                canonical_mutation_path=None,
                safe_change_target=None,
                immediate_redirect=None,
                ultimate_desired_state_owner=None,
                reason="missing_gitops_application",
                missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                explanation=f"GitOps application binding is missing or empty for {target.kind}/{target.name}.",
            )
        if len(set(apps)) > 1 or len(apps) != len(target_facts):
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                canonical_mutation_path=None,
                safe_change_target=None,
                immediate_redirect=None,
                ultimate_desired_state_owner=None,
                reason="conflicting_gitops_application",
                missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                explanation=f"Conflicting GitOps applications observed for {target.kind}/{target.name}: {sorted(set(apps))}.",
            )
        gitops_app_id = apps[0]
        ultimate_desired_state_owner = observed_git_source
    else:
        # Child resource: requires fresh ownership observation with concrete parent_reference
        parents = [_obs(f)["parent_reference"] for f in target_facts if _obs(f).get("parent_reference")]
        if not parents:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                canonical_mutation_path=None,
                safe_change_target=None,
                immediate_redirect=None,
                ultimate_desired_state_owner=None,
                reason="missing_parent_reference",
                missing_evidence=["ksre:collector/inspect-resource-ownership"],
                explanation=f"No concrete parent_reference found on ownership observation for {target.kind}/{target.name}.",
            )

        def canonical_parent_key(pref: dict[str, Any]) -> tuple[str, str, str, str, str, str | None]:
            c = pref.get("cluster") or target.cluster
            ns = pref.get("namespace") or target.namespace
            g = (pref.get("api_group") or "").strip().lower()
            if pref.get("kind", "").casefold() in ("secret", "pod", "configmap", "persistentvolumeclaim"):
                if g in ("", "core"):
                    g = "core"
            k = pref.get("kind", "").strip().casefold()
            n = pref.get("name", "").strip()
            u = pref.get("uid")
            if u is not None:
                u = str(u).strip()
            return (c, ns, g, k, n, u)

        distinct_parents: dict[tuple[str, str, str, str, str, str | None], dict[str, Any]] = {}
        for p in parents:
            distinct_parents.setdefault(canonical_parent_key(p), p)

        if len(distinct_parents) > 1 or len(parents) != len(target_facts):
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                canonical_mutation_path=None,
                safe_change_target=None,
                immediate_redirect=None,
                ultimate_desired_state_owner=None,
                reason="conflicting_parent_references",
                missing_evidence=["ksre:collector/inspect-resource-ownership"],
                explanation=f"Conflicting parent references observed for {target.kind}/{target.name}.",
            )

        parent_ref = next(iter(distinct_parents.values()))
        if isinstance(parent_ref.get("kind"), str):
            observed_parent_kind = parent_ref["kind"]
        raw_parent_group = parent_ref.get("api_group")
        if isinstance(raw_parent_group, str):
            observed_parent_group = raw_parent_group
        p_cluster = parent_ref.get("cluster") or target.cluster
        p_namespace = parent_ref.get("namespace") or target.namespace
        p_group = parent_ref.get("api_group", "")
        p_kind = parent_ref["kind"]
        p_name = parent_ref["name"]

        # Find matching facts for concrete parent CR
        parent_facts = [
            f for f in facts if target_matches(f.get("target", {}), p_cluster, p_namespace, p_kind, p_name, p_group)
        ]
        if not parent_facts:
            return ResolutionResult(
                status="ownership_unresolved",
                ownership_status="ownership_unresolved",
                action_verdict="unassessed",
                grants_write_authority=False,
                reason="missing_parent_cr_evidence",
                missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                explanation=f"Missing evidence linking {target.kind}/{target.name} to concrete parent CR {p_kind}/{p_name}.",
            )
        # The child reference may omit the group. A group stated on a matched parent fact is then the
        # parent's group, and it selects the redirect. Absent everywhere stays compatible.
        observed_parent_group = _reconciled_parent_group(observed_parent_group, parent_facts)

        if any(_malformed_observation(pf) for pf in parent_facts):
            # The chain is not traced from evidence that is not well-formed; the invariants below still apply.
            malformed_evidence = True
        if not malformed_evidence:
            for pf in parent_facts:
                p_valid, p_reason, p_missing, p_expl = check_fact_validity(pf, "gitops_binding")
                if not p_valid:
                    return ResolutionResult(
                        status="ownership_unresolved",
                        ownership_status="ownership_unresolved",
                        action_verdict="unassessed",
                        grants_write_authority=False,
                        reason=p_reason,
                        missing_evidence=p_missing,
                        explanation=p_expl,
                    )

            p_git_sources = _obs_strings(parent_facts, "git_source", nonblank=True)
            if not p_git_sources:
                return ResolutionResult(
                    status="ownership_unresolved",
                    ownership_status="ownership_unresolved",
                    action_verdict="unassessed",
                    grants_write_authority=False,
                    reason="missing_gitops_evidence",
                    missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                    explanation=f"GitOps desired state sync evidence is missing for parent CR {p_kind}/{p_name}.",
                )
            if len(set(p_git_sources)) > 1:
                return ResolutionResult(
                    status="ownership_unresolved",
                    ownership_status="ownership_unresolved",
                    action_verdict="unassessed",
                    grants_write_authority=False,
                    reason="conflicting_git_source",
                    missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                    explanation=f"Conflicting Git sources observed for parent CR {p_kind}/{p_name}: {sorted(set(p_git_sources))}.",
                )
            observed_git_source = p_git_sources[0]
            apps = _obs_strings(parent_facts, "gitops_application", nonblank=True)
            if not apps:
                return ResolutionResult(
                    status="ownership_unresolved",
                    ownership_status="ownership_unresolved",
                    action_verdict="unassessed",
                    grants_write_authority=False,
                    canonical_mutation_path=None,
                    safe_change_target=None,
                    immediate_redirect=None,
                    ultimate_desired_state_owner=None,
                    reason="missing_gitops_application",
                    missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                    explanation=f"GitOps application binding is missing or empty for parent CR {p_kind}/{p_name}.",
                )
            if len(set(apps)) > 1 or len(apps) != len(parent_facts):
                return ResolutionResult(
                    status="ownership_unresolved",
                    ownership_status="ownership_unresolved",
                    action_verdict="unassessed",
                    grants_write_authority=False,
                    canonical_mutation_path=None,
                    safe_change_target=None,
                    immediate_redirect=None,
                    ultimate_desired_state_owner=None,
                    reason="conflicting_gitops_application",
                    missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                    explanation=f"Conflicting GitOps applications observed for parent CR {p_kind}/{p_name}: {sorted(set(apps))}.",
                )
            gitops_app_id = apps[0]
            ultimate_desired_state_owner = observed_git_source

    # 3. Invariants evaluation and verdict determination
    invariants = invariants_by_target.get(matched_resource["id"], [])
    violated_invariants = []
    prohibited_actions = []
    violated_inv = None
    blocked = False

    for inv in invariants:
        if is_operation_prohibited(group_free_target if ignore_operation_group else target, inv):
            blocked = True
            violated_invariants.append(inv["id"])
            prohibited_actions.extend(inv.get("prohibited_actions", []))
            if violated_inv is None:
                violated_inv = inv

    # Kafka cluster identity: evidence that points one object at two Kafka clusters is a conflict. It runs after the
    # existing evidence checks (each of their reasons keeps precedence) and after the invariants: a prohibition
    # stands whatever the identity says, so the conflict is reported only for an operation nothing prohibits.
    kafka_identity = identity.resolve_kafka_cluster(
        facts,
        cluster=target.cluster,
        namespace=target.namespace,
        kind=target.kind,
        name=target.name,
        api_group=target.api_group,
        now=eval_time,
    )
    if not blocked and (
        malformed_evidence
        or (
            kafka_identity.status == identity.UNRESOLVED
            and kafka_identity.reason in (identity.CONFLICTING_IDENTITY, identity.MALFORMED_IDENTITY)
        )
    ):
        conflicting = not malformed_evidence and kafka_identity.reason == identity.CONFLICTING_IDENTITY
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="conflicting_cluster_identity" if conflicting else "malformed_cluster_identity",
            missing_evidence=["ksre:collector/inspect-resource-ownership"],
            explanation=(
                f"Conflicting Kafka cluster identity observed for {target.kind}/{target.name}."
                if conflicting
                else f"Malformed Kafka cluster identity evidence observed for {target.kind}/{target.name}."
            ),
        )

    action_verdict = "prohibited" if blocked else "unassessed"
    prohibited_live_action = (
        {"invariant_id": violated_inv["id"], "on_violation": violated_inv.get("on_violation", "")}
        if violated_inv
        else None
    )
    immediate_redirect = (
        _specific_redirect(
            violated_inv, observed_parent_kind, observed_parent_group, ownership_doc.get("resources")
        )
        if violated_inv and violated_inv.get("redirect_target")
        else matched_resource.get("parent_resource")
    )

    anc = matched_resource
    while anc and anc.get("parent_resource") and anc["parent_resource"] in resources_by_id:
        anc = resources_by_id[anc["parent_resource"]]
    canonical_path = anc.get("canonical_mutation_path", "gitops_commit") if anc else "gitops_commit"
    catalog_target = anc["id"] if anc else "ksre:resource/gitops-kafka-repo"

    explanation = (
        f"Resource {target.kind}/{target.name} is reconciled by {matched_resource.get('reconciled_by', 'controller')}."
    )
    if blocked:
        explanation += f" Live action {target.action or target.verb!r} is prohibited by {violated_invariants[0]}. Safe path is {canonical_path}."

    return ResolutionResult(
        status="resolved",
        ownership_status="resolved",
        action_verdict=action_verdict,
        grants_write_authority=False,
        canonical_mutation_path=canonical_path,
        safe_change_target=catalog_target,
        immediate_redirect=immediate_redirect,
        ultimate_desired_state_owner=ultimate_desired_state_owner,
        blocked=blocked,
        invariants_violated=violated_invariants,
        prohibited_actions=prohibited_actions,
        prohibited_live_action=prohibited_live_action,
        missing_evidence=[],
        explanation=explanation,
    )

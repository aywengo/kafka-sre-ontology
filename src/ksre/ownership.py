"""Deterministic control-loop ownership resolver for Kafka SRE resources.

Determines the reconciling controller, checks mutation invariants, detects stale
or conflicting evidence, and identifies safe GitOps mutation paths.
"""

from __future__ import annotations

from dataclasses import dataclass, field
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


def is_operation_prohibited(target: Target, invariant: dict[str, Any]) -> bool:
    # 1. Structured prohibited_operations matching
    prohibited_ops = invariant.get("prohibited_operations", [])
    verb = target.verb.strip().lower() if target.verb else ""
    if not verb and target.action:
        parts = target.action.strip().lower().split()
        if len(parts) >= 2 and parts[0] in ("kubectl", "k8s", "oc"):
            verb = parts[1]
        elif ":" in target.action:
            verb = target.action.split(":", 1)[1].strip().lower()
        elif len(parts) == 1:
            verb = parts[0]

    for pop in prohibited_ops:
        if isinstance(pop, dict):
            p_verb = pop.get("verb", "").strip().lower()
            p_kind = pop.get("resource_kind", "").strip().lower()
            p_group = pop.get("api_group", "").strip().lower()
            if verb and p_verb == verb:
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

    status: str  # "prohibited" | "permitted" | "unregistered"
    resource: str | None = None  # the registered resource id (prohibited, permitted)
    invariant: str | None = None  # the ownership invariant id (prohibited)
    on_violation: str | None = None
    redirect_target: str | None = None


_UNREGISTERED = OperationRule(status="unregistered")


def _groups_compatible(kind: str, model_group: str, given_group: str) -> bool:
    mg, gg = model_group.strip().lower(), given_group.strip().lower()
    if kind.casefold() in identity._CORE_KINDS:
        mg = "core" if mg in ("", "core") else mg
        gg = "core" if gg in ("", "core") else gg
    return not (mg and gg and mg != gg)


def operation_rule(
    ownership_doc: dict[str, Any] | None = None, *, verb: str, resource_kind: str, api_group: str = ""
) -> OperationRule:
    """What the ownership invariants say about a live operation on a registered, operator-managed workload.

    The caller has already established, from fresh ownership evidence, that the workload is the registered
    resource. A resource matches when its kind equals resource_kind (case-insensitive) and the API groups are
    compatible (the rule of identity.target_matches). No match is "unregistered". Otherwise the first invariant,
    in document order, that prohibits the verb gives "prohibited"; none gives "permitted". When several
    resources match, "prohibited" wins. Any input that is not understood is "unregistered"; it never raises.
    """
    try:
        if not all(isinstance(v, str) for v in (verb, resource_kind, api_group)) or not verb.strip():
            return _UNREGISTERED
        doc = load_ownership_doc() if ownership_doc is None else ownership_doc
        if not isinstance(doc, dict):
            return _UNREGISTERED
        matching = [
            r
            for r in doc.get("resources", [])
            if isinstance(r, dict)
            and isinstance(r.get("kind"), str)
            and isinstance(r.get("id"), str)
            and r["kind"].casefold() == resource_kind.casefold()
            and _groups_compatible(resource_kind, r.get("group") if isinstance(r.get("group"), str) else "", api_group)
        ]
        if not matching:
            return _UNREGISTERED
        probe = Target(cluster="", namespace="", kind=resource_kind, name="", api_group=api_group, verb=verb)
        for resource in matching:
            for inv in doc.get("invariants", []):
                if isinstance(inv, dict) and inv.get("target_resource") == resource["id"] and is_operation_prohibited(probe, inv):
                    return OperationRule(
                        status="prohibited",
                        resource=resource["id"],
                        invariant=inv.get("id"),
                        on_violation=inv.get("on_violation"),
                        redirect_target=inv.get("redirect_target"),
                    )
        return OperationRule(status="permitted", resource=matching[0]["id"])
    except Exception:  # noqa: BLE001 - never raise on odd input
        return _UNREGISTERED


def resolve_ownership(
    ownership_doc: dict[str, Any] | None = None,
    target: Target | dict[str, Any] | None = None,
    facts: list[dict[str, Any]] | None = None,
    now: str | datetime | None = None,
    collectors_doc: dict[str, Any] | None = None,
) -> ResolutionResult:
    """Resolve resource ownership against conditional facts and invariants."""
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
        obs = fact.get("ownership_observation", {})
        applies_when = fact.get("applies_when", {})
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
    observed_resource_ids = {
        f["ownership_observation"]["owned_live_resource"]
        for f in target_facts
        if "owned_live_resource" in f.get("ownership_observation", {})
    }
    matched_resource = None
    if observed_resource_ids:
        matched_resource = resources_by_id.get(next(iter(observed_resource_ids)))
    if not matched_resource:
        candidates = [r for r in ownership_doc.get("resources", []) if r["kind"].casefold() == target.kind.casefold()]
        if len(candidates) == 1:
            matched_resource = candidates[0]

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

    observed_reconcilers = {
        f["ownership_observation"]["reconciling_controller"]
        for f in target_facts
        if "reconciling_controller" in f.get("ownership_observation", {})
    }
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
        if actual_reconciler != matched_resource["reconciled_by"]:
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

    if is_operator_cr:
        # Direct query on CR: must have git_source
        git_sources = [
            f["ownership_observation"]["git_source"]
            for f in target_facts
            if f.get("ownership_observation", {}).get("git_source")
        ]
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
        apps = [
            f["ownership_observation"]["gitops_application"]
            for f in target_facts
            if f.get("ownership_observation", {}).get("gitops_application")
            and str(f["ownership_observation"]["gitops_application"]).strip()
        ]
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
        parents = [
            f["ownership_observation"]["parent_reference"]
            for f in target_facts
            if f.get("ownership_observation", {}).get("parent_reference")
        ]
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

        p_git_sources = [
            f["ownership_observation"]["git_source"]
            for f in parent_facts
            if f.get("ownership_observation", {}).get("git_source")
        ]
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
        apps = [
            f["ownership_observation"]["gitops_application"]
            for f in parent_facts
            if f.get("ownership_observation", {}).get("gitops_application")
            and str(f["ownership_observation"]["gitops_application"]).strip()
        ]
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

    # Kafka cluster identity: evidence that points one object at two Kafka clusters is a conflict. This runs after
    # the existing evidence checks so that each of their reasons (for example conflicting parent references) keeps
    # precedence over this one.
    kafka_identity = identity.resolve_kafka_cluster(
        facts,
        cluster=target.cluster,
        namespace=target.namespace,
        kind=target.kind,
        name=target.name,
        api_group=target.api_group,
        now=eval_time,
    )
    if kafka_identity.status == identity.UNRESOLVED and kafka_identity.reason == identity.CONFLICTING_IDENTITY:
        return ResolutionResult(
            status="ownership_unresolved",
            ownership_status="ownership_unresolved",
            action_verdict="unassessed",
            grants_write_authority=False,
            reason="conflicting_cluster_identity",
            missing_evidence=["ksre:collector/inspect-resource-ownership"],
            explanation=f"Conflicting Kafka cluster identity observed for {target.kind}/{target.name}.",
        )

    # 3. Invariants evaluation and verdict determination
    invariants = invariants_by_target.get(matched_resource["id"], [])
    violated_invariants = []
    prohibited_actions = []
    violated_inv = None
    blocked = False

    for inv in invariants:
        if is_operation_prohibited(target, inv):
            blocked = True
            violated_invariants.append(inv["id"])
            prohibited_actions.extend(inv.get("prohibited_actions", []))
            if violated_inv is None:
                violated_inv = inv

    action_verdict = "prohibited" if blocked else "unassessed"
    prohibited_live_action = (
        {"invariant_id": violated_inv["id"], "on_violation": violated_inv.get("on_violation", "")}
        if violated_inv
        else None
    )
    immediate_redirect = (
        violated_inv.get("redirect_target")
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

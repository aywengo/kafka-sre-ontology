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


def load_collector_catalog() -> dict[str, set[str]]:
    here = Path(__file__).resolve().parent
    for candidate in (
        here.parent.parent / "operational" / "collectors.yaml",
        Path("operational/collectors.yaml"),
    ):
        if candidate.is_file():
            try:
                import yaml

                with open(candidate, encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if isinstance(data, dict):
                        return {c["id"]: set(c.get("emits_telemetry_types", [])) for c in data.get("collectors", [])}
            except Exception:
                pass
    return {}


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


def resolve_ownership(
    ownership_doc: dict[str, Any],
    target: Target | dict[str, Any],
    facts: list[dict[str, Any]],
    now: str | datetime,
    collectors_doc: dict[str, Any] | None = None,
) -> ResolutionResult:
    """Resolve resource ownership against conditional facts and invariants."""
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

    def check_fact(fact: dict[str, Any], req_telemetry_kind: str) -> tuple[bool, str, list[str], str]:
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

        # Collector telemetry binding
        col_id = fact.get("evidence_ref", {}).get("collector_id")
        if collector_telemetry and col_id:
            emitted = collector_telemetry.get(col_id, set())
            if req_telemetry_kind == "ownership":
                if "ksre:telemetry/owner-reference" not in emitted and "ksre:telemetry/controller-reconciler" not in emitted:
                    return (
                        False,
                        "invalid_collector_telemetry",
                        ["ksre:collector/inspect-resource-ownership"],
                        f"Collector {col_id!r} does not declare ownership telemetry.",
                    )
            elif req_telemetry_kind == "gitops":
                if "ksre:telemetry/gitops-source-binding" not in emitted and "ksre:telemetry/argocd-sync-status" not in emitted:
                    return (
                        False,
                        "invalid_collector_telemetry",
                        ["ksre:collector/inspect-argocd-sync-drift"],
                        f"Collector {col_id!r} does not declare GitOps source telemetry.",
                    )

        # Sync state in applies_when or observation
        applies_when = fact.get("applies_when", {})
        obs = fact.get("ownership_observation", {})
        sync_state = applies_when.get("sync_state") or obs.get("sync_state")
        if sync_state in ("OutOfSync", "Unknown"):
            return (
                False,
                "gitops_out_of_sync",
                ["ksre:collector/inspect-argocd-sync-drift"],
                "Resource state is OutOfSync or Unknown.",
            )

        return True, "", [], ""

    # 1. Match Link 1: Target resource facts
    def fact_matches_target(f: dict[str, Any], t: Target) -> bool:
        ft = f.get("target", {})
        if ft.get("cluster") != t.cluster:
            return False
        if ft.get("namespace") != t.namespace:
            return False
        if ft.get("kind", "").casefold() != t.kind.casefold():
            return False
        if ft.get("name") != t.name:
            return False
        target_group = (t.api_group or "").strip().lower()
        fact_group = (ft.get("api_group") or "").strip().lower()
        if t.kind.casefold() in ("secret", "pod", "configmap", "persistentvolumeclaim"):
            if target_group in ("", "core"):
                target_group = "core"
            if fact_group in ("", "core"):
                fact_group = "core"
        if target_group != fact_group:
            return False
        return True

    target_facts = [f for f in facts if fact_matches_target(f, target)]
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

    for tf in target_facts:
        valid, r_reason, r_missing, r_expl = check_fact(tf, "ownership")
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

    # 2. Check for conflicting observations on target
    observed_reconcilers = {
        f["ownership_observation"]["reconciling_controller"]
        for f in target_facts
        if "reconciling_controller" in f.get("ownership_observation", {})
    }
    observed_resource_ids = {
        f["ownership_observation"]["owned_live_resource"]
        for f in target_facts
        if "owned_live_resource" in f.get("ownership_observation", {})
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

    # 3. Match resource in operational model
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

    # 4. Verify reconciling controller match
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

    # 5. Verify Parent CR & GitOps Link
    if matched_resource.get("parent_resource"):
        parent_model = resources_by_id.get(matched_resource["parent_resource"])
        if parent_model and parent_model.get("tier") == "ksre:tier/operator-cr":
            parent_facts = [
                f
                for f in facts
                if f.get("target", {}).get("cluster") == target.cluster
                and f.get("target", {}).get("namespace") == target.namespace
                and f.get("target", {}).get("kind", "").casefold() == parent_model["kind"].casefold()
            ]
            if not parent_facts:
                return ResolutionResult(
                    status="ownership_unresolved",
                    ownership_status="ownership_unresolved",
                    action_verdict="unassessed",
                    grants_write_authority=False,
                    reason="missing_parent_cr_evidence",
                    missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                    explanation=f"Missing evidence linking {matched_resource['id']} to parent CR {parent_model['id']}.",
                )
            for pf in parent_facts:
                p_valid, p_reason, p_missing, p_expl = check_fact(pf, "gitops")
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
                if not pf.get("ownership_observation", {}).get("git_source"):
                    return ResolutionResult(
                        status="ownership_unresolved",
                        ownership_status="ownership_unresolved",
                        action_verdict="unassessed",
                        grants_write_authority=False,
                        reason="missing_gitops_evidence",
                        missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                        explanation="GitOps desired state sync evidence is missing for parent CR.",
                    )

    # 6. Invariants evaluation and verdict determination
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
    ultimate_owner = anc["id"] if anc else "ksre:resource/gitops-kafka-repo"
    canonical_path = anc.get("canonical_mutation_path", "gitops_commit") if anc else "gitops_commit"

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
        safe_change_target=ultimate_owner,
        immediate_redirect=immediate_redirect,
        ultimate_desired_state_owner=ultimate_owner,
        blocked=blocked,
        invariants_violated=violated_invariants,
        prohibited_actions=prohibited_actions,
        prohibited_live_action=prohibited_live_action,
        missing_evidence=[],
        explanation=explanation,
    )

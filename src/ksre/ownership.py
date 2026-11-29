"""Deterministic control-loop ownership resolver for Kafka SRE resources.

Determines the reconciling controller, checks mutation invariants, detects stale
or conflicting evidence, and identifies safe GitOps mutation paths.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class Target:
    cluster: str
    namespace: str
    kind: str
    name: str
    action: str = ""
    api_group: str = ""


@dataclass(frozen=True)
class ResolutionResult:
    status: str  # "resolved" | "ownership_unresolved"
    grants_write_authority: bool = False  # Invariant: read-only records NEVER grant write authority
    canonical_mutation_path: str | None = None
    safe_change_target: str | None = None
    blocked: bool = False
    invariants_violated: list[str] = field(default_factory=list)
    prohibited_actions: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    reason: str | None = None
    explanation: str = ""


def parse_datetime(dt_val: str | datetime) -> datetime:
    if isinstance(dt_val, datetime):
        return dt_val if dt_val.tzinfo else dt_val.replace(tzinfo=timezone.utc)
    # Parse ISO 8601 / RFC 3339 string
    dt_str = dt_val.strip()
    if dt_str.endswith("Z"):
        dt_str = dt_str[:-1] + "+00:00"
    return datetime.fromisoformat(dt_str).astimezone(timezone.utc)


def match_action(action: str, prohibited_actions: list[str]) -> bool:
    if not action:
        return False
    act_norm = " ".join(action.strip().lower().split())
    for prohibited in prohibited_actions:
        proh_norm = " ".join(prohibited.strip().lower().split())
        if act_norm == proh_norm or proh_norm in act_norm or act_norm in proh_norm:
            return True
    return False


def resolve_ownership(
    ownership_doc: dict[str, Any],
    target: Target | dict[str, Any],
    facts: list[dict[str, Any]],
    now: str | datetime,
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
        )

    # Index resources by ID and kind
    resources_by_id = {r["id"]: r for r in ownership_doc.get("resources", [])}
    invariants_by_target = {}
    for inv in ownership_doc.get("invariants", []):
        invariants_by_target.setdefault(inv["target_resource"], []).append(inv)

    # Filter facts for this target
    target_facts: list[dict[str, Any]] = []
    stale_collector_ids: set[str] = set()

    for fact in facts:
        f_target = fact.get("target", {})
        if (
            f_target.get("cluster") == target.cluster
            and f_target.get("namespace") == target.namespace
            and f_target.get("kind", "").casefold() == target.kind.casefold()
            and f_target.get("name") == target.name
        ):
            target_facts.append(fact)
            try:
                obs_time = parse_datetime(fact["observed_at"])
                age = (eval_time - obs_time).total_seconds()
                max_age = fact.get("max_age_seconds", 300)
                if age > max_age or age < 0:
                    stale_collector_ids.add(fact["evidence_ref"]["collector_id"])
            except Exception:
                stale_collector_ids.add(fact.get("evidence_ref", {}).get("collector_id", "ksre:collector/unknown"))

    # Sub-case A: Stale evidence
    if stale_collector_ids:
        return ResolutionResult(
            status="ownership_unresolved",
            grants_write_authority=False,
            reason="evidence_stale",
            missing_evidence=sorted(stale_collector_ids),
            explanation="Evidence for target resource is stale (age exceeded max_age_seconds).",
        )

    if not target_facts:
        return ResolutionResult(
            status="ownership_unresolved",
            grants_write_authority=False,
            reason="no_evidence_for_target",
            missing_evidence=["ksre:collector/inspect-broker-health", "ksre:collector/inspect-tls-cert-metadata"],
            explanation="No fresh conditional fact evidence found matching the target resource.",
        )

    # Check for conflicting observations or missing GitOps sync evidence
    conflicting_controllers = set()
    sync_states = set()
    observed_resource_ids = set()

    for f in target_facts:
        obs = f.get("ownership_observation", {})
        if "reconciling_controller" in obs:
            conflicting_controllers.add(obs["reconciling_controller"])
        if "sync_state" in obs:
            sync_states.add(obs["sync_state"])
        if "owned_live_resource" in obs:
            observed_resource_ids.add(obs["owned_live_resource"])

    # Match resource model
    matched_resource = None
    for res_id in observed_resource_ids:
        if res_id in resources_by_id:
            matched_resource = resources_by_id[res_id]
            break

    if not matched_resource:
        # Fallback by kind
        for r in ownership_doc.get("resources", []):
            if r["kind"].casefold() == target.kind.casefold():
                matched_resource = r
                break

    # Sub-case B: Conflicting reconciling controllers or out of sync
    if matched_resource and matched_resource.get("reconciled_by"):
        expected_reconciler = matched_resource["reconciled_by"]
        for c in conflicting_controllers:
            if c != expected_reconciler:
                return ResolutionResult(
                    status="ownership_unresolved",
                    grants_write_authority=False,
                    reason="conflicting_reconciliation",
                    missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
                    explanation=f"Observed reconciling controller {c!r} conflicts with expected {expected_reconciler!r}.",
                )

    if "OutOfSync" in sync_states:
        return ResolutionResult(
            status="ownership_unresolved",
            grants_write_authority=False,
            reason="gitops_out_of_sync",
            missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
            explanation="Target resource has OutOfSync state; live mutation path cannot be safely verified.",
        )

    # Check if GitOps upstream sync evidence exists across all provided facts
    gitops_facts = [
        f for f in facts
        if f.get("ownership_observation", {}).get("git_source")
        or f.get("evidence_ref", {}).get("collector_id") == "ksre:collector/inspect-argocd-sync-drift"
    ]
    if not gitops_facts:
        return ResolutionResult(
            status="ownership_unresolved",
            grants_write_authority=False,
            reason="missing_gitops_evidence",
            missing_evidence=["ksre:collector/inspect-argocd-sync-drift"],
            explanation="GitOps desired state sync evidence is missing from the fact record set.",
        )

    # If matched resource is found, trace ownership chain and invariants
    invariants = invariants_by_target.get(matched_resource["id"], []) if matched_resource else []
    violated_invariants = []
    prohibited_actions = []
    blocked = False

    for inv in invariants:
        prohibited = inv.get("prohibited_actions", [])
        if target.action and match_action(target.action, prohibited):
            blocked = True
            violated_invariants.append(inv["id"])
            prohibited_actions.extend(prohibited)

    # Trace canonical safe change path up the hierarchy to gitops-source
    canonical_path = "gitops_commit"
    safe_target = "ksre:resource/gitops-kafka-repo"

    curr = matched_resource
    while curr and curr.get("parent_resource"):
        parent_id = curr["parent_resource"]
        curr = resources_by_id.get(parent_id)

    if curr and curr.get("id"):
        safe_target = curr["id"]
        canonical_path = curr.get("canonical_mutation_path", "gitops_commit")

    explanation = (
        f"Resource {target.kind}/{target.name} is reconciled by {matched_resource.get('reconciled_by', 'controller')}."
    )
    if blocked:
        explanation += f" Live action {target.action!r} is prohibited by {violated_invariants[0]}. Safe path is {canonical_path}."

    return ResolutionResult(
        status="resolved",
        grants_write_authority=False,  # strictly false
        canonical_mutation_path=canonical_path,
        safe_change_target=safe_target,
        blocked=blocked,
        invariants_violated=violated_invariants,
        prohibited_actions=prohibited_actions,
        explanation=explanation,
    )

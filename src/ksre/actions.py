"""Deterministic action gate and precondition evaluator.

Evaluates proposed actions against operational preconditions, required collectors,
human approval invariants, and related ownership invariants.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class BoundApproval:
    """Per-call cryptographically or administratively bound human approval record."""
    target: dict[str, Any]
    plan_revision: str
    preconditions: list[str]
    expires_at: str | datetime
    approved_by: str = ""


@dataclass(frozen=True)
class ActionEvaluationResult:
    action_id: str
    status: str  # "ready_for_execution" | "blocked_precondition" | "pending_verification" | "blocked_by_ownership" | "requires_approval" | "preconditions_unmet"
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
    for attr in ("cluster", "namespace", "kind", "name", "action", "api_group", "verb"):
        val = getattr(t, attr, None)
        if val:
            d[attr] = val
    return d


def load_actions_doc() -> dict[str, Any]:
    try:
        from ksre import schemas
        import yaml
        path = schemas.operational_dir() / "actions.yaml"
        if path.is_file():
            with open(path, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                # Defensively reject duplicate action IDs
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


def _validate_bound_approval(
    approval: Any,
    expected_target: dict[str, Any] | None,
    expected_plan_revision: str,
    verified_preconditions: list[str],
    eval_time: datetime,
) -> tuple[bool, str]:
    if approval is None or isinstance(approval, bool):
        return False, "Approval is required but was not provided or was passed as a bare boolean"

    if isinstance(approval, BoundApproval):
        app_target = _target_to_dict(approval.target)
        app_rev = approval.plan_revision
        app_preconds = approval.preconditions
        app_expires = approval.expires_at
    elif isinstance(approval, dict):
        raw_t = approval.get("target")
        if raw_t is None:
            return False, "Approval is missing target specification"
        app_target = _target_to_dict(raw_t)
        app_rev = approval.get("plan_revision")
        app_preconds = approval.get("preconditions")
        app_expires = approval.get("expires_at")
    else:
        return False, "Approval must be a BoundApproval or dictionary"

    if not app_target:
        return False, "Approval target is empty"

    if expected_target:
        exp_t = _target_to_dict(expected_target)
        for key in ("cluster", "namespace", "kind", "name"):
            if key in exp_t and exp_t[key] and app_target.get(key) != exp_t[key]:
                return False, f"Approval target mismatch on {key}: expected {exp_t[key]!r}, got {app_target.get(key)!r}"

    if app_rev != expected_plan_revision:
        return False, f"Approval plan revision mismatch: expected {expected_plan_revision!r}, got {app_rev!r}"

    if app_preconds is None:
        return False, "Approval is missing preconditions list"
    if sorted(app_preconds) != sorted(verified_preconditions):
        return False, "Approval preconditions do not match verified preconditions"

    if not app_expires:
        return False, "Approval is missing expires_at timestamp"
    try:
        exp_dt = _parse_time(app_expires)
        if exp_dt <= eval_time:
            return False, f"Approval expired at {exp_dt.isoformat()} (eval time {eval_time.isoformat()})"
    except Exception as exc:
        return False, f"Invalid expires_at in approval: {exc}"

    return True, ""


def evaluate_action_preconditions(
    actions_doc: dict[str, Any] | None,
    action_id: str,
    observed_facts: list[dict[str, Any]],
    now: str | datetime,
    target: Any | None = None,
    approval: BoundApproval | dict[str, Any] | bool | None = None,
    ownership_result: Any | None = None,
    ownership_cleared: bool = False,
    ownership_blocked: bool = False,
    approved_by_human: Any | None = None,
    plan_revision: str = "rev-1",
) -> ActionEvaluationResult:
    """Evaluate whether an action meets all preconditions and requirements."""
    if actions_doc is None:
        actions_doc = load_actions_doc()
    eval_time = _parse_time(now)

    # Defensively verify no duplicate action IDs in provided doc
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

    target_dict = _target_to_dict(target) if target else None

    # Check explicit ownership blockage
    is_blocked_by_ownership = ownership_blocked
    if ownership_result is not None:
        if getattr(ownership_result, "blocked", False) or getattr(ownership_result, "status", "") != "resolved":
            is_blocked_by_ownership = True
        if getattr(ownership_result, "action_verdict", "") == "prohibited":
            is_blocked_by_ownership = True
        if isinstance(ownership_result, dict):
            if ownership_result.get("blocked", False) or ownership_result.get("status") != "resolved":
                is_blocked_by_ownership = True
            if ownership_result.get("action_verdict") == "prohibited":
                is_blocked_by_ownership = True

    if is_blocked_by_ownership:
        return ActionEvaluationResult(
            action_id=action_id,
            status="blocked_by_ownership",
            grants_write_authority=False,
            action_class=act_class,
            reversibility=reversibility,
            requires_human_approval=requires_approval,
            related_ownership_invariants=related_invariants,
            required_collectors=required_collectors,
            failed_preconditions=["Action is blocked by control-loop ownership invariants."],
            explanation=f"Action {action_id} is blocked by control-loop ownership invariants.",
        )

    # Check collector freshness and target binding from observed facts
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
            if 0 <= age <= max_age:
                # Check target match if fact specifies target and action target was provided
                fact_t = fact.get("target")
                if target_dict and fact_t:
                    # If fact targets a specific resource name and it differs from action target name
                    # (unless fact is a cluster-level check), it is an observation of a peer resource
                    f_name = fact_t.get("name")
                    t_name = target_dict.get("name")
                    if f_name and t_name and f_name == t_name:
                        observed_collectors.add(col_id)
                    elif not f_name or fact_t.get("kind") in ("Kafka", "Cluster", "KafkaCluster"):
                        observed_collectors.add(col_id)
                else:
                    observed_collectors.add(col_id)
                fresh_facts.append(fact)
            else:
                stale_collectors.add(col_id)
        except Exception:
            stale_collectors.add(col_id)

    missing_collectors = [c for c in required_collectors if c not in observed_collectors]
    evidence_present = [c for c in required_collectors if c in observed_collectors]

    if missing_collectors:
        missing_preconditions = [f"Missing fresh telemetry from required collector {c}" for c in missing_collectors]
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
        )

    # All required collectors are present and fresh. Now evaluate domain preconditions!
    verified_preconditions: list[str] = []
    failed_preconditions: list[str] = []
    unverified_checks: list[str] = []

    # Concrete evaluations per catalog action
    if action_id == "ksre:action/restart-broker":
        _eval_restart_broker(
            fresh_facts, target_dict, verified_preconditions, failed_preconditions, unverified_checks
        )
    elif action_id == "ksre:action/delete-broker-pvc":
        _eval_delete_broker_pvc(
            fresh_facts, target_dict, verified_preconditions, failed_preconditions, unverified_checks
        )
    elif action_id == "ksre:action/patch-gitops-managed-cr":
        _eval_patch_gitops_managed_cr(
            fresh_facts, target_dict, ownership_result, ownership_cleared,
            verified_preconditions, failed_preconditions, unverified_checks
        )
    elif action_id == "ksre:action/overwrite-ca-secret":
        failed_preconditions.append(
            "Live mutation prohibited under ownership invariant R1; CA secrets are managed exclusively by Strimzi cluster operator."
        )
    elif action_id == "ksre:action/reset-consumer-offsets":
        _eval_reset_consumer_offsets(
            fresh_facts, target_dict, verified_preconditions, failed_preconditions, unverified_checks
        )
    elif action_id == "ksre:action/enable-unclean-leader-election":
        _eval_enable_unclean_leader_election(
            fresh_facts, target_dict, verified_preconditions, failed_preconditions, unverified_checks
        )
    else:
        # Fallback for generic actions: catalog preconditions require verification
        for p in action.get("preconditions", []):
            unverified_checks.append(f"Precondition unverified from facts: {p}")

    # Determine status based on evaluation outcome
    if failed_preconditions:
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
        )

    if unverified_checks:
        return ActionEvaluationResult(
            action_id=action_id,
            status="pending_verification",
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
            explanation=f"Action {action_id} has unverified checks requiring human or execution gateway verification.",
        )

    # Check ownership clearance: omitted ownership must NOT default to unblocked
    ownership_is_cleared = ownership_cleared
    if ownership_result is not None:
        if getattr(ownership_result, "status", "") == "resolved" and not getattr(ownership_result, "blocked", False):
            if getattr(ownership_result, "action_verdict", "") != "prohibited":
                ownership_is_cleared = True
        elif isinstance(ownership_result, dict):
            if ownership_result.get("status") == "resolved" and not ownership_result.get("blocked", False):
                if ownership_result.get("action_verdict") != "prohibited":
                    ownership_is_cleared = True

    if not ownership_is_cleared:
        if related_invariants:
            return ActionEvaluationResult(
                action_id=action_id,
                status="blocked_by_ownership",
                grants_write_authority=False,
                action_class=act_class,
                reversibility=reversibility,
                requires_human_approval=requires_approval,
                required_collectors=required_collectors,
                stale_collectors=sorted(stale_collectors),
                related_ownership_invariants=related_invariants,
                evidence_present=evidence_present,
                verified_preconditions=verified_preconditions,
                failed_preconditions=["Control-loop ownership verdict was omitted or unresolved."],
                explanation=f"Action {action_id} requires explicit ownership clearance for invariants {related_invariants}.",
            )
        else:
            return ActionEvaluationResult(
                action_id=action_id,
                status="pending_verification",
                grants_write_authority=False,
                action_class=act_class,
                reversibility=reversibility,
                requires_human_approval=requires_approval,
                required_collectors=required_collectors,
                stale_collectors=sorted(stale_collectors),
                related_ownership_invariants=related_invariants,
                evidence_present=evidence_present,
                verified_preconditions=verified_preconditions,
                unverified_checks=["Control-loop ownership verdict was omitted."],
                explanation=f"Action {action_id} requires explicit ownership verdict.",
            )

    # Check human approval requirement
    # Note: bare boolean (approval=True or approved_by_human=True) is strictly rejected
    if requires_approval:
        effective_approval = approval if approval is not None else approved_by_human
        valid_app, app_err = _validate_bound_approval(
            effective_approval, target_dict, plan_revision, verified_preconditions, eval_time
        )
        if not valid_app:
            return ActionEvaluationResult(
                action_id=action_id,
                status="requires_approval",
                grants_write_authority=False,
                action_class=act_class,
                reversibility=reversibility,
                requires_human_approval=True,
                required_collectors=required_collectors,
                stale_collectors=sorted(stale_collectors),
                related_ownership_invariants=related_invariants,
                evidence_present=evidence_present,
                verified_preconditions=verified_preconditions,
                explanation=f"Action {action_id} satisfied preconditions but requires bound human approval: {app_err}",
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
    )


def _eval_restart_broker(
    facts: list[dict[str, Any]],
    target: dict[str, Any] | None,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    # 1. UnderReplicatedPartitions (URP) == 0 across cluster
    urp_val: int | None = None
    for f in facts:
        for k in ("urp_count", "under_replicated_partitions", "urp", "urps"):
            if k in f:
                urp_val = int(f[k])
                break
        if urp_val is not None:
            break
        # Check text claim
        claim = f.get("claim", "")
        if "under-replicated" in claim.lower() or "urp" in claim.lower():
            import re
            m = re.search(r"(\d+)\s+under-replicated", claim.lower())
            if m:
                urp_val = int(m.group(1))
                break
            if "urp == 0" in claim.lower() or "urp is 0" in claim.lower() or "0 under-replicated" in claim.lower():
                urp_val = 0
                break

    if urp_val is not None:
        if urp_val == 0:
            verified.append("UnderReplicatedPartitions (URP) metric is 0 across the entire cluster.")
        else:
            failed.append(f"UnderReplicatedPartitions metric is > 0 (found {urp_val}) across cluster.")
    else:
        unverified.append("UnderReplicatedPartitions metric is unverified (telemetry missing explicit URP count).")

    # 2. No other broker in the cluster is restarting or in a degraded state
    target_name = target.get("name") if target else None
    other_restarting = False
    other_degraded = False
    broker_health_verified = False

    for f in facts:
        f_target = f.get("target", {})
        f_name = f_target.get("name")
        claim = f.get("claim", "").lower()

        # Check explicit flags
        if f.get("other_brokers_restarting") or f.get("other_broker_restarting"):
            other_restarting = True
        if f.get("restarting_brokers"):
            rb = f["restarting_brokers"]
            if any(b != target_name for b in rb):
                other_restarting = True
        if "another broker" in claim and ("restarting" in claim or "restarted" in claim):
            other_restarting = True

        # Check peer broker facts
        if target_name and f_name and f_name != target_name:
            if f.get("restarting") or f.get("phase") in ("CrashLoopBackOff", "Pending", "Terminating"):
                other_restarting = True
            if f.get("degraded") or f.get("ready") is False:
                other_degraded = True

        if f.get("other_brokers_restarting") is False and f.get("cluster_brokers_healthy") is True:
            broker_health_verified = True
        elif "all other brokers healthy" in claim or "no other broker restarting" in claim:
            broker_health_verified = True

    if other_restarting:
        failed.append("Another broker in the cluster is restarting.")
    elif other_degraded:
        failed.append("Another broker in the cluster is in a degraded state.")
    elif broker_health_verified:
        verified.append("No other broker in the cluster is restarting or in a degraded state.")
    else:
        unverified.append("No other broker restarting/degraded check is unverified (telemetry missing explicit peer broker status).")

    # 3. Target broker pod is in Running phase with all containers ready
    target_pod_running = False
    target_containers_ready = False
    found_target_fact = False

    for f in facts:
        f_target = f.get("target", {})
        f_name = f_target.get("name")
        if not target_name or f_name == target_name:
            found_target_fact = True
            if f.get("phase") == "Running" or f.get("pod_phase") == "Running":
                target_pod_running = True
            if f.get("containers_ready") is True or f.get("ready") is True:
                target_containers_ready = True
            claim = f.get("claim", "").lower()
            if "running" in claim and "ready" in claim:
                target_pod_running = True
                target_containers_ready = True

    if found_target_fact and target_pod_running and target_containers_ready:
        verified.append("Broker pod is in Running phase with all containers ready.")
    elif found_target_fact and (not target_pod_running or not target_containers_ready):
        failed.append("Target broker pod is not in Running phase with all containers ready.")
    else:
        unverified.append("Broker pod Running and containers ready check is unverified.")


def _eval_delete_broker_pvc(
    facts: list[dict[str, Any]],
    target: dict[str, Any] | None,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    # 1. All partition replicas on target broker have in-sync copies elsewhere (URP == 0 and min_replication_factor >= 2)
    urp_val: int | None = None
    min_rf: int | None = None
    single_replica_partitions = 0
    offline_partitions = 0
    decommissioned = False

    for f in facts:
        for k in ("urp_count", "under_replicated_partitions", "urp"):
            if k in f:
                urp_val = int(f[k])
                break
        for k in ("min_replication_factor", "min_rf", "replication_factor"):
            if k in f:
                min_rf = int(f[k])
                break
        if "single_replica_partitions" in f:
            single_replica_partitions = int(f["single_replica_partitions"])
        if "offline_partitions" in f:
            offline_partitions = int(f["offline_partitions"])
        if f.get("decommissioned") is True:
            decommissioned = True
        claim = f.get("claim", "").lower()
        if "urp == 0" in claim or "zero urp" in claim:
            urp_val = 0
        if "min_replication_factor >= 2" in claim or "rf >= 2" in claim:
            min_rf = 2
        if "single-replica" in claim or "rf == 1" in claim or "rf=1" in claim:
            single_replica_partitions += 1

    if urp_val is not None and min_rf is not None:
        if urp_val == 0 and min_rf >= 2:
            verified.append("All partition replicas hosted on target broker have in-sync copies on remaining healthy brokers (URP == 0 and min_replication_factor >= 2).")
        else:
            if urp_val > 0:
                failed.append(f"Under-replicated partitions present (URP == {urp_val}); PVC deletion causes permanent data loss.")
            if min_rf < 2:
                failed.append(f"Partition with min_replication_factor < 2 ({min_rf}) hosted on target broker; PVC deletion causes permanent data loss.")
    else:
        unverified.append("URP == 0 and min_replication_factor >= 2 check unverified.")

    # 2. Zero partitions on the target broker are without a surviving in-sync replica elsewhere
    if single_replica_partitions > 0 or offline_partitions > 0:
        failed.append(f"Target broker hosts partitions without surviving in-sync replicas (single_replica={single_replica_partitions}, offline={offline_partitions}).")
    elif urp_val == 0 and min_rf is not None and min_rf >= 2:
        verified.append("Zero partitions on the target broker are without a surviving in-sync replica elsewhere (zero single-replica or offline partitions).")
    else:
        unverified.append("Zero partitions without surviving replica check unverified.")

    # 3. Target broker has been decommissioned or replaced
    if decommissioned:
        verified.append("Target broker has been decommissioned or replaced in Strimzi KafkaNodePool specification.")
    else:
        unverified.append("Broker decommissioned or replaced check unverified.")


def _eval_patch_gitops_managed_cr(
    facts: list[dict[str, Any]],
    target: dict[str, Any] | None,
    ownership_result: Any | None,
    ownership_cleared: bool,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    # 1. Live mutation must be explicitly cleared by ownership resolution (strictly prohibited if GitOps-managed per R3)
    is_gitops = False
    if ownership_result is not None:
        if getattr(ownership_result, "safe_change_target", None) == "ksre:resource/gitops-kafka-repo":
            is_gitops = True
        if "ksre:ownership-invariant/R3" in getattr(ownership_result, "invariants_violated", []):
            is_gitops = True
        if isinstance(ownership_result, dict):
            if ownership_result.get("safe_change_target") == "ksre:resource/gitops-kafka-repo":
                is_gitops = True

    for f in facts:
        if f.get("gitops_managed") or f.get("argo_synced"):
            is_gitops = True
        claim = f.get("claim", "").lower()
        if "argocd" in claim or "gitops" in claim:
            is_gitops = True

    if is_gitops:
        failed.append(
            "Live mutation prohibited under ownership invariant R3; resource is GitOps-managed and must redirect to Git repository commit."
        )
    elif ownership_cleared:
        verified.append("Live mutation cleared by ownership resolution (resource is not GitOps-managed).")
    else:
        unverified.append("Live mutation ownership check unverified.")

    # 2. Scope of patch strictly restricted to lossless, reversible non-structural fields
    lossless_scope = False
    for f in facts:
        if f.get("lossless_rollback_verified") is True or f.get("patch_scope") == "lossless_operational_annotation":
            lossless_scope = True
    if lossless_scope:
        verified.append("Scope of patch is strictly restricted to lossless, reversible non-structural fields with explicit rollback plan.")
    else:
        unverified.append("Scope of patch check unverified.")

    # 3. Desired changes staged concurrently in Git repository
    git_staged = False
    for f in facts:
        if f.get("git_staged") is True or f.get("git_commit_staged") is True:
            git_staged = True
    if git_staged:
        verified.append("Desired changes are staged concurrently in Git repository for reconciliation alignment.")
    else:
        unverified.append("Staging in Git repository check unverified.")


def _eval_reset_consumer_offsets(
    facts: list[dict[str, Any]],
    target: dict[str, Any] | None,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    cg_state: str | None = None
    for f in facts:
        if "consumer_group_state" in f:
            cg_state = str(f["consumer_group_state"])
            break
        claim = f.get("claim", "")
        if "empty" in claim.lower():
            cg_state = "Empty"
        elif "dead" in claim.lower():
            cg_state = "Dead"

    if cg_state in ("Empty", "Dead"):
        verified.append(f"Target consumer group state is verified as {cg_state} (no active consumer instances running).")
    elif cg_state is not None:
        failed.append(f"Target consumer group state is {cg_state}; offsets cannot be reset on active group.")
    else:
        unverified.append("Target consumer group state Empty or Dead check unverified.")

    unverified.append("Target offsets and timestamp bounds exported and verified check unverified.")
    unverified.append("Downstream application team approval check unverified.")


def _eval_enable_unclean_leader_election(
    facts: list[dict[str, Any]],
    target: dict[str, Any] | None,
    verified: list[str],
    failed: list[str],
    unverified: list[str],
) -> None:
    unverified.append("Cluster availability takes precedence over strict zero data loss per explicit incident commander sign-off unverified.")
    unverified.append("Partition leader is unavailable and no in-sync replicas remain unverified.")
    unverified.append("Offline data divergence risk acknowledged unverified.")

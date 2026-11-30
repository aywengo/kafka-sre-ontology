"""Tests for the action risk and precondition evaluator (src/ksre/actions.py)."""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from ksre.actions import (
    evaluate_action_preconditions,
    ActionTarget,
    BoundApproval,
    OwnershipClearance,
    load_actions_doc,
)
from ksre.ownership import Target, ResolutionResult

OPERATIONAL = Path(__file__).parent.parent / "operational"


@pytest.fixture
def actions_doc() -> dict:
    with open(OPERATIONAL / "actions.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_action_preconditions_unmet_when_facts_missing(actions_doc):
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[],
        now="2026-11-29T22:30:00Z",
    )
    assert result.status == "preconditions_unmet"
    assert result.grants_write_authority is False
    assert len(result.missing_preconditions) == 3
    assert "ksre:collector/inspect-storage-status" in result.required_collectors


def test_facts_with_only_collector_ids_returns_pending_verification(actions_doc):
    """Fresh schema-valid observations with only collector IDs / missing predicate values

    MUST NOT return ready_for_execution; must report evidence present + unverified checks.
    """
    target = ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0)
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "pending_gateway_verification"
    assert result.grants_write_authority is False
    assert len(result.evidence_present) == 3
    assert len(result.unverified_checks) > 0
    assert result.failed_preconditions == []


def test_cross_cluster_evidence_ignored(actions_doc):
    """Evidence exclusively from cluster-b for a same-named pod MUST NOT verify

    any precondition for cluster-a (all stay unverified or missing).
    """
    target = ActionTarget(cluster="cluster-a", namespace="kafka", kind="Pod", name="broker-0")
    facts = [
        {
            "id": "ksre:fact/b-health",
            "target": {"cluster": "cluster-b", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
            "other_brokers_restarting": False,
            "cluster_brokers_healthy": True,
        },
        {
            "id": "ksre:fact/b-isr",
            "target": {"cluster": "cluster-b", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    # Evidence from cluster-b is rejected; collectors for cluster-a are missing
    assert result.status == "preconditions_unmet"
    assert result.verified_preconditions == []
    assert len(result.evidence_present) == 0


def test_pod_not_ready_must_not_mark_ready(actions_doc):
    """Observation stating containers are not ready (containers_ready: False)

    MUST NOT mark pod ready and must block.
    """
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    facts = [
        {
            "id": "ksre:fact/broker-health",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": False,  # Not ready!
            "other_brokers_restarting": False,
            "cluster_brokers_healthy": True,
            "claim": "Broker pod running but containers not ready",
        },
        {
            "id": "ksre:fact/isr-status",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "blocked_precondition"
    assert any("containers are not ready" in f for f in result.failed_preconditions)
    assert "Broker pod is in Running phase with all containers ready." not in result.verified_preconditions


def test_order_independent_contradictory_urp(actions_doc):
    """Two equally fresh contradictory URP observations (0 and 3) evaluated in

    [obs_a, obs_b] and [obs_b, obs_a] MUST produce identical status and identical
    unresolved/conflicting check results (never flipping between pending and blocked).
    """
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    health_fact = {
        "id": "ksre:fact/broker-health",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "phase": "Running",
        "containers_ready": True,
        "other_brokers_restarting": False,
        "cluster_brokers_healthy": True,
    }
    urp_0 = {
        "id": "ksre:fact/isr-0",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "urp_count": 0,
    }
    urp_3 = {
        "id": "ksre:fact/isr-3",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "urp_count": 3,
    }

    res_ab = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=[health_fact, urp_0, urp_3],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    res_ba = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=[health_fact, urp_3, urp_0],
        now="2026-11-29T22:30:00Z",
        target=target,
    )

    assert res_ab.status == res_ba.status == "pending_gateway_verification"
    assert res_ab.verified_preconditions == res_ba.verified_preconditions
    assert res_ab.failed_preconditions == res_ba.failed_preconditions
    assert res_ab.unverified_checks == res_ba.unverified_checks
    assert any("Contradictory observations for UnderReplicatedPartitions" in u for u in res_ab.unverified_checks)


def test_restart_broker_architect_repro_blocked(actions_doc):
    """Exact Architect repro: restart-broker with fresh observations reporting another

    broker restarting and 3 URPs MUST return a blocked verdict (NOT ready_for_execution)
    and MUST NOT state that preconditions passed.
    """
    facts = [
        {
            "id": "ksre:fact/broker-health",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
            "other_brokers_restarting": True,
        },
        {
            "id": "ksre:fact/isr-status",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 3,
        },
    ]
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "blocked_precondition"
    assert result.grants_write_authority is False
    assert len(result.failed_preconditions) >= 2
    assert any("UnderReplicatedPartitions" in p or "URP" in p for p in result.failed_preconditions)
    assert any("Another broker" in p for p in result.failed_preconditions)
    assert result.status != "ready_for_execution"


def test_target_kind_validation_rejects_mismatched_kind(actions_doc):
    """delete-broker-pvc naming a Pod instead of a PersistentVolumeClaim is rejected."""
    bad_target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[],
        now="2026-11-29T22:30:00Z",
        target=bad_target,
    )
    assert result.status == "blocked_precondition"
    assert any("requires target of kind 'PersistentVolumeClaim'" in f for f in result.failed_preconditions)


def test_pvc_survival_aggregate_only_summary_leaves_unverified(actions_doc):
    """Aggregate-only URP=0 + min_rf=3 summary (without per-partition survivor evidence)

    MUST leave the PVC survival check unverified.
    """
    target = ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0)
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
            "min_replication_factor": 3,
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "decommissioned": True,
        },
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "pending_gateway_verification"
    assert any("Per-partition survivor inventory is unverified" in u for u in result.unverified_checks)
    assert "All partition replicas hosted on target broker have in-sync copies on remaining healthy brokers (URP == 0 and min_replication_factor >= 2)." not in result.verified_preconditions


def test_delete_broker_pvc_rf1_partition_blocked(actions_doc):
    """Per-partition evidence where one partition has RF == 1 (even with URP == 0) blocks."""
    target = ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0)
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
                {"topic": "topic-single", "partition": 0, "replicas": [0], "isr": [0], "offline": False},  # RF == 1!
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "decommissioned": True,
        },
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "blocked_precondition"
    assert any("replication_factor < 2" in f for f in result.failed_preconditions)


def test_delete_broker_pvc_no_surviving_healthy_isr_blocked(actions_doc):
    """Per-partition evidence where the only other ISR replica is on an unhealthy/offline broker blocks."""
    target = ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0)
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "healthy_surviving_brokers": [1],  # broker 2 is degraded/offline
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 2], "isr": [0, 2], "offline": False},  # broker 2 not in healthy_surviving_brokers
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "decommissioned": True,
        },
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "blocked_precondition"
    assert any("no surviving in-sync replica on healthy surviving brokers" in f for f in result.failed_preconditions)


def test_patch_gitops_managed_cr_blocked_under_r3(actions_doc):
    """Live patch of GitOps-synced CR is blocked/redirected under R3."""
    facts = [
        {
            "id": "ksre:fact/drift",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "gitops_managed": True,
            "argo_synced": True,
        },
        {
            "id": "ksre:fact/ownership",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
    ]
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Kafka", name="my-cluster")
    ownership_res = ResolutionResult(
        status="resolved",
        action_verdict="prohibited",
        blocked=True,
        safe_change_target="ksre:resource/gitops-kafka-repo",
        invariants_violated=["ksre:ownership-invariant/R3"],
    )
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/patch-gitops-managed-cr",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership_result=ownership_res,
    )
    assert result.status == "blocked_by_ownership"
    assert result.grants_write_authority is False


def test_omitted_ownership_verdict_does_not_default_to_unblocked(actions_doc):
    """Omitted ownership verdict MUST NOT default to unblocked."""
    facts = [
        {
            "id": "ksre:fact/broker-health",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
            "other_brokers_restarting": False,
            "cluster_brokers_healthy": True,
        },
        {
            "id": "ksre:fact/isr-status",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        plan_revision="rev-1",
    )
    assert result.status != "ready_for_execution"
    assert result.status == "pending_gateway_verification"
    assert any("ownership" in u.lower() for u in result.unverified_checks)


def test_bare_boolean_ownership_clearance_rejected(actions_doc):
    """Bare boolean ownership clearance is rejected."""
    facts = [
        {
            "id": "ksre:fact/broker-health",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
            "other_brokers_restarting": False,
            "cluster_brokers_healthy": True,
        },
        {
            "id": "ksre:fact/isr-status",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership_cleared=True,  # Bare boolean!
        plan_revision="rev-1",
    )
    assert result.status == "pending_gateway_verification"
    assert any("Bare boolean ownership clearance is prohibited" in u or "omitted" in u for u in result.unverified_checks)


def test_unattested_ownership_clearance_rejected(actions_doc):
    """OwnershipClearance with verified_by_gateway=False does not grant readiness."""
    facts = [
        {
            "id": "ksre:fact/broker-health",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
            "other_brokers_restarting": False,
            "cluster_brokers_healthy": True,
        },
        {
            "id": "ksre:fact/isr-status",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    unattested_clearance = OwnershipClearance(
        action_id="ksre:action/restart-broker",
        target=target,
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=False,  # Unattested!
    )
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=unattested_clearance,
        plan_revision="rev-1",
    )
    assert result.status == "pending_gateway_verification"
    assert any("not attested by execution gateway" in u for u in result.unverified_checks)


def test_bound_approval_validation_rejects_invalid(actions_doc):
    """Bare boolean / mismatched target / mismatched revision / mismatched preconditions / expired approval / unattested

    MUST NOT satisfy approval.
    """
    target = ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0)
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1, 2], "isr": [0, 1, 2], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "decommissioned": True,
        },
    ]
    ownership_cleared = OwnershipClearance(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )
    eval_time = "2026-11-29T22:30:00Z"

    # 1. Bare boolean approved_by_human=True rejected
    res1 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approved_by_human=True,
    )
    assert res1.status == "requires_approval"

    # 2. Bare boolean approval=True rejected
    res2 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=True,
    )
    assert res2.status == "requires_approval"

    verified = res1.verified_preconditions

    # 3. Mismatched target in BoundApproval (broker-99 instead of data-broker-0)
    bad_target_approval = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target={"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-99"},
        plan_revision="rev-1",
        preconditions=verified,
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=True,
    )
    res3 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=bad_target_approval,
    )
    assert res3.status == "approval_mismatch"

    # 4. Mismatched plan_revision
    bad_rev_approval = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-999",
        preconditions=verified,
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=True,
    )
    res4 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=bad_rev_approval,
    )
    assert res4.status == "approval_mismatch"

    # 5. Empty approver
    empty_approver = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        preconditions=verified,
        expires_at="2026-11-29T23:00:00Z",
        approver="",  # Empty!
        verified_by_gateway=True,
    )
    res5 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=empty_approver,
    )
    assert res5.status == "approval_mismatch"

    # 6. Mismatched preconditions
    bad_precond_approval = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        preconditions=["unrelated precondition"],
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=True,
    )
    res6 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=bad_precond_approval,
    )
    assert res6.status == "approval_mismatch"

    # 7. Expired approval
    expired_approval = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        preconditions=verified,
        expires_at="2026-11-29T21:00:00Z",  # in the past
        approver="sre-commander",
        verified_by_gateway=True,
    )
    res7 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=expired_approval,
    )
    assert res7.status == "approval_expired"

    # 8. Unattested approval (verified_by_gateway=False)
    unattested_app = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        preconditions=verified,
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=False,  # Unattested!
    )
    res8 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
        approval=unattested_app,
    )
    assert res8.status == "pending_gateway_verification"


def test_positive_path_with_valid_bound_approval_ready(actions_doc):
    """Positive PVC deletion path naming exact PersistentVolumeClaim target, complete per-partition

    survivor evidence, gateway-verified ownership clearance, and gateway-verified BoundApproval.
    """
    target = ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0)
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "orders", "partition": 0, "replicas": [0, 1, 2], "isr": [0, 1, 2], "offline": False},
                {"topic": "users", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "decommissioned": True,
        },
    ]
    ownership_cleared = OwnershipClearance(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )
    eval_time = "2026-11-29T22:30:00Z"

    # First evaluate without approval to inspect verified_preconditions
    pre_res = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
    )
    assert pre_res.status == "requires_approval"
    assert len(pre_res.verified_preconditions) >= 2

    # Provide valid gateway-attested bound approval
    valid_approval = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        preconditions=pre_res.verified_preconditions,
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=True,
    )
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now=eval_time,
        target=target,
        ownership=ownership_cleared,
        approval=valid_approval,
        plan_revision="rev-1",
    )
    assert result.status == "ready_for_execution"
    assert result.grants_write_authority is False


def test_positive_path_lossless_action_ready_without_approval(actions_doc):
    """Positive path for lossless action (restart-broker) with all passing predicates and gateway-attested ownership."""
    facts = [
        {
            "id": "ksre:fact/broker-health",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
            "other_brokers_restarting": False,
            "cluster_brokers_healthy": True,
        },
        {
            "id": "ksre:fact/isr-status",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    ownership_cleared = OwnershipClearance(
        action_id="ksre:action/restart-broker",
        target=target,
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
    )
    assert result.status == "ready_for_execution"
    assert result.grants_write_authority is False
    assert len(result.verified_preconditions) == 3


def test_duplicate_action_id_raises_value_error():
    bad_doc = {
        "version": "0.2.0",
        "namespace": "ksre",
        "actions": [
            {"id": "ksre:action/restart-broker", "action_class": "ksre:action-class/write"},
            {"id": "ksre:action/restart-broker", "action_class": "ksre:action-class/destructive"},
        ],
    }
    with pytest.raises(ValueError, match="Duplicate action id"):
        evaluate_action_preconditions(
            actions_doc=bad_doc,
            action_id="ksre:action/restart-broker",
            observed_facts=[],
            now="2026-11-29T22:30:00Z",
        )


def test_action_blocked_by_ownership(actions_doc):
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/overwrite-ca-secret",
        observed_facts=[],
        now="2026-11-29T22:30:00Z",
        ownership_blocked=True,
    )
    assert result.status == "blocked_by_ownership"
    assert result.grants_write_authority is False
    assert "ksre:ownership-invariant/R1" in result.related_ownership_invariants


def test_stale_facts_fail_preconditions(actions_doc):
    stale_facts = [
        {
            "id": "ksre:fact/cg",
            "evidence_ref": {"collector_id": "ksre:collector/inspect-consumer-group-state"},
            "observed_at": "2026-11-29T21:00:00Z",
            "max_age_seconds": 300,  # 1 hour old, max_age 5 min
        }
    ]
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/reset-consumer-offsets",
        observed_facts=stale_facts,
        now="2026-11-29T22:30:00Z",
    )
    assert result.status == "preconditions_unmet"
    assert "ksre:collector/inspect-consumer-group-state" in result.stale_collectors


def test_evaluate_action_with_bundled_model():
    result = evaluate_action_preconditions(
        actions_doc=None,
        action_id="ksre:action/restart-broker",
        observed_facts=[],
        now="2026-11-29T22:30:00Z",
    )
    assert result.action_id == "ksre:action/restart-broker"
    assert result.status == "preconditions_unmet"
    assert "ksre:collector/inspect-broker-health" in result.required_collectors

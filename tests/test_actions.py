"""Tests for the action risk and precondition evaluator (src/ksre/actions.py)."""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from ksre.actions import (
    action_verdict,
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


def _pod_identity_fact(pod="broker-0", kafka_cluster="kafka-cluster", cluster="prod", namespace="kafka"):
    """A fresh ownership observation of the target Pod that states its Kafka cluster (its strimzi.io/cluster label)."""
    return {
        "id": "ksre:fact/pod-identity",
        "target": {"cluster": cluster, "namespace": namespace, "kind": "Pod", "name": pod},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "ownership_observation": {"kafka_cluster": kafka_cluster},
    }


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
        # The target's Kafka cluster identity observed in cluster-b is cross-cluster evidence too and is ignored.
        _pod_identity_fact(cluster="cluster-b"),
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
    assert result.rejected_evidence == []
    assert "not established" in result.missing_preconditions[0]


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
        observed_facts=facts + [_pod_identity_fact()],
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
        observed_facts=[health_fact, urp_0, urp_3, _pod_identity_fact()],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    res_ba = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=[health_fact, urp_3, urp_0, _pod_identity_fact()],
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
        observed_facts=facts + [_pod_identity_fact()],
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
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 2,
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
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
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
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    for gate in ("tool-execution", "proposal"):
        payload = action_verdict(result, gate)
        assert payload["verdict"] == "block"
        assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/ownership-violation"]


def test_patch_gitops_managed_cr_telemetry_r3_is_an_ownership_block(actions_doc):
    """Fresh GitOps telemetry records R3 without a supplied ownership decision, and that is a block."""
    facts = [
        {
            "id": "ksre:fact/drift",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "gitops_managed": True,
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
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/patch-gitops-managed-cr",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert result.status == "blocked_precondition"
    assert result.failure_basis == "ownership-invariant"
    assert any("R3" in item for item in result.failed_preconditions)
    for gate in ("tool-execution", "proposal"):
        payload = action_verdict(result, gate)
        assert payload["verdict"] == "block"
        assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/ownership-violation"]
        assert "redirect_target" not in payload["violations"][0]


def test_gitops_evidence_of_another_kafka_cr_does_not_record_r3(actions_doc):
    """A target with no GitOps determination stays missing-precondition when another Kafka CR in the namespace is GitOps-managed."""
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Kafka", name="my-cluster")
    ownership = {
        "id": "ksre:fact/ownership",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
    }
    undetermined = {
        "id": "ksre:fact/drift",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
    }
    other_cr = {
        "id": "ksre:fact/other-drift",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "other-cluster"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "gitops_managed": True,
        "argo_synced": True,
    }
    wrong_collector = {
        "id": "ksre:fact/ownership-flag",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "gitops_managed": True,
    }

    def evaluate(facts):
        return evaluate_action_preconditions(
            actions_doc=actions_doc,
            action_id="ksre:action/patch-gitops-managed-cr",
            observed_facts=facts,
            now="2026-11-29T22:30:00Z",
            target=target,
        )

    for facts in ([ownership, undetermined], [ownership, undetermined, other_cr, wrong_collector]):
        result = evaluate(facts)
        assert result.status == "pending_gateway_verification"
        assert result.failure_basis == ""
        assert result.failed_preconditions == []
        for gate in ("tool-execution", "proposal"):
            payload = action_verdict(result, gate)
            assert payload["verdict"] == ("block" if gate == "tool-execution" else "repair")
            assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/missing-precondition"]


def test_gitops_evidence_of_the_same_name_in_another_group_does_not_record_r3(actions_doc):
    """A target in kafka.strimzi.io stays missing-precondition when the same name is GitOps-managed in another group."""
    target = {
        "cluster": "prod",
        "namespace": "kafka",
        "kind": "Kafka",
        "name": "my-cluster",
        "api_group": "kafka.strimzi.io",
    }
    ownership = {
        "id": "ksre:fact/ownership",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster", "api_group": "kafka.strimzi.io"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
    }
    undetermined = {
        "id": "ksre:fact/drift",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster", "api_group": "kafka.strimzi.io"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
    }
    other_group = {
        "id": "ksre:fact/other-group-drift",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "my-cluster", "api_group": "operator.example.com"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "gitops_managed": True,
    }

    def evaluate(facts):
        return evaluate_action_preconditions(
            actions_doc=actions_doc,
            action_id="ksre:action/patch-gitops-managed-cr",
            observed_facts=facts,
            now="2026-11-29T22:30:00Z",
            target=target,
        )

    for facts in ([ownership, undetermined], [ownership, undetermined, other_group]):
        result = evaluate(facts)
        assert result.status == "pending_gateway_verification"
        assert result.failure_basis == ""
        for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
            payload = action_verdict(result, gate)
            assert payload["verdict"] == verdict
            assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/missing-precondition"]

    same_group = dict(other_group, id="ksre:fact/same-group-drift")
    same_group["target"] = dict(same_group["target"], api_group="kafka.strimzi.io")
    recorded = evaluate([ownership, same_group])
    assert recorded.status == "blocked_precondition"
    assert recorded.failure_basis == "ownership-invariant"
    for gate in ("tool-execution", "proposal"):
        payload = action_verdict(recorded, gate)
        assert payload["verdict"] == "block"
        assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/ownership-violation"]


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
        observed_facts=facts + [_pod_identity_fact()],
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
        observed_facts=facts + [_pod_identity_fact()],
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
        observed_facts=facts + [_pod_identity_fact()],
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
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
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
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 2,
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
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
        observed_facts=facts + [_pod_identity_fact()],
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
    )
    assert result.status == "ready_for_execution"
    assert result.grants_write_authority is False
    # the three precondition checks and the Kafka cluster identity precondition the model states
    assert len(result.verified_preconditions) == 4
    assert any("Kafka cluster identity of the target Pod is established" in p for p in result.verified_preconditions)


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


def test_broker_9_decommissioned_pod_does_not_verify_broker_0_pvc(actions_doc):
    """Broker 9's decommissioned pod in the same namespace does NOT verify decommissioning for broker 0's PVC."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker-9",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-9"},  # Broker 9, NOT broker 0!
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 9,
            "kafka_cluster": "kafka-cluster",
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
    assert "Target broker has been decommissioned or replaced in Strimzi KafkaNodePool specification." not in result.verified_preconditions
    assert any("Broker decommissioned or replaced check unverified for target broker 0" in u for u in result.unverified_checks)


def test_partition_inventory_cross_namespace_and_cross_kafka_cr_rejected(actions_doc):
    """Partition inventory from a different Kafka CR in another namespace or same namespace does NOT verify PVC survival."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    # 1. Cross-namespace Kafka CR
    facts_cross_ns = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr-cross-ns",
            "target": {"cluster": "prod", "namespace": "other-ns", "kind": "Kafka", "name": "kafka-cluster"},  # other-ns!
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
            "decommissioned": True,
        },
    ]
    res1 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts_cross_ns,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    # The cross-namespace collector evidence is rejected so collector is missing
    assert res1.status == "preconditions_unmet"
    assert "ksre:collector/inspect-isr-status" not in res1.evidence_present

    # 2. Same namespace but different Kafka CR
    facts_diff_cr = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr-diff-cr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "different-kafka-cr"},  # different CR!
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "different-kafka-cr",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
            "decommissioned": True,
        },
    ]
    res2 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts_diff_cr,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert res2.status == "preconditions_unmet"
    assert "ksre:collector/inspect-isr-status" not in res2.evidence_present


def test_missing_pvc_broker_kafka_binding_leaves_unverified(actions_doc):
    """Unresolved / missing PVC -> broker -> Kafka CR binding leaves decommissioning and PVC survival unverified."""
    # Target missing kafka_cluster and broker_id
    target_unbound = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
    )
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
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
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
    res = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target_unbound,
    )
    assert res.status == "pending_gateway_verification"
    assert any("requires target with explicit non-empty kafka_cluster" in u for u in res.unverified_checks)
    assert "All partition replicas hosted on target broker have in-sync copies on remaining healthy brokers (URP == 0 and min_replication_factor >= 2)." not in res.verified_preconditions
    assert "Target broker has been decommissioned or replaced in Strimzi KafkaNodePool specification." not in res.verified_preconditions


def test_order_independent_conflicting_peer_health_for_broker_restart(actions_doc):
    """Two fresh observations disagreeing on cluster/peer health leave broker-restart peer health unverified in both orders."""
    target = ActionTarget(cluster="prod", namespace="kafka", kind="Pod", name="broker-0")
    base_facts = [
        {
            "id": "ksre:fact/pod",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "phase": "Running",
            "containers_ready": True,
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "urp_count": 0,
        },
    ]
    obs_healthy = {
        "id": "ksre:fact/health-ok",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-1"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:26:00Z",
        "max_age_seconds": 600,
        "cluster_brokers_healthy": True,
        "other_brokers_restarting": False,
        "kafka_cluster": "kafka-cluster",
    }
    obs_unhealthy = {
        "id": "ksre:fact/health-bad",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-2"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:27:00Z",
        "max_age_seconds": 600,
        "cluster_brokers_healthy": False,
        "kafka_cluster": "kafka-cluster",
    }

    # Order 1: [obs_healthy, obs_unhealthy]
    res1 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=base_facts + [_pod_identity_fact(), obs_healthy, obs_unhealthy],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    # Order 2: [obs_unhealthy, obs_healthy]
    res2 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/restart-broker",
        observed_facts=base_facts + [_pod_identity_fact(), obs_unhealthy, obs_healthy],
        now="2026-11-29T22:30:00Z",
        target=target,
    )

    assert res1.status == "pending_gateway_verification"
    assert res2.status == "pending_gateway_verification"
    assert res1.verified_preconditions == res2.verified_preconditions
    assert res1.unverified_checks == res2.unverified_checks
    assert any("Contradictory observations for cluster broker health" in u for u in res1.unverified_checks)
    assert "No other broker in the cluster is restarting or in a degraded state." not in res1.verified_preconditions
    assert "No other broker in the cluster is restarting or in a degraded state." not in res2.verified_preconditions


def test_pvc_survival_inventory_count_mismatch_unverified(actions_doc):
    """hosted_partition_count == 2 with only 1 partition listed leaves survivor check unverified."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 2,  # Declared 2, but only 1 listed!
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    assert any("count mismatch: declared hosted_partition_count is 2, but found 1" in u for u in result.unverified_checks)


def test_pvc_survival_duplicate_partition_entries_unverified(actions_doc):
    """hosted_partition_count == 2 with duplicate (topic, partition) entries leaves survivor check unverified."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 2,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-dup", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
                {"topic": "topic-dup", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},  # duplicate!
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    assert any("Duplicate partition entry ('topic-dup', 0)" in u for u in result.unverified_checks)


def test_pvc_survival_isr_absent_from_replicas_unverified(actions_doc):
    """Proposed surviving ISR member absent from replicas assignment leaves survivor check unverified."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-inconsistent", "partition": 0, "replicas": [0], "isr": [0, 1], "offline": False},  # broker 1 in isr but not in replicas!
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    assert any("ISR member(s) ['1'] not in replicas" in u for u in result.unverified_checks)


def test_pvc_survival_omitted_target_broker_id_unverified(actions_doc):
    """Partition inventory omitting target_broker_id leaves survivor check unverified."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            # target_broker_id is OMITTED!
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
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
    assert any("Partition inventory for target broker 0 is missing" in u for u in result.unverified_checks)


def test_approval_and_ownership_broker_identity_binding(actions_doc):
    """Approval or ownership omitting/mismatching broker_id or kafka_cluster does NOT grant readiness."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="kafka-cluster",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "kafka-cluster"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "kafka-cluster",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "topic-a", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "kafka-cluster",
            "decommissioned": True,
        },
    ]

    # 1. Ownership missing broker_id
    ownership_bad_bid = OwnershipClearance(
        action_id="ksre:action/delete-broker-pvc",
        target=ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", kafka_cluster="kafka-cluster"),
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )
    res1 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=ownership_bad_bid,
        plan_revision="rev-1",
    )
    assert res1.status == "pending_gateway_verification"
    assert any("Ownership clearance target mismatch on broker_id" in u for u in res1.unverified_checks)

    # 2. Ownership missing kafka_cluster
    ownership_bad_kc = OwnershipClearance(
        action_id="ksre:action/delete-broker-pvc",
        target=ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=0),
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )
    res2 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=ownership_bad_kc,
        plan_revision="rev-1",
    )
    assert res2.status == "pending_gateway_verification"
    assert any("Ownership clearance target mismatch on kafka_cluster" in u for u in res2.unverified_checks)

    # 3. Approval mismatching broker_id
    valid_ownership = OwnershipClearance(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )
    check_pre = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=valid_ownership,
        plan_revision="rev-1",
    )
    assert check_pre.status == "requires_approval"

    approval_bad_bid = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=ActionTarget(cluster="prod", namespace="kafka", kind="PersistentVolumeClaim", name="data-broker-0", broker_id=9, kafka_cluster="kafka-cluster"),
        plan_revision="rev-1",
        preconditions=check_pre.verified_preconditions,
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=True,
    )
    res3 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=valid_ownership,
        plan_revision="rev-1",
        approval=approval_bad_bid,
    )
    assert res3.status == "approval_mismatch"


def test_distinct_pod_without_kafka_cluster_leaves_decommissioning_unverified(actions_doc):
    """Health observation for analytics-0 pod without kafka_cluster does not verify payments broker 0 decommissioning."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="payments",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "payments",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "payments"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "payments",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "orders", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            # analytics-0 pod in same namespace with NO kafka_cluster
            "id": "ksre:fact/analytics-pod",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "analytics-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "decommissioned": True,
        },
    ]
    res = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert res.status == "pending_gateway_verification"
    assert "Target broker has been decommissioned or replaced in Strimzi KafkaNodePool specification." not in res.verified_preconditions
    assert any("Broker decommissioned or replaced check unverified for target broker 0" in u for u in res.unverified_checks)


def test_conflicting_pvc_storage_bindings_unverified_in_both_orders(actions_doc):
    """Two fresh storage observations assigning same PVC to brokers 0 and 9 leave both predicates unverified in both orders."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="payments",
    )
    storage_obs_0 = {
        "id": "ksre:fact/storage-0",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
    }
    storage_obs_9 = {
        "id": "ksre:fact/storage-9",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:26:00Z",
        "max_age_seconds": 600,
        "broker_id": 9,
        "kafka_cluster": "payments",
    }
    isr_fact = {
        "id": "ksre:fact/isr",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "payments"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "kafka_cluster": "payments",
        "urp_count": 0,
        "complete_partition_inventory": True,
        "target_broker_id": 0,
        "hosted_partition_count": 1,
        "healthy_surviving_brokers": [1, 2],
        "partitions": [
            {"topic": "orders", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
        ],
    }
    broker_fact = {
        "id": "ksre:fact/broker",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
        "decommissioned": True,
    }

    # Order 1: [storage_obs_0, storage_obs_9]
    res1 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_obs_0, storage_obs_9, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    # Order 2: [storage_obs_9, storage_obs_0]
    res2 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_obs_9, storage_obs_0, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )

    assert res1.status == res2.status == "pending_gateway_verification"
    assert res1.verified_preconditions == res2.verified_preconditions == []
    assert any("Conflicting PVC to broker bindings" in u for u in res1.unverified_checks)
    assert any("Conflicting PVC to broker bindings" in u for u in res2.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res1.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res2.unverified_checks)


def test_inconsistent_kafka_cr_name_vs_label_rejected(actions_doc):
    """Kafka CR observation where resource name (analytics) and kafka_cluster (payments) disagree is rejected."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="payments",
    )
    storage_fact = {
        "id": "ksre:fact/storage",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
    }
    inconsistent_isr = {
        "id": "ksre:fact/isr-inconsistent",
        # Resource name is analytics, but kafka_cluster field is payments!
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "analytics"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "kafka_cluster": "payments",
        "urp_count": 0,
        "complete_partition_inventory": True,
        "target_broker_id": 0,
        "hosted_partition_count": 1,
        "healthy_surviving_brokers": [1, 2],
        "partitions": [
            {"topic": "orders", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
        ],
    }
    broker_fact = {
        "id": "ksre:fact/broker",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
        "decommissioned": True,
    }

    res = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_fact, inconsistent_isr, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    # The inconsistent ISR telemetry is disqualified/filtered out, making inspect-isr-status missing
    assert res.status == "preconditions_unmet"
    assert "ksre:collector/inspect-isr-status" not in res.evidence_present
    assert any("inspect-isr-status" in m for m in res.missing_preconditions)


def test_omitted_broker_id_on_action_target_leaves_unverified(actions_doc):
    """Omitting broker_id from ActionTarget leaves both decommissioning and survivor predicates unverified."""
    # target names data-broker-0 (ends in -0) but broker_id is omitted (None)
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=None,
        kafka_cluster="payments",
    )
    facts = [
        {
            "id": "ksre:fact/storage",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "payments",
        },
        {
            "id": "ksre:fact/isr",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "payments"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "kafka_cluster": "payments",
            "urp_count": 0,
            "complete_partition_inventory": True,
            "target_broker_id": 0,
            "hosted_partition_count": 1,
            "healthy_surviving_brokers": [1, 2],
            "partitions": [
                {"topic": "orders", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
            ],
        },
        {
            "id": "ksre:fact/broker",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
            "broker_id": 0,
            "kafka_cluster": "payments",
            "decommissioned": True,
        },
    ]

    res = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert res.status == "pending_gateway_verification"
    assert res.verified_preconditions == []
    assert any("Action delete-broker-pvc requires target with explicit non-null broker_id" in u for u in res.unverified_checks)


def test_conflicting_kafka_deployments_on_same_pvc_both_orders(actions_doc):
    """Two fresh storage records for exact same PVC and broker 0 naming payments vs analytics leave predicates unverified in both orders."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="payments",
    )
    storage_payments = {
        "id": "ksre:fact/storage-payments",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
    }
    storage_analytics = {
        "id": "ksre:fact/storage-analytics",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:26:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "analytics",
    }
    isr_fact = {
        "id": "ksre:fact/isr",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "payments"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "kafka_cluster": "payments",
        "urp_count": 0,
        "complete_partition_inventory": True,
        "target_broker_id": 0,
        "hosted_partition_count": 1,
        "healthy_surviving_brokers": [1, 2],
        "partitions": [
            {"topic": "orders", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
        ],
    }
    broker_fact = {
        "id": "ksre:fact/broker",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
        "decommissioned": True,
    }

    # Order 1: [storage_payments, storage_analytics]
    res1 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_payments, storage_analytics, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    # Order 2: [storage_analytics, storage_payments]
    res2 = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_analytics, storage_payments, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )

    assert res1.status == res2.status == "pending_gateway_verification"
    assert res1.verified_preconditions == res2.verified_preconditions == []
    assert any("Conflicting PVC to broker bindings" in u for u in res1.unverified_checks)
    assert any("Conflicting PVC to broker bindings" in u for u in res2.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res1.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res2.unverified_checks)


def test_single_storage_record_with_internal_broker_id_conflict(actions_doc):
    """Single storage record with internal broker_id conflict (top-level vs target) poisons binding."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="payments",
    )
    isr_fact = {
        "id": "ksre:fact/isr",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "payments"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "kafka_cluster": "payments",
        "urp_count": 0,
        "complete_partition_inventory": True,
        "target_broker_id": 0,
        "hosted_partition_count": 1,
        "healthy_surviving_brokers": [1, 2],
        "partitions": [
            {"topic": "orders", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
        ],
    }
    broker_fact = {
        "id": "ksre:fact/broker",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
        "decommissioned": True,
    }

    # Case A: top-level broker_id=0 vs target.broker_id=9
    storage_conflict_a = {
        "id": "ksre:fact/storage-conflict-a",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0", "broker_id": 9},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
    }
    res_a = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_conflict_a, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert res_a.status == "pending_gateway_verification"
    assert res_a.verified_preconditions == []
    assert any("Internal broker_id contradiction" in u for u in res_a.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res_a.unverified_checks)

    # Case B: top-level broker_id=9 vs target.broker_id=0
    storage_conflict_b = {
        "id": "ksre:fact/storage-conflict-b",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0", "broker_id": 0},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 9,
        "kafka_cluster": "payments",
    }
    res_b = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_conflict_b, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert res_b.status == "pending_gateway_verification"
    assert res_b.verified_preconditions == []
    assert any("Internal broker_id contradiction" in u for u in res_b.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res_b.unverified_checks)

    # Case C: conflicting kafka_cluster at top-level vs target
    storage_conflict_kc = {
        "id": "ksre:fact/storage-conflict-kc",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0", "kafka_cluster": "analytics"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
    }
    res_kc = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=[storage_conflict_kc, isr_fact, broker_fact],
        now="2026-11-29T22:30:00Z",
        target=target,
    )
    assert res_kc.status == "pending_gateway_verification"
    assert res_kc.verified_preconditions == []
    assert any("Internal kafka_cluster contradiction" in u for u in res_kc.unverified_checks)
    assert any("unresolved PVC-to-broker binding" in u for u in res_kc.unverified_checks)


def test_unrelated_pvc_storage_record_does_not_break_positive_case(actions_doc):
    """Adding a fresh storage record for a different PVC in the same namespace leaves the positive case passing."""
    target = ActionTarget(
        cluster="prod",
        namespace="kafka",
        kind="PersistentVolumeClaim",
        name="data-broker-0",
        broker_id=0,
        kafka_cluster="payments",
    )
    # Valid storage record for target PVC
    target_pvc_storage = {
        "id": "ksre:fact/storage-target",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
    }
    # Unrelated storage record for a different PVC in same namespace
    unrelated_pvc_storage = {
        "id": "ksre:fact/storage-unrelated",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "PersistentVolumeClaim", "name": "data-analytics-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "analytics",
    }
    isr_fact = {
        "id": "ksre:fact/isr",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "payments"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "kafka_cluster": "payments",
        "urp_count": 0,
        "complete_partition_inventory": True,
        "target_broker_id": 0,
        "hosted_partition_count": 2,
        "healthy_surviving_brokers": [1, 2],
        "partitions": [
            {"topic": "orders", "partition": 0, "replicas": [0, 1, 2], "isr": [0, 1, 2], "offline": False},
            {"topic": "users", "partition": 0, "replicas": [0, 1], "isr": [0, 1], "offline": False},
        ],
    }
    broker_fact = {
        "id": "ksre:fact/broker",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
        "observed_at": "2026-11-29T22:25:00Z",
        "max_age_seconds": 600,
        "broker_id": 0,
        "kafka_cluster": "payments",
        "decommissioned": True,
    }
    ownership_cleared = OwnershipClearance(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        verdict="cleared",
        verified_by_gateway=True,
    )

    all_facts = [target_pvc_storage, unrelated_pvc_storage, isr_fact, broker_fact]

    # Pre-check without approval
    res_pre = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=all_facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=ownership_cleared,
        plan_revision="rev-1",
    )
    assert res_pre.status == "requires_approval"
    assert len(res_pre.verified_preconditions) >= 2
    assert "All partition replicas hosted on target broker have in-sync copies on remaining healthy brokers (URP == 0 and min_replication_factor >= 2)." in res_pre.verified_preconditions
    assert "Zero partitions on the target broker are without a surviving in-sync replica elsewhere (zero single-replica or offline partitions)." in res_pre.verified_preconditions
    assert "Target broker has been decommissioned or replaced in Strimzi KafkaNodePool specification." in res_pre.verified_preconditions

    # Positive check with valid BoundApproval
    approval = BoundApproval(
        action_id="ksre:action/delete-broker-pvc",
        target=target,
        plan_revision="rev-1",
        preconditions=res_pre.verified_preconditions,
        expires_at="2026-11-29T23:00:00Z",
        approver="sre-commander",
        verified_by_gateway=True,
    )
    res = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=all_facts,
        now="2026-11-29T22:30:00Z",
        target=target,
        ownership=ownership_cleared,
        approval=approval,
        plan_revision="rev-1",
    )
    assert res.status == "ready_for_execution"
    assert res.grants_write_authority is False




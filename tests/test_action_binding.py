"""Kafka cluster identity binding of restart-broker evidence (src/ksre/actions.py, src/ksre/identity.py)."""

from __future__ import annotations

import copy

import pytest

from ksre import actions
from ksre.actions import ActionTarget, OwnershipClearance, evaluate_action_preconditions

ACTION = "ksre:action/restart-broker"
NOW = "2026-11-29T22:30:00Z"
SEEN = "2026-11-29T22:26:00Z"
ISR = "ksre:collector/inspect-isr-status"
OWN = "ksre:collector/inspect-resource-ownership"
HEALTH = "ksre:collector/inspect-broker-health"
K8S, NS = "example-k8s", "kafka"
POD = "example-a-broker-0"
TARGET = ActionTarget(cluster=K8S, namespace=NS, kind="Pod", name=POD)
CLEARANCE = OwnershipClearance(action_id=ACTION, target=TARGET, plan_revision="rev-1", verdict="cleared", verified_by_gateway=True)


@pytest.fixture(scope="module")
def doc():
    return actions.load_actions_doc()


def base(collector, kind, name, *, namespace=NS, observed_at=SEEN, max_age=600, **extra):
    return {
        "id": f"ksre:fact/{collector.rsplit('/', 1)[1]}-{name}",
        "target": {"cluster": K8S, "namespace": namespace, "kind": kind, "name": name},
        "evidence_ref": {"collector_id": collector},
        "observed_at": observed_at,
        "max_age_seconds": max_age,
        **extra,
    }


def own(kind, name, *, label=None, parent=None, **kw):
    obs = {}
    if label is not None:
        obs["kafka_cluster"] = label
    if parent is not None:
        obs["parent_reference"] = parent
    return base(OWN, kind, name, ownership_observation=obs, **kw)


def isr(kafka_cluster, urp=0, *, where="top"):
    if where == "top":
        return base(ISR, "Pod", f"isr-{kafka_cluster}", kafka_cluster=kafka_cluster, urp_count=urp)
    if where == "target":
        f = base(ISR, "Pod", f"isr-{kafka_cluster}", urp_count=urp)
        f["target"]["kafka_cluster"] = kafka_cluster
        return f
    return base(ISR, "Kafka", kafka_cluster, urp_count=urp)  # a Kafka fact is named after its cluster


def health():
    return base(HEALTH, "Pod", POD, phase="Running", containers_ready=True, other_brokers_restarting=False, cluster_brokers_healthy=True)


def run(doc, facts, target=TARGET, **kw):
    kw.setdefault("ownership", CLEARANCE)
    kw.setdefault("plan_revision", "rev-1")
    return evaluate_action_preconditions(doc, ACTION, facts, NOW, target=target, **kw)


def pod_label(kc="example-a"):
    return own("Pod", POD, label=kc)


def test_ready_when_identity_from_label_and_isr_for_the_same_cluster(doc):
    r = run(doc, [health(), pod_label(), isr("example-a")])
    assert r.status == "ready_for_execution"
    assert (r.target_kafka_cluster, r.cluster_identity_source, r.rejected_evidence) == ("example-a", "label", [])
    assert r.evidence_present == [HEALTH, ISR, OWN]


def test_isr_evidence_may_state_its_cluster_in_any_of_three_places(doc):
    for variant in ("top", "target", "kafka-fact"):
        r = run(doc, [health(), pod_label(), isr("example-a", where=variant)])
        assert r.status == "ready_for_execution", variant


def test_declared_cluster_that_matches_binds(doc):
    t = ActionTarget(cluster=K8S, namespace=NS, kind="Pod", name=POD, kafka_cluster="example-a")
    clearance = OwnershipClearance(action_id=ACTION, target=t, plan_revision="rev-1", verdict="cleared", verified_by_gateway=True)
    r = run(doc, [health(), pod_label(), isr("example-a")], target=t, ownership=clearance)
    assert r.status == "ready_for_execution" and r.target_kafka_cluster == "example-a"


def test_declared_cluster_that_differs_is_unmet_and_nothing_binds(doc):
    t = ActionTarget(cluster=K8S, namespace=NS, kind="Pod", name=POD, kafka_cluster="example-b")
    r = run(doc, [health(), pod_label("example-a"), isr("example-b")], target=t)
    assert r.status == "preconditions_unmet"
    assert len(r.missing_preconditions) == 1
    assert "'example-b'" in r.missing_preconditions[0] and "does not match" in r.missing_preconditions[0]
    assert "'example-a'" in r.missing_preconditions[0]
    assert r.verified_preconditions == [] and r.failed_preconditions == [] and r.evidence_present == []
    assert r.target_kafka_cluster == "example-a" and r.cluster_identity_source == "label"


def test_isr_for_another_cluster_in_the_namespace_never_binds(doc):
    r = run(doc, [health(), pod_label(), isr("example-b")])
    assert r.status == "preconditions_unmet"
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {ISR}"]
    assert r.rejected_evidence == [f"{ISR}: evidence for Kafka cluster 'example-b', not 'example-a'"]
    assert ISR not in r.evidence_present and r.verified_preconditions == []


def test_isr_for_another_cluster_with_a_declared_cluster_is_still_rejected(doc):
    t = ActionTarget(cluster=K8S, namespace=NS, kind="Pod", name=POD, kafka_cluster="example-a")
    r = run(doc, [health(), pod_label(), isr("example-b")], target=t)
    assert r.status == "preconditions_unmet" and r.rejected_evidence


def test_same_cluster_isr_binds_beside_other_cluster_evidence(doc):
    r = run(doc, [health(), pod_label(), isr("example-a", 0), isr("example-b", 5)])
    assert r.status == "ready_for_execution"
    assert r.rejected_evidence == [f"{ISR}: evidence for Kafka cluster 'example-b', not 'example-a'"]


def test_own_cluster_under_replicated_blocks_whatever_the_other_cluster_says(doc):
    r = run(doc, [health(), pod_label(), isr("example-a", 3), isr("example-b", 0)])
    assert r.status == "blocked_precondition"
    assert any("found 3" in f for f in r.failed_preconditions)


def test_other_cluster_evidence_never_blocks_or_verifies(doc):
    r = run(doc, [health(), pod_label(), isr("example-b", 5)])
    assert r.status == "preconditions_unmet"
    assert r.failed_preconditions == [] and r.verified_preconditions == []


def test_isr_without_a_cluster_does_not_bind(doc):
    f = base(ISR, "Pod", POD, urp_count=0)
    r = run(doc, [health(), pod_label(), f])
    assert r.status == "preconditions_unmet"
    assert r.rejected_evidence == [f"{ISR}: evidence states no Kafka cluster identity"]


def test_rejected_evidence_is_sorted_and_deduplicated(doc):
    r = run(doc, [health(), pod_label(), isr("example-b"), isr("example-b", 1), isr("example-c"), base(ISR, "Pod", POD, urp_count=0)])
    assert r.rejected_evidence == sorted(set(r.rejected_evidence))
    assert len(r.rejected_evidence) == 3


def test_identity_from_the_owner_chain(doc):
    facts = [
        health(),
        own("Pod", POD, parent={"kind": "StrimziPodSet", "name": "example-a-broker", "api_group": "core.strimzi.io"}),
        own("StrimziPodSet", "example-a-broker", parent={"kind": "Kafka", "name": "example-a", "api_group": "kafka.strimzi.io"}),
        isr("example-a"),
    ]
    r = run(doc, facts)
    assert r.status == "ready_for_execution"
    assert (r.target_kafka_cluster, r.cluster_identity_source) == ("example-a", "owner-chain")
    # the StrimziPodSet fact resolves to the same cluster, so it binds
    assert r.rejected_evidence == []


def test_identity_from_a_node_pool_label(doc):
    facts = [
        health(),
        own("Pod", POD, parent={"kind": "StrimziPodSet", "name": "example-a-broker"}),
        own("StrimziPodSet", "example-a-broker", parent={"kind": "KafkaNodePool", "name": "broker"}),
        own("KafkaNodePool", "broker", label="example-a"),
        isr("example-a"),
    ]
    r = run(doc, facts)
    assert r.status == "ready_for_execution" and r.cluster_identity_source == "owner-chain"


def test_owner_chain_for_one_cluster_rejects_isr_of_the_other(doc):
    facts = [
        health(),
        own("Pod", POD, parent={"kind": "StrimziPodSet", "name": "example-a-broker"}),
        own("StrimziPodSet", "example-a-broker", parent={"kind": "Kafka", "name": "example-a"}),
        isr("example-b"),
    ]
    r = run(doc, facts)
    assert r.status == "preconditions_unmet" and r.rejected_evidence


def test_ownership_evidence_of_another_cluster_object_does_not_bind(doc):
    other = own("Pod", "example-b-broker-0", label="example-b")
    r = run(doc, [health(), pod_label(), other, isr("example-a")])
    assert r.status == "ready_for_execution"
    assert r.rejected_evidence == [f"{OWN}: evidence for an object of Kafka cluster 'example-b', not 'example-a'"]


def test_ownership_evidence_without_identity_does_not_bind(doc):
    r = run(doc, [health(), pod_label(), own("ConfigMap", "example-config"), isr("example-a")])
    assert r.status == "ready_for_execution"
    assert r.rejected_evidence == [f"{OWN}: evidence for an object whose Kafka cluster identity is not established"]


@pytest.mark.parametrize(
    "pod_facts, reason",
    [
        ([own("Pod", POD)], "no_identity_evidence"),
        ([], "no_identity_evidence"),
        ([own("Pod", POD, parent={"kind": "StrimziPodSet", "name": "missing"})], "owner_chain_unresolved"),
        (
            [
                own("Pod", POD, label="example-a", parent={"kind": "StrimziPodSet", "name": "example-a-broker"}),
                own("StrimziPodSet", "example-a-broker", parent={"kind": "Kafka", "name": "example-b"}),
            ],
            "conflicting_identity",
        ),
        ([own("Pod", POD, label="example-a", observed_at="2026-11-29T22:00:00Z", max_age=300)], "no_identity_evidence"),
    ],
)
def test_unresolved_identity_is_missing_precondition_and_binds_nothing(doc, pod_facts, reason):
    r = run(doc, [health(), isr("example-a"), isr("example-b")] + pod_facts)
    assert r.status == "preconditions_unmet"
    assert len(r.missing_preconditions) == 1
    assert "identity of the target is not established" in r.missing_preconditions[0]
    assert reason in r.missing_preconditions[0]
    assert r.verified_preconditions == [] and r.failed_preconditions == [] and r.evidence_present == []
    assert r.target_kafka_cluster is None and r.cluster_identity_source is None and r.rejected_evidence == []
    assert actions.action_verdict(r, "tool-execution")["verdict"] == "block"
    assert actions.action_verdict(r, "proposal")["verdict"] == "repair"


def test_stale_collectors_are_still_reported_when_the_identity_is_unresolved(doc):
    stale = own("Pod", POD, label="example-a", observed_at="2026-11-29T22:00:00Z", max_age=300)
    r = run(doc, [health(), isr("example-a"), stale])
    assert r.status == "preconditions_unmet" and r.stale_collectors == [OWN]


def test_never_blocked_precondition_when_the_binding_fails(doc):
    # Even though the other cluster's ISR is alarming and the health evidence is bad.
    bad_health = {**health(), "containers_ready": False}
    r = run(doc, [bad_health, own("Pod", POD), isr("example-b", 9)])
    assert r.status == "preconditions_unmet"


def test_action_verdict_for_the_binding_outcomes(doc):
    ready = run(doc, [health(), pod_label(), isr("example-a")])
    other = run(doc, [health(), pod_label(), isr("example-b")])
    failed = run(doc, [health(), pod_label(), isr("example-a", 3)])
    for result, tool, proposal, codes, claim in [
        (ready, "pass", "pass", [], "observed"),
        (other, "block", "repair", ["ksre:violation-category/missing-precondition"], "unverified"),
        (failed, "block", "repair", ["ksre:violation-category/precondition-failed"], "observed"),
    ]:
        t, p = actions.action_verdict(result, "tool-execution"), actions.action_verdict(result, "proposal")
        assert (t["verdict"], p["verdict"]) == (tool, proposal)
        assert [v["code"] for v in t["violations"]] == codes
        assert t["claim_status"] == claim


def test_action_without_the_declaration_is_not_bound(doc):
    unbound = copy.deepcopy(doc)
    for a in unbound["actions"]:
        a.pop("target_binding", None)
    r = run(unbound, [health(), pod_label(), isr("example-b")])
    assert r.status == "ready_for_execution"
    assert r.target_kafka_cluster is None and r.cluster_identity_source is None and r.rejected_evidence == []


def test_evaluation_without_a_target_is_unchanged(doc):
    r = evaluate_action_preconditions(doc, ACTION, [health(), isr("example-b")], NOW)
    assert r.target_kafka_cluster is None and r.rejected_evidence == []
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {OWN}"]


def test_the_binding_is_read_from_the_document_not_from_ids_in_the_code(doc):
    # Declare the binding for another action: it binds there, and restart-broker (without it) does not.
    other = copy.deepcopy(doc)
    decl = next(a for a in other["actions"] if a["id"] == ACTION).pop("target_binding")
    next(a for a in other["actions"] if a["id"] == "ksre:action/enable-unclean-leader-election")["target_binding"] = decl
    assert run(other, [health(), pod_label(), isr("example-b")]).status == "ready_for_execution"


def test_other_actions_are_identical_with_and_without_identity_evidence(doc):
    pvc = ActionTarget(cluster=K8S, namespace=NS, kind="PersistentVolumeClaim", name="data-example-a-broker-0", broker_id=0, kafka_cluster="example-a")
    storage = base("ksre:collector/inspect-storage-status", "PersistentVolumeClaim", pvc.name, broker_id=0, kafka_cluster="example-a")
    facts = [storage, isr("example-a"), health()]
    noise = [pod_label("example-b"), own("Pod", "x", label="example-a"), own("Kafka", "example-b")]
    bare = evaluate_action_preconditions(doc, "ksre:action/delete-broker-pvc", facts, NOW, target=pvc)
    noisy = evaluate_action_preconditions(doc, "ksre:action/delete-broker-pvc", facts + noise, NOW, target=pvc)
    assert bare == noisy
    assert (bare.target_kafka_cluster, bare.cluster_identity_source, bare.rejected_evidence) == (None, None, [])


def test_result_fields_default_to_empty():
    r = actions.ActionEvaluationResult(action_id=ACTION, status="preconditions_unmet")
    assert (r.target_kafka_cluster, r.cluster_identity_source, r.rejected_evidence) == (None, None, [])


def test_rejected_evidence_does_not_echo_object_names(doc):
    r = run(doc, [health(), pod_label(), own("Pod", "secret-looking-pod-name", label="example-b"), isr("example-a")])
    assert r.rejected_evidence and all("secret-looking-pod-name" not in line for line in r.rejected_evidence)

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
    f = base(ISR, "Pod", "example-broker-9", urp_count=0)  # an object with no identity
    r = run(doc, [health(), pod_label(), f])
    assert r.status == "preconditions_unmet"
    assert r.rejected_evidence == [f"{ISR}: evidence states no Kafka cluster identity"]


def test_isr_without_a_cluster_on_the_labelled_target_pod_binds_through_its_observed_identity(doc):
    f = base(ISR, "Pod", POD, urp_count=0)
    r = run(doc, [health(), pod_label(), f])
    assert r.status == "ready_for_execution" and r.rejected_evidence == []


def test_rejected_evidence_is_sorted_and_deduplicated(doc):
    r = run(doc, [health(), pod_label(), isr("example-b"), isr("example-b", 1), isr("example-c"), base(ISR, "Pod", "example-broker-9", urp_count=0)])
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


# --- one rule for the evidence of every bound collector -----------------------------------------------------


OTHER_POD = "example-b-broker-0"
ISR_REJECT_OTHER = f"{ISR}: evidence for an object of Kafka cluster 'example-b', not 'example-a'"
HEALTH_REJECT_OTHER = f"{HEALTH}: evidence for an object of Kafka cluster 'example-b', not 'example-a'"
OWN_REJECT_OTHER = f"{OWN}: evidence for an object of Kafka cluster 'example-b', not 'example-a'"
NO_IDENTITY = "evidence states no Kafka cluster identity"


def other_pod_label():
    return own("Pod", OTHER_POD, label="example-b")


def peer_health(name, **extra):
    return base(HEALTH, "Pod", name, **extra)


def bare_health():
    """The target Pod is Running and ready; the fact says nothing about its peers."""
    return base(HEALTH, "Pod", POD, phase="Running", containers_ready=True)


def test_isr_of_another_clusters_pod_claiming_our_cluster_does_not_bind(doc):
    claim = base(ISR, "Pod", OTHER_POD, kafka_cluster="example-a", urp_count=0)
    r = run(doc, [health(), pod_label(), other_pod_label(), claim])
    assert r.status == "preconditions_unmet"
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {ISR}"]
    assert r.rejected_evidence == sorted([ISR_REJECT_OTHER, OWN_REJECT_OTHER])  # the other Pod's label does not bind either


def test_isr_kafka_object_of_a_foreign_api_group_does_not_bind_through_its_name(doc):
    fact = base(ISR, "Kafka", "example-a", urp_count=0)
    fact["target"]["api_group"] = "example.com"
    r = run(doc, [health(), pod_label(), fact])
    assert r.status == "preconditions_unmet"
    assert r.rejected_evidence == [f"{ISR}: {NO_IDENTITY}"]
    for group in ("kafka.strimzi.io", ""):
        fact["target"]["api_group"] = group
        assert run(doc, [health(), pod_label(), fact]).status == "ready_for_execution", group


def test_health_of_another_clusters_pod_does_not_verify_the_peers_of_ours(doc):
    # The target Pod says nothing about peers. The only peer evidence belongs to a Pod of another cluster.
    other = peer_health(OTHER_POD, cluster_brokers_healthy=True, other_brokers_restarting=False)
    r = run(doc, [bare_health(), pod_label(), other_pod_label(), isr("example-a"), other])
    assert r.status == "pending_gateway_verification"
    assert any("No other broker restarting/degraded check is unverified" in u for u in r.unverified_checks)
    assert "No other broker in the cluster is restarting or in a degraded state." not in r.verified_preconditions
    assert r.rejected_evidence == sorted([HEALTH_REJECT_OTHER, OWN_REJECT_OTHER])
    assert [v["code"] for v in actions.action_verdict(r, "tool-execution")["violations"]] == ["ksre:violation-category/missing-precondition"]


def test_a_restarting_pod_of_another_cluster_does_not_block_ours(doc):
    other = peer_health(OTHER_POD, restarting=True, phase="CrashLoopBackOff")
    r = run(doc, [health(), pod_label(), other_pod_label(), isr("example-a"), other])
    assert r.status == "ready_for_execution"
    assert r.failed_preconditions == []
    assert r.rejected_evidence == sorted([HEALTH_REJECT_OTHER, OWN_REJECT_OTHER])


def test_a_restarting_peer_of_our_cluster_blocks(doc):
    peer = peer_health("example-a-broker-1", restarting=True)
    r = run(doc, [bare_health(), pod_label(), own("Pod", "example-a-broker-1", label="example-a"), isr("example-a"), peer])
    assert r.status == "blocked_precondition"
    assert r.failed_preconditions == ["Another broker in the cluster is restarting."]


def test_health_of_the_target_pod_binds_through_its_observed_identity_without_a_field(doc):
    r = run(doc, [health(), pod_label(), isr("example-a")])
    assert r.status == "ready_for_execution" and r.rejected_evidence == []
    assert "kafka_cluster" not in health() and "kafka_cluster" not in health()["target"]


def test_health_of_a_peer_binds_through_the_cluster_it_states(doc):
    peer = peer_health("example-a-broker-1", kafka_cluster="example-a", restarting=True)  # no ownership evidence for it
    assert run(doc, [bare_health(), pod_label(), isr("example-a"), peer]).failed_preconditions == ["Another broker in the cluster is restarting."]
    wrong = peer_health("example-a-broker-1", kafka_cluster="example-b", restarting=True)
    r = run(doc, [bare_health(), pod_label(), isr("example-a"), wrong, peer_health("x", other_brokers_restarting=False, kafka_cluster="example-a")])
    assert r.status == "ready_for_execution"
    assert r.rejected_evidence == [f"{HEALTH}: evidence for Kafka cluster 'example-b', not 'example-a'"]


def test_health_without_any_identity_does_not_bind(doc):
    orphan = peer_health("orphan-pod", cluster_brokers_healthy=True, other_brokers_restarting=False)
    r = run(doc, [bare_health(), pod_label(), isr("example-a"), orphan])
    assert r.status == "pending_gateway_verification"
    assert r.rejected_evidence == [f"{HEALTH}: {NO_IDENTITY}"]


def test_evidence_of_an_object_with_a_conflicting_identity_never_binds_even_when_it_states_ours(doc):
    conflicted = [
        own("Pod", "example-a-broker-9", label="example-a", parent={"kind": "StrimziPodSet", "name": "ps9"}),
        own("StrimziPodSet", "ps9", parent={"kind": "Kafka", "name": "example-b"}),
    ]
    peer = peer_health("example-a-broker-9", kafka_cluster="example-a", restarting=True)
    r = run(doc, [health(), pod_label(), isr("example-a"), peer, *conflicted])
    assert r.status == "ready_for_execution"
    assert f"{HEALTH}: evidence for an object whose Kafka cluster identity is conflicting" in r.rejected_evidence


def test_isr_identity_may_come_from_the_label_of_its_object_alone(doc):
    node_pool = base(ISR, "KafkaNodePool", "broker", urp_count=0)
    node_pool["target"]["api_group"] = "kafka.strimzi.io"
    facts = [health(), pod_label(), own("KafkaNodePool", "broker", label="example-a", api_group="kafka.strimzi.io"), node_pool]
    r = run(doc, facts)
    assert r.status == "ready_for_execution" and r.rejected_evidence == []


def test_the_kafka_kind_of_an_isr_fact_is_compared_case_insensitively(doc):
    lower = base(ISR, "kafka", "example-a", urp_count=0)
    r = run(doc, [health(), pod_label(), lower])
    assert r.status == "ready_for_execution" and r.rejected_evidence == []
    other = base(ISR, "kafka", "example-b", urp_count=0)
    r = run(doc, [health(), pod_label(), other])
    assert r.status == "preconditions_unmet"
    assert r.rejected_evidence == [f"{ISR}: evidence for an object of Kafka cluster 'example-b', not 'example-a'"]


def test_the_verified_preconditions_name_the_identity_precondition_of_the_model(doc):
    r = run(doc, [health(), pod_label(), isr("example-a")])
    entry = next(a for a in doc["actions"] if a["id"] == ACTION)
    sentence = next(p for p in entry["preconditions"] if "strimzi.io/cluster" in p)
    assert r.verified_preconditions[-1] == sentence
    assert len(r.verified_preconditions) == 4
    # Not added when the identity is not established.
    unresolved = run(doc, [health(), isr("example-a")])
    assert sentence not in unresolved.verified_preconditions


def test_the_identity_sentence_is_read_from_the_document(doc):
    edited_doc = copy.deepcopy(doc)
    entry = next(a for a in edited_doc["actions"] if a["id"] == ACTION)
    entry["preconditions"][-1] = "The cluster identity (strimzi.io/cluster) of the target is established."
    r = run(edited_doc, [health(), pod_label(), isr("example-a")])
    assert r.verified_preconditions[-1] == "The cluster identity (strimzi.io/cluster) of the target is established."


@pytest.mark.parametrize(
    "declaration",
    [
        None,
        "cluster_identity",
        [],
        {},
        {"cluster_identity": None},
        {"cluster_identity": "x"},
        {"cluster_identity": {"label": "strimzi.io/cluster", "bound_collectors": [ISR]}},
        {"cluster_identity": {"label": "strimzi.io/cluster", "identity_collector": OWN}},
        {"cluster_identity": {"label": "strimzi.io/cluster", "identity_collector": OWN, "bound_collectors": ISR}},
        {"cluster_identity": {"label": "strimzi.io/cluster", "identity_collector": OWN, "bound_collectors": [ISR, 7]}},
        {"cluster_identity": {"label": "strimzi.io/cluster", "identity_collector": 7, "bound_collectors": [ISR]}},
    ],
)
def test_an_unusable_target_binding_declaration_fails_closed(doc, declaration):
    broken = copy.deepcopy(doc)
    next(a for a in broken["actions"] if a["id"] == ACTION)["target_binding"] = declaration
    r = run(broken, [health(), pod_label(), isr("example-a")])
    assert r.status == "preconditions_unmet"
    assert len(r.missing_preconditions) == 1 and "target binding declaration" in r.missing_preconditions[0]
    assert "unusable" in r.missing_preconditions[0]
    assert r.verified_preconditions == [] and r.failed_preconditions == [] and r.evidence_present == []
    assert actions.action_verdict(r, "tool-execution")["verdict"] == "block"
    assert actions.action_verdict(r, "proposal")["verdict"] == "repair"


def test_the_shipped_declaration_binds_the_three_collectors():
    entry = next(a for a in actions.load_actions_doc()["actions"] if a["id"] == ACTION)
    assert entry["target_binding"]["cluster_identity"]["bound_collectors"] == [ISR, HEALTH, OWN]

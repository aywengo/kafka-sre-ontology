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


@pytest.mark.parametrize("grouped_first", [True, False])
def test_two_podset_references_stay_one_parent_beside_a_same_name_object(doc, grouped_first):
    """Swapping the two references to one StrimziPodSet must not change either gate.

    One reference states core.strimzi.io and the other does not. An unrelated object of the same name
    in another API group is not that parent."""
    grouped = {"kind": "StrimziPodSet", "name": "example-a-broker", "api_group": "core.strimzi.io"}
    plain = {"kind": "StrimziPodSet", "name": "example-a-broker"}
    first, second = (grouped, plain) if grouped_first else (plain, grouped)
    podset = own(
        "StrimziPodSet",
        "example-a-broker",
        parent={"kind": "Kafka", "name": "example-a", "api_group": "kafka.strimzi.io"},
    )
    podset["target"]["api_group"] = "core.strimzi.io"
    other = own("StrimziPodSet", "example-a-broker")
    other["target"]["api_group"] = "other.example.com"
    other["id"] = "ksre:fact/other-group-podset"
    facts = [
        health(),
        own("Pod", POD, parent=first),
        own("Pod", POD, parent=second),
        podset,
        other,
        isr("example-a"),
    ]
    r = run(doc, facts)
    assert r.status == "ready_for_execution"
    assert r.target_kafka_cluster == "example-a" and r.cluster_identity_source == "owner-chain"
    assert r.unverified_checks == []
    for gate in ("tool-execution", "proposal"):
        assert actions.action_verdict(r, gate)["verdict"] == "pass"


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


def test_a_target_ownership_fact_whose_stated_cluster_disagrees_with_its_label_is_missing_precondition(doc):
    fact = pod_label()
    fact["kafka_cluster"] = "example-b"
    r = run(doc, [health(), fact, isr("example-a")])
    assert r.status == "preconditions_unmet"
    assert OWN not in r.evidence_present
    assert r.rejected_evidence == [f"{OWN}: evidence states Kafka cluster 'example-b' for an object of Kafka cluster 'example-a'"]
    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        payload = actions.action_verdict(r, gate)
        assert payload["verdict"] == verdict
        assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/missing-precondition"]
        assert payload["claim_status"] == "unverified"


def test_an_owner_chain_fact_whose_stated_cluster_disagrees_is_missing_precondition(doc):
    facts = [
        health(),
        own("Pod", POD, parent={"kind": "StrimziPodSet", "name": "example-a-broker", "api_group": "core.strimzi.io"}),
        own(
            "StrimziPodSet",
            "example-a-broker",
            parent={"kind": "Kafka", "name": "example-a", "api_group": "kafka.strimzi.io"},
            kafka_cluster="example-b",
        ),
        isr("example-a"),
    ]
    r = run(doc, facts)
    assert r.status == "pending_gateway_verification"
    assert any("example-b" in line for line in r.rejected_evidence)
    for gate, verdict in (("tool-execution", "block"), ("proposal", "repair")):
        payload = actions.action_verdict(r, gate)
        assert payload["verdict"] == verdict
        assert [v["code"] for v in payload["violations"]] == ["ksre:violation-category/missing-precondition"]
        assert payload["claim_status"] == "unverified"


def test_a_stated_cluster_that_agrees_with_the_label_still_binds(doc):
    fact = pod_label()
    fact["kafka_cluster"] = "example-a"
    r = run(doc, [health(), fact, isr("example-a")])
    assert r.status == "ready_for_execution" and r.rejected_evidence == []


def test_an_unrelated_ownership_fact_that_states_our_cluster_stays_ignored(doc):
    other = own("Pod", "example-b-broker-0", label="example-b", kafka_cluster="example-a")
    r = run(doc, [health(), pod_label(), other, isr("example-a")])
    assert r.status == "ready_for_execution" and r.unverified_checks == []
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
    # The ISR fact states our cluster for an object observed in another one: not ignorable, not established.
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {ISR}", unidentified_check(ISR)]
    assert r.rejected_evidence == sorted(
        [f"{ISR}: evidence states Kafka cluster 'example-a' for an object of Kafka cluster 'example-b'", OWN_REJECT_OTHER]
    )  # the other Pod's label does not bind either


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


MISSING = "ksre:violation-category/missing-precondition"
FAILED = "ksre:violation-category/precondition-failed"


def unidentified_check(collector):
    return (
        f"Evidence of collector {collector} in the target's namespace has no established Kafka cluster identity "
        "and could concern the target's Kafka cluster"
    )


def test_evidence_of_an_object_with_a_conflicting_identity_never_binds_even_when_it_states_ours(doc):
    conflicted = [
        own("Pod", "example-a-broker-9", label="example-a", parent={"kind": "StrimziPodSet", "name": "ps9"}),
        own("StrimziPodSet", "ps9", parent={"kind": "Kafka", "name": "example-b"}),
    ]
    peer = peer_health("example-a-broker-9", kafka_cluster="example-a", restarting=True)
    r = run(doc, [health(), pod_label(), isr("example-a"), peer, *conflicted])
    # Not passed to the evaluators, but not ignorable either: the object could belong to our cluster (K1).
    assert r.status == "pending_gateway_verification"
    assert r.failed_preconditions == []
    assert r.unverified_checks == [unidentified_check(HEALTH)]
    assert f"{HEALTH}: evidence for an object whose Kafka cluster identity is conflicting" in r.rejected_evidence
    assert [v["code"] for v in actions.action_verdict(r, "tool-execution")["violations"]] == [MISSING]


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


# --- evidence whose Kafka cluster identity is not established is not ignorable (K1) ---------------------------


def own_ready(*extra):
    """Everything about the target's own cluster verifies; the extra facts are the only difference."""
    return [health(), pod_label(), isr("example-a"), *extra]


def assert_unverified(r, collector, *, tool="block", proposal="repair"):
    assert r.status == "pending_gateway_verification"
    assert r.unverified_checks == [unidentified_check(collector)]
    assert r.evidence_present == [HEALTH, ISR, OWN] and r.failed_preconditions == []
    t, p = actions.action_verdict(r, "tool-execution"), actions.action_verdict(r, "proposal")
    assert (t["verdict"], p["verdict"]) == (tool, proposal)
    assert [v["code"] for v in t["violations"]] == [MISSING] and t["claim_status"] == "unverified"


def test_a_degraded_peer_with_no_identity_leaves_the_result_unverified(doc):
    peer = peer_health("example-a-broker-1", ready=False, degraded=True)
    r = run(doc, own_ready(peer))
    assert_unverified(r, HEALTH)
    assert r.rejected_evidence == [f"{HEALTH}: {NO_IDENTITY}"]


def test_an_unhealthy_strimzipodset_with_no_identity_leaves_the_result_unverified(doc):
    podset = base(HEALTH, "StrimziPodSet", "example-peer-set", cluster_brokers_healthy=False)
    r = run(doc, own_ready(podset))
    assert_unverified(r, HEALTH)
    assert r.rejected_evidence == [f"{HEALTH}: {NO_IDENTITY}"]


def test_an_under_replicated_isr_fact_with_no_identity_leaves_the_result_unverified(doc):
    r = run(doc, own_ready(base(ISR, "Pod", "example-a-broker-1", urp_count=4)))
    assert_unverified(r, ISR)
    assert r.rejected_evidence == [f"{ISR}: {NO_IDENTITY}"]


def test_a_conflicting_peer_that_reports_restarting_leaves_the_result_unverified(doc):
    conflicted = [
        own("Pod", "example-a-broker-1", label="example-a", parent={"kind": "StrimziPodSet", "name": "example-peer-set"}),
        own("StrimziPodSet", "example-peer-set", parent={"kind": "Kafka", "name": "example-b"}),
    ]
    r = run(doc, own_ready(peer_health("example-a-broker-1", restarting=True), *conflicted))
    assert_unverified(r, HEALTH)
    assert f"{HEALTH}: evidence for an object whose Kafka cluster identity is conflicting" in r.rejected_evidence


def test_the_unverified_check_is_deduplicated_and_in_a_deterministic_order(doc):
    facts = own_ready(
        peer_health("example-a-broker-1", ready=False),
        peer_health("example-a-broker-2", degraded=True),
        base(ISR, "Pod", "example-a-broker-1", urp_count=4),
    )
    r = run(doc, facts)
    assert r.unverified_checks == [unidentified_check(HEALTH), unidentified_check(ISR)]
    assert run(doc, list(reversed(facts))).unverified_checks == r.unverified_checks


def test_unidentified_evidence_beside_a_failed_precondition_is_failed_and_missing(doc):
    r = run(doc, [health(), pod_label(), isr("example-a", 3), peer_health("example-a-broker-1", ready=False)])
    assert r.status == "blocked_precondition"
    assert any("found 3" in f for f in r.failed_preconditions)
    assert r.unverified_checks == [unidentified_check(HEALTH)]
    t = actions.action_verdict(r, "tool-execution")
    assert [v["code"] for v in t["violations"]] == [MISSING, FAILED] and t["claim_status"] == "unverified"
    assert (t["verdict"], actions.action_verdict(r, "proposal")["verdict"]) == ("block", "repair")


def test_unidentified_evidence_never_hides_behind_a_missing_required_collector(doc):
    # The ISR collector has no bound evidence: preconditions_unmet carries the same information.
    r = run(doc, [health(), pod_label(), base(ISR, "Pod", "example-a-broker-1", urp_count=4)])
    assert r.status == "preconditions_unmet"
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {ISR}", unidentified_check(ISR)]
    assert r.unverified_checks == []
    t = actions.action_verdict(r, "tool-execution")
    assert [v["code"] for v in t["violations"]] == [MISSING] and t["verdict"] == "block"
    assert actions.action_verdict(r, "proposal")["verdict"] == "repair"


def test_evidence_positively_for_another_cluster_stays_silent(doc):
    other = [
        other_pod_label(),
        peer_health(OTHER_POD, restarting=True, phase="CrashLoopBackOff"),  # resolves to example-b
        peer_health("example-a-broker-1", kafka_cluster="example-b", degraded=True),  # states example-b
        isr("example-b", 5),
    ]
    r = run(doc, own_ready(*other))
    assert r.status == "ready_for_execution" and r.unverified_checks == []
    assert actions.action_verdict(r, "tool-execution")["verdict"] == "pass"
    assert len(r.rejected_evidence) == 4


def test_unrelated_ownership_evidence_without_identity_adds_no_unverified_check(doc):
    r = run(doc, own_ready(own("ConfigMap", "example-config")))
    assert r.status == "ready_for_execution" and r.unverified_checks == []
    assert r.rejected_evidence == [f"{OWN}: evidence for an object whose Kafka cluster identity is not established"]


def test_a_conflicting_object_of_the_identity_collector_adds_no_unverified_check(doc):
    conflicted = [
        own("Pod", "example-a-broker-9", label="example-a", parent={"kind": "StrimziPodSet", "name": "ps9"}),
        own("StrimziPodSet", "ps9", parent={"kind": "Kafka", "name": "example-b"}),
    ]
    r = run(doc, own_ready(*conflicted))
    assert r.status == "ready_for_execution" and r.unverified_checks == []


# --- K5 -------------------------------------------------------------------------------------------------------


def test_the_stated_cluster_of_a_kafkacluster_kind_fact_is_its_name():
    fact = base(ISR, "KafkaCluster", "example-a", urp_count=0)
    assert actions._stated_kafka_claims(fact, fact["target"]) == ({"example-a"}, False)
    fact["target"]["kind"] = "kafkacluster"
    assert actions._stated_kafka_claims(fact, fact["target"]) == ({"example-a"}, False)
    fact["target"]["api_group"] = "example.com"
    assert actions._stated_kafka_claims(fact, fact["target"]) == (set(), False)


def test_same_cluster_evidence_of_the_kafkacluster_spelling_binds(doc):
    r = run(doc, [health(), pod_label(), base(ISR, "KafkaCluster", "example-a", urp_count=0)])
    assert r.status == "ready_for_execution" and r.rejected_evidence == []


@pytest.mark.parametrize("label", [None, "", "  ", 7, ["strimzi.io/cluster"]])
def test_a_declaration_without_a_usable_label_fails_closed(doc, label):
    broken = copy.deepcopy(doc)
    decl = next(a for a in broken["actions"] if a["id"] == ACTION)["target_binding"]["cluster_identity"]
    if label is None:
        decl.pop("label")
    else:
        decl["label"] = label
    r = run(broken, [health(), pod_label(), isr("example-a")])
    assert r.status == "preconditions_unmet"
    assert len(r.missing_preconditions) == 1 and "unusable" in r.missing_preconditions[0]
    assert actions.action_verdict(r, "tool-execution")["verdict"] == "block"


# --- K4: a missing plan_revision makes an approval unverifiable --------------------------------------------------


def _approval(**kw):
    rec = {
        "action_id": ACTION,
        "target": {"cluster": K8S, "namespace": NS, "kind": "Pod", "name": POD},
        "plan_revision": "rev-1",
        "preconditions": [],
        "expires_at": "2026-12-01T00:00:00Z",
        "approver": "example-approver",
        "verified_by_gateway": True,
    }
    return {**rec, **kw}


def test_an_approval_without_a_plan_revision_in_the_call_is_pending_gateway_verification():
    now = actions._parse_time(NOW)
    for missing in (None, "", "  "):
        ok, reason, status = actions._validate_bound_approval(_approval(), ACTION, TARGET, missing, [], now)
        assert (ok, status) == (False, "pending_gateway_verification") and "Plan revision" in reason
    # The other returns are unchanged.
    assert actions._validate_bound_approval(_approval(plan_revision="rev-2"), ACTION, TARGET, "rev-1", [], now)[2] == "approval_mismatch"
    assert actions._validate_bound_approval(_approval(expires_at="2026-11-01T00:00:00Z"), ACTION, TARGET, "rev-1", [], now)[2] == "approval_expired"
    assert actions._validate_bound_approval(_approval(verified_by_gateway=False), ACTION, TARGET, "rev-1", [], now)[2] == "pending_gateway_verification"
    # A supplied record that is both unverified and expired, or both unverified and mismatched, is the gateway gap.
    expired = _approval(verified_by_gateway=False, expires_at="2026-11-01T00:00:00Z")
    mismatched = _approval(verified_by_gateway=False, plan_revision="rev-2")
    assert actions._validate_bound_approval(expired, ACTION, TARGET, "rev-1", [], now)[2] == "pending_gateway_verification"
    assert actions._validate_bound_approval(mismatched, ACTION, TARGET, "rev-1", [], now)[2] == "pending_gateway_verification"
    assert actions._validate_bound_approval(_approval(), ACTION, TARGET, "rev-1", [], now)[0] is True


def test_the_missing_plan_revision_is_not_reachable_through_the_evaluation(doc, monkeypatch):
    # Ownership clearance also needs the plan revision, so without it the evaluation stops at an unverified check
    # before the approval is looked at. Force the approval step by clearing ownership, to see how it is reported.
    needs_approval = copy.deepcopy(doc)
    next(a for a in needs_approval["actions"] if a["id"] == ACTION)["requires_human_approval"] = True
    facts = [health(), pod_label(), isr("example-a")]
    r = run(needs_approval, facts, plan_revision=None, approval=_approval())
    assert r.status == "pending_gateway_verification" and r.unverified_checks  # the ownership clearance

    monkeypatch.setattr(actions, "_validate_ownership", lambda *a, **k: ("cleared", ""))
    r = run(needs_approval, facts, plan_revision=None, approval=_approval())
    assert r.status == "pending_gateway_verification" and r.unverified_checks == []
    assert "Plan revision" in r.explanation
    t = actions.action_verdict(r, "tool-execution")
    assert [v["code"] for v in t["violations"]] == [MISSING] and t["claim_status"] == "unverified"
    assert (t["verdict"], actions.action_verdict(r, "proposal")["verdict"]) == ("block", "repair")


# --- evidence that contradicts itself about the target's cluster is not established (K1 follow-up) -------------


def contradicting_isr(**kw):
    return base(ISR, "Pod", "example-a-broker-1", kafka_cluster="example-b", urp_count=4, **kw)


def test_a_fact_that_states_another_cluster_for_an_object_observed_in_ours_is_unverified(doc):
    r = run(doc, own_ready(own("Pod", "example-a-broker-1", label="example-a"), contradicting_isr()))
    assert_unverified(r, ISR)
    assert r.rejected_evidence == [f"{ISR}: evidence states Kafka cluster 'example-b' for an object of Kafka cluster 'example-a'"]


def test_the_same_fact_on_an_object_without_ownership_evidence_stays_silent(doc):
    r = run(doc, own_ready(contradicting_isr()))
    assert r.status == "ready_for_execution" and r.unverified_checks == []
    assert r.rejected_evidence == [f"{ISR}: evidence for Kafka cluster 'example-b', not 'example-a'"]


def test_a_fact_whose_two_stated_clusters_disagree_and_one_is_ours_is_unverified(doc):
    f = base(ISR, "Pod", "example-a-broker-1", kafka_cluster="example-a", urp_count=4)
    f["target"]["kafka_cluster"] = "example-b"
    r = run(doc, own_ready(f))
    assert_unverified(r, ISR)
    assert len(r.rejected_evidence) == 1 and "contradicting Kafka clusters" in r.rejected_evidence[0]


def test_a_kafka_object_whose_name_and_stated_cluster_disagree_and_one_is_ours_is_unverified(doc):
    r = run(doc, own_ready(base(ISR, "Kafka", "example-a", kafka_cluster="example-b", urp_count=4)))
    assert_unverified(r, ISR)


def test_a_fact_whose_two_stated_clusters_both_differ_from_ours_is_silent_only_when_its_object_is_observed_elsewhere(doc):
    f = base(ISR, "Pod", "example-a-broker-1", kafka_cluster="example-b", urp_count=4)
    f["target"]["kafka_cluster"] = "example-c"
    # The object is observed in another Kafka cluster: positively not ours.
    r = run(doc, own_ready(own("Pod", "example-a-broker-1", label="example-b"), f))
    assert r.status == "ready_for_execution" and r.unverified_checks == []
    assert r.rejected_evidence == sorted(
        [f"{ISR}: evidence for an object of Kafka cluster 'example-b', not 'example-a'", OWN_REJECT_OTHER]
    )
    # The object is not observed and the two claims disagree: the evidence could concern our cluster.
    r = run(doc, own_ready(f))
    assert_unverified(r, ISR)
    assert len(r.rejected_evidence) == 1 and "contradicting Kafka clusters, none of them" in r.rejected_evidence[0]
    k = base(ISR, "Kafka", "example-c", kafka_cluster="example-b", urp_count=4)  # observed through its own name
    assert run(doc, own_ready(k)).unverified_checks == []


def test_self_contradiction_is_unchanged_without_a_binding(doc):
    unbound = copy.deepcopy(doc)
    for a in unbound["actions"]:
        a.pop("target_binding", None)
    f = base(ISR, "Pod", "example-a-broker-1", kafka_cluster="example-a", urp_count=4)
    f["target"]["kafka_cluster"] = "example-b"
    r = run(unbound, own_ready(f))
    assert r.status == "ready_for_execution" and r.unverified_checks == [] and r.rejected_evidence == []


# --- one rule for the Kafka cluster identity of bound evidence --------------------------------------------------


def test_a_health_fact_on_the_target_pod_that_states_two_other_clusters_is_unverified(doc):
    f = base(HEALTH, "Pod", POD, kafka_cluster="example-b", containers_ready=False)
    f["target"]["kafka_cluster"] = "example-c"
    r = run(doc, [health(), pod_label(), isr("example-a"), f])
    assert_unverified(r, HEALTH)
    assert len(r.rejected_evidence) == 1 and f"{HEALTH}: evidence states Kafka cluster 'example-b' and 'example-c' for an object of Kafka cluster 'example-a'" in r.rejected_evidence


@pytest.mark.parametrize("collector,extra", [(HEALTH, {"degraded": True}), (ISR, {"urp_count": 4})])
def test_a_fact_on_an_object_observed_in_another_cluster_that_states_ours_is_unverified(doc, collector, extra):
    f = base(collector, "Pod", OTHER_POD, kafka_cluster="example-a", **extra)
    r = run(doc, own_ready(other_pod_label(), f))
    assert_unverified(r, collector)
    assert f"{collector}: evidence states Kafka cluster 'example-a' for an object of Kafka cluster 'example-b'" in r.rejected_evidence


@pytest.mark.parametrize("kind", ["kafkacluster", "KafkaCluster", "kafka", "KAFKA", "Kafka"])
def test_a_kafka_object_of_another_cluster_that_states_ours_is_unverified_in_every_spelling(doc, kind):
    f = base(ISR, kind, "example-b", kafka_cluster="example-a", urp_count=0)
    r = run(doc, [health(), pod_label(), f])
    assert r.status == "preconditions_unmet"
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {ISR}", unidentified_check(ISR)]
    assert r.rejected_evidence == [f"{ISR}: evidence states Kafka cluster 'example-a' for an object of Kafka cluster 'example-b'"]
    t = actions.action_verdict(r, "tool-execution")
    assert t["verdict"] == "block" and [v["code"] for v in t["violations"]] == [MISSING]


@pytest.mark.parametrize("kind", ["kafkacluster", "KafkaCluster", "kafka", "KAFKA", "Kafka"])
def test_a_kafka_object_of_our_cluster_binds_in_every_spelling(doc, kind):
    r = run(doc, [health(), pod_label(), base(ISR, kind, "example-a", urp_count=0)])
    assert r.status == "ready_for_execution" and r.rejected_evidence == []


def test_the_decision_does_not_depend_on_the_order_of_the_facts(doc):
    f = base(HEALTH, "Pod", POD, kafka_cluster="example-b", containers_ready=False)
    f["target"]["kafka_cluster"] = "example-c"
    facts = own_ready(f, other_pod_label(), base(HEALTH, "Pod", OTHER_POD, kafka_cluster="example-a", degraded=True))
    first = run(doc, facts)
    for facts_ in (list(reversed(facts)), facts[2:] + facts[:2]):
        again = run(doc, facts_)
        assert (again.status, again.unverified_checks, again.rejected_evidence) == (first.status, first.unverified_checks, first.rejected_evidence)


def test_evidence_of_a_binding_free_action_is_untouched_by_the_identity_claims(doc):
    unbound = copy.deepcopy(doc)
    for a in unbound["actions"]:
        a.pop("target_binding", None)
    f = base(HEALTH, "Pod", OTHER_POD, kafka_cluster="example-a", degraded=True)
    r = run(unbound, [health(), pod_label(), isr("example-a"), other_pod_label(), f])
    assert r.rejected_evidence == [] and r.unverified_checks == []


# --- a malformed identity claim is not established, never another cluster --------------------------------------

UNUSABLE = f"{ISR}: evidence states a Kafka cluster identity that is not a usable name"


@pytest.mark.parametrize("value", [True, 1, ["example-a"], {"n": "example-a"}, "", "   ", 1.5, False])
def test_a_malformed_stated_cluster_is_unverified_not_another_cluster(doc, value):
    r = run(doc, own_ready(base(ISR, "Pod", "example-a-broker-1", kafka_cluster=value, urp_count=4)))
    assert_unverified(r, ISR)
    assert r.rejected_evidence == [UNUSABLE]  # the raw value is not echoed
    t = actions.action_verdict(r, "tool-execution")
    assert t["verdict"] == "block"


def test_a_malformed_value_on_the_target_object_is_unverified_too(doc):
    f = base(ISR, "Pod", "example-a-broker-1", urp_count=4)
    f["target"]["kafka_cluster"] = True
    assert_unverified(run(doc, own_ready(f)), ISR)
    both = base(ISR, "Pod", "example-a-broker-1", kafka_cluster="example-a", urp_count=4)
    both["target"]["kafka_cluster"] = 7
    assert_unverified(run(doc, own_ready(both)), ISR)  # whatever the other claims are


def test_a_kafka_target_with_a_malformed_group_or_name_is_unverified(doc):
    f = base(ISR, "Kafka", "example-b", urp_count=4)
    f["target"]["api_group"] = 5
    r = run(doc, own_ready(f))
    assert_unverified(r, ISR)
    assert r.rejected_evidence == [UNUSABLE]
    for name in (None, "", 7):
        g = base(ISR, "Kafka", name, urp_count=4)
        assert_unverified(run(doc, own_ready(g)), ISR)


def test_a_claim_that_differs_from_ours_only_by_case_is_unverified(doc):
    f = base(ISR, "Pod", "example-a-broker-1", kafka_cluster="EXAMPLE-A", urp_count=4)
    r = run(doc, own_ready(f))
    assert_unverified(r, ISR)
    assert r.rejected_evidence == [UNUSABLE]
    # with every other claim ours it still does not bind: the evidence of the collector is unverified
    alone = base(ISR, "Kafka", "example-a", kafka_cluster="Example-A", urp_count=0)
    r = run(doc, [health(), pod_label(), alone])
    assert r.status == "preconditions_unmet"
    assert r.missing_preconditions == [f"Missing fresh telemetry from required collector {ISR}", unidentified_check(ISR)]


def test_malformed_beside_an_object_observed_in_another_cluster_is_not_established(doc):
    f = base(ISR, "Pod", OTHER_POD, kafka_cluster=True, urp_count=4)
    r = run(doc, own_ready(other_pod_label(), f))
    assert_unverified(r, ISR)
    assert UNUSABLE in r.rejected_evidence


def test_a_conflicting_observed_identity_keeps_its_own_sentence_beside_a_malformed_claim(doc):
    conflicted = [
        own("Pod", "example-a-broker-9", label="example-a", parent={"kind": "StrimziPodSet", "name": "ps9"}),
        own("StrimziPodSet", "ps9", parent={"kind": "Kafka", "name": "example-b"}),
    ]
    f = base(ISR, "Pod", "example-a-broker-9", kafka_cluster=True, urp_count=4)
    r = run(doc, own_ready(*conflicted, f))
    assert f"{ISR}: evidence for an object whose Kafka cluster identity is conflicting" in r.rejected_evidence


@pytest.mark.parametrize("value", [True, 7, ["example-a"], {"n": "x"}])
def test_a_malformed_label_on_the_target_never_establishes_its_identity(doc, value):
    # No owner chain: the malformed label is not read as a name, so the identity of the target is not established.
    bad = base(OWN, "Pod", POD, ownership_observation={"kafka_cluster": value})
    r = run(doc, [health(), bad, isr("example-a")])
    assert r.status == "preconditions_unmet" and r.target_kafka_cluster is None
    assert actions.action_verdict(r, "tool-execution")["verdict"] == "block"


@pytest.mark.parametrize("value", [True, 7])
def test_a_malformed_label_on_a_peer_does_not_make_the_peers_evidence_bind(doc, value):
    bad = base(OWN, "Pod", "example-a-broker-1", ownership_observation={"kafka_cluster": value})
    peer = peer_health("example-a-broker-1", degraded=True)
    r = run(doc, own_ready(bad, peer))
    assert_unverified(r, HEALTH)


# --- malformed identity evidence of the identity collector (one principle) --------------------------------------

MALFORMED_OBS = f"{HEALTH}: evidence for an object whose Kafka cluster identity evidence is malformed"
BAD_NAMES = ["example-a\u200b", "\ufeffexample-a", "\u0435\u0445ample-a", "\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45-a", "example-a.", "example_a", "EXAMPLE-A", " example-a ", "example-a\n"]


@pytest.mark.parametrize("bad", [5, True, ["x"], {"n": 1}])
def test_a_peer_with_a_non_string_parent_group_is_unverified_not_another_cluster(doc, bad):
    owner = own("Pod", "example-a-broker-1", parent={"kind": "Kafka", "name": "example-b", "api_group": bad})
    r = run(doc, own_ready(owner, base(ISR, "Pod", "example-a-broker-1", urp_count=4)))
    assert_unverified(r, ISR)
    assert f"{ISR}: evidence for an object whose Kafka cluster identity evidence is malformed" in r.rejected_evidence


@pytest.mark.parametrize("bad", [5, True, ["x"]])
def test_a_target_whose_only_identity_is_a_malformed_parent_is_not_established(doc, bad):
    owner = own("Pod", POD, parent={"kind": "Kafka", "name": "example-a", "api_group": bad})
    r = run(doc, [health(), owner, isr("example-a")])
    assert r.status == "preconditions_unmet" and r.target_kafka_cluster is None
    assert "malformed" in r.missing_preconditions[0]
    assert actions.action_verdict(r, "tool-execution")["verdict"] == "block"


@pytest.mark.parametrize("bad", [{"kind": "Kafka", "name": 5}, {"kind": None, "name": "example-a"}, ["Kafka", "example-a"]])
def test_a_usable_parent_beside_an_unusable_one_does_not_resolve_the_target(doc, bad):
    good = own("Pod", POD, parent={"kind": "Kafka", "name": "example-a", "api_group": "kafka.strimzi.io"})
    r = run(doc, [health(), good, own("Pod", POD, parent=bad), isr("example-a")])
    assert r.status == "preconditions_unmet"


@pytest.mark.parametrize("name", BAD_NAMES)
def test_a_name_that_cannot_be_a_cluster_name_never_makes_blocking_evidence_ignorable(doc, name):
    # as a stated claim
    stated = base(ISR, "Pod", "example-a-broker-1", kafka_cluster=name, urp_count=4)
    assert_unverified(run(doc, own_ready(stated)), ISR)
    # as a peer's label
    peer = [own("Pod", "example-a-broker-1", label=name), base(ISR, "Pod", "example-a-broker-1", urp_count=4)]
    assert_unverified(run(doc, own_ready(*peer)), ISR)
    # as the name of a parent
    chain = [own("Pod", "example-a-broker-1", parent={"kind": "Kafka", "name": name, "api_group": "kafka.strimzi.io"}),
             base(ISR, "Pod", "example-a-broker-1", urp_count=4)]
    assert_unverified(run(doc, own_ready(*chain)), ISR)


@pytest.mark.parametrize("kind", [True, 5, ["Kafka"], " Kafka", "kafka ", "\tKAFKA"])
def test_the_kind_of_a_bound_facts_target_is_normalized_or_malformed(doc, kind):
    f = base(ISR, "Pod", "example-b", kafka_cluster="example-a", urp_count=4)
    f["target"]["kind"] = kind
    r = run(doc, own_ready(f))
    assert r.status == "pending_gateway_verification" and r.unverified_checks == [unidentified_check(ISR)]


@pytest.mark.parametrize("name", ["example..b", "example.-b", "example-.b"])
def test_a_stated_name_that_is_not_a_dns_subdomain_is_unverified(doc, name):
    assert_unverified(run(doc, own_ready(base(ISR, "Pod", "example-a-broker-1", kafka_cluster=name, urp_count=4))), ISR)


@pytest.mark.parametrize("raw", ["example-a", ["example-a"], 5, True])
def test_a_non_object_ownership_observation_on_a_peer_or_the_target(doc, raw):
    peer_obs = base(OWN, "Pod", "example-a-broker-1", ownership_observation=raw)
    r = run(doc, own_ready(own("Pod", "example-a-broker-1", label="example-b"), peer_obs, base(ISR, "Pod", "example-a-broker-1", urp_count=4)))
    assert_unverified(r, ISR)
    target_obs = base(OWN, "Pod", POD, ownership_observation=raw)
    r = run(doc, [health(), pod_label(), target_obs, isr("example-a")])
    assert r.status == "preconditions_unmet" and r.target_kafka_cluster is None

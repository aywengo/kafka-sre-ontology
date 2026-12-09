"""Tests for the Kafka cluster identity resolver (src/ksre/identity.py)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from ksre.identity import ClusterIdentity, is_cluster_name, resolve_kafka_cluster

NOW = "2026-11-29T22:30:00Z"
OWN = "ksre:collector/inspect-resource-ownership"
POD = {"cluster": "example-k8s", "namespace": "kafka", "kind": "Pod", "name": "example-a-broker-0"}


def fact(kind, name, *, label=None, parent=None, cluster="example-k8s", namespace="kafka", api_group=None,
         observed_at="2026-11-29T22:26:00Z", max_age=300, collector=OWN, raw_obs=None):
    target = {"cluster": cluster, "namespace": namespace, "kind": kind, "name": name}
    if api_group is not None:
        target["api_group"] = api_group
    obs = {}
    if label is not None:
        obs["kafka_cluster"] = label
    if parent is not None:
        obs["parent_reference"] = parent
    return {
        "id": f"ksre:fact/{kind.lower()}-{name}",
        "target": target,
        "evidence_ref": {"collector_id": collector},
        "observed_at": observed_at,
        "max_age_seconds": max_age,
        "ownership_observation": obs if raw_obs is None else raw_obs,
    }


def ref(kind, name, api_group="", **extra):
    return {"kind": kind, "name": name, "api_group": api_group, **extra}


def resolve(facts, **over):
    args = {**POD, "now": NOW, **over}
    return resolve_kafka_cluster(facts, **args)


def test_label_resolves():
    got = resolve([fact("Pod", POD["name"], label="example-a")])
    assert got == ClusterIdentity(status="resolved", kafka_cluster="example-a", source="label")


def test_label_is_compared_exactly_and_a_padded_or_blank_label_is_malformed():
    assert resolve([fact("Pod", POD["name"], label="example-a")]).kafka_cluster == "example-a"
    for label in ("  example-a ", "   ", ""):
        got = resolve([fact("Pod", POD["name"], label=label)])
        assert got.status == "unresolved" and got.reason == "malformed_identity", label


def test_non_string_label_is_malformed():
    got = resolve([fact("Pod", POD["name"], label=7)])
    assert got.status == "unresolved" and got.reason == "malformed_identity"


def test_same_label_in_two_facts_is_one_candidate():
    got = resolve([fact("Pod", POD["name"], label="example-a"), fact("Pod", POD["name"], label="example-a")])
    assert got.kafka_cluster == "example-a" and got.source == "label"


def test_two_labels_conflict():
    got = resolve([fact("Pod", POD["name"], label="example-a"), fact("Pod", POD["name"], label="example-b")])
    assert got == ClusterIdentity(status="unresolved", reason="conflicting_identity")


def test_kafka_object_is_its_own_identity_without_a_fact():
    got = resolve([], kind="Kafka", name="example-a")
    assert got.status == "resolved" and got.kafka_cluster == "example-a" and got.source == "owner-chain"
    assert resolve([], kind="kafka", name="example-a", api_group="kafka.strimzi.io").kafka_cluster == "example-a"


def test_kafkacluster_object_names_its_own_cluster_exactly_as_kafka_does():
    for kind in ("KafkaCluster", "kafkacluster", "KAFKACLUSTER"):
        got = resolve([], kind=kind, name="example-a")
        assert got.status == "resolved" and got.kafka_cluster == "example-a" and got.source == "owner-chain", kind
        assert resolve([], kind=kind, name="example-a", api_group="kafka.strimzi.io").kafka_cluster == "example-a"
        assert resolve([], kind=kind, name="example-a", api_group="example.com").status == "unresolved"
        assert resolve([fact(kind, "example-a", label="example-b")], kind=kind, name="example-a").reason == "conflicting_identity"


def test_kafka_kind_of_another_api_group_is_not_self():
    got = resolve([], kind="Kafka", name="example-a", api_group="example.com")
    assert got.status == "unresolved"


def test_kafka_object_with_a_disagreeing_label_conflicts():
    got = resolve([fact("Kafka", "example-a", label="example-b")], kind="Kafka", name="example-a")
    assert got.reason == "conflicting_identity"


def test_chain_pod_podset_kafka():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "example-a-broker", "core.strimzi.io")),
        fact("StrimziPodSet", "example-a-broker", parent=ref("Kafka", "example-a", "kafka.strimzi.io"),
             api_group="core.strimzi.io"),
    ]
    got = resolve(facts)
    assert got == ClusterIdentity(status="resolved", kafka_cluster="example-a", source="owner-chain")


def test_chain_pod_podset_nodepool_with_label():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "example-a-broker", "core.strimzi.io")),
        fact("StrimziPodSet", "example-a-broker", parent=ref("KafkaNodePool", "broker", "kafka.strimzi.io")),
        fact("KafkaNodePool", "broker", label="example-a", api_group="kafka.strimzi.io"),
    ]
    got = resolve(facts)
    assert got.status == "resolved" and got.kafka_cluster == "example-a" and got.source == "owner-chain"


def test_label_and_chain_agreeing_is_resolved_by_label():
    facts = [
        fact("Pod", POD["name"], label="example-a", parent=ref("StrimziPodSet", "example-a-broker")),
        fact("StrimziPodSet", "example-a-broker", parent=ref("Kafka", "example-a")),
    ]
    got = resolve(facts)
    assert got.kafka_cluster == "example-a" and got.source == "label"


def test_label_disagreeing_with_chain_is_a_conflict_not_label_wins():
    facts = [
        fact("Pod", POD["name"], label="example-a", parent=ref("StrimziPodSet", "example-a-broker")),
        fact("StrimziPodSet", "example-a-broker", parent=ref("Kafka", "example-b")),
    ]
    assert resolve(facts) == ClusterIdentity(status="unresolved", reason="conflicting_identity")


def test_conflict_deep_in_the_chain_propagates():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps")),
        fact("StrimziPodSet", "ps", parent=ref("KafkaNodePool", "broker")),
        fact("KafkaNodePool", "broker", label="example-a", parent=ref("Kafka", "example-b")),
    ]
    assert resolve(facts).reason == "conflicting_identity"


def test_two_distinct_parents_conflict():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps-1")),
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps-2")),
    ]
    assert resolve(facts).reason == "conflicting_identity"


def test_parent_in_another_namespace_conflicts():
    facts = [
        fact("Pod", POD["name"], parent=ref("Kafka", "example-a", namespace="other")),
        fact("Kafka", "example-a", namespace="other"),
    ]
    assert resolve(facts).reason == "conflicting_identity"


def test_parent_in_another_kubernetes_cluster_conflicts():
    facts = [fact("Pod", POD["name"], parent=ref("Kafka", "example-a", cluster="other-k8s"))]
    assert resolve(facts).reason == "conflicting_identity"


def test_parent_defaults_to_the_namespace_and_cluster_of_the_object():
    facts = [fact("Pod", POD["name"], parent=ref("Kafka", "example-a", namespace="kafka", cluster="example-k8s"))]
    assert resolve(facts).kafka_cluster == "example-a"


def test_cycle_yields_nothing():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps")),
        fact("StrimziPodSet", "ps", parent=ref("Pod", POD["name"])),
    ]
    assert resolve(facts) == ClusterIdentity(status="unresolved", reason="owner_chain_unresolved")


def test_parent_without_evidence_is_owner_chain_unresolved():
    facts = [fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps"))]
    assert resolve(facts).reason == "owner_chain_unresolved"


def _long_chain(links):
    """Pod -> o1 -> ... -> o<links-1> -> Kafka: links owner links in all."""
    names = [f"o{i}" for i in range(1, links)]
    facts, previous = [], ("Pod", POD["name"])
    for n in names:
        facts.append(fact(previous[0], previous[1], parent=ref("Thing", n)))
        previous = ("Thing", n)
    facts.append(fact(previous[0], previous[1], parent=ref("Kafka", "example-a")))
    return facts


def test_chain_of_four_links_resolves():
    assert resolve(_long_chain(4)).kafka_cluster == "example-a"


def test_chain_of_five_links_yields_nothing():
    assert resolve(_long_chain(5)) == ClusterIdentity(status="unresolved", reason="owner_chain_unresolved")


def test_stale_fact_is_not_used():
    old = fact("Pod", POD["name"], label="example-a", observed_at="2026-11-29T22:20:00Z", max_age=300)
    assert resolve([old]) == ClusterIdentity(status="unresolved", reason="no_identity_evidence")
    assert resolve([fact("Pod", POD["name"], label="example-a", observed_at="2026-11-29T22:20:00Z", max_age=900)]).status == "resolved"


def test_stale_link_in_the_chain_breaks_the_chain():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps")),
        fact("StrimziPodSet", "ps", parent=ref("Kafka", "example-a"), observed_at="2026-11-29T21:00:00Z"),
    ]
    assert resolve(facts).status == "unresolved"


def test_fact_from_the_future_is_not_used():
    assert resolve([fact("Pod", POD["name"], label="example-a", observed_at="2026-11-29T22:35:00Z")]).status == "unresolved"


def test_unreadable_observed_at_is_not_used():
    assert resolve([fact("Pod", POD["name"], label="example-a", observed_at="not a time")]).status == "unresolved"


def test_fact_of_another_collector_is_ignored():
    f = fact("Pod", POD["name"], label="example-a", collector="ksre:collector/inspect-isr-status")
    assert resolve([f]).status == "unresolved"
    assert resolve([f], identity_collector="ksre:collector/inspect-isr-status").kafka_cluster == "example-a"


def test_other_kubernetes_cluster_or_namespace_is_ignored():
    assert resolve([fact("Pod", POD["name"], label="example-a", cluster="other-k8s")]).status == "unresolved"
    assert resolve([fact("Pod", POD["name"], label="example-a", namespace="other")]).status == "unresolved"


def test_other_name_is_ignored():
    assert resolve([fact("Pod", "example-a-broker-1", label="example-a")]).status == "unresolved"


def test_kind_is_case_insensitive_and_core_group_is_equivalent():
    assert resolve([fact("pod", POD["name"], label="example-a", api_group="core")]).kafka_cluster == "example-a"


def test_api_group_mismatch_is_not_the_same_object():
    f = fact("StrimziPodSet", "ps", label="example-a", api_group="core.strimzi.io")
    assert resolve([f], kind="StrimziPodSet", name="ps", api_group="other.example.com").status == "unresolved"
    assert resolve([f], kind="StrimziPodSet", name="ps", api_group="core.strimzi.io").status == "resolved"


def test_now_may_be_a_datetime():
    f = fact("Pod", POD["name"], label="example-a")
    assert resolve([f], now=datetime(2026, 11, 29, 22, 30, tzinfo=timezone.utc)).status == "resolved"


def test_no_facts_is_no_identity_evidence():
    assert resolve([]) == ClusterIdentity(status="unresolved", reason="no_identity_evidence")


def test_malformed_facts_never_raise():
    good = fact("Pod", POD["name"], label="example-a")
    junk = [
        None, 5, "x", [], {}, {"target": None}, {"target": "x"},
        {"target": POD, "evidence_ref": None},
        {"target": POD, "evidence_ref": {"collector_id": OWN}},
        {"target": POD, "evidence_ref": {"collector_id": OWN}, "observed_at": 5, "max_age_seconds": "x"},
        {"target": {**POD, "kind": 3}, "evidence_ref": {"collector_id": OWN}, "observed_at": "2026-11-29T22:29:00Z"},
        fact("Pod", POD["name"], max_age="soon"),
    ]
    assert resolve(junk).status == "unresolved"
    assert resolve(junk + [good]).kafka_cluster == "example-a"
    # Identity statements that are present but not well-formed make the identity malformed, never an error.
    for raw in ({"parent_reference": "x", "kafka_cluster": ["a"]}, {"parent_reference": {"kind": 1, "name": None}}, "not a dict"):
        got = resolve([*junk, good, fact("Pod", POD["name"], raw_obs=raw)])
        assert got == ClusterIdentity(status="unresolved", reason="malformed_identity")
    assert resolve(None).status == "unresolved"
    assert resolve("junk").status == "unresolved"
    assert resolve([good], now="garbage").status == "unresolved"
    assert resolve([good], now=None).status == "unresolved"
    assert resolve([good], name=None).status == "unresolved"
    assert resolve([good], kind=None).status == "unresolved"


# --- two references to the same object are one parent -----------------------------------------------------


def _podset_chain(*parent_refs):
    """The Pod carries one fact per parent reference; the StrimziPodSet names Kafka cluster example-a."""
    return [
        *[fact("Pod", POD["name"], parent=r) for r in parent_refs],
        fact("StrimziPodSet", "ps", parent=ref("Kafka", "example-a", "kafka.strimzi.io"), api_group="core.strimzi.io"),
    ]


def test_parent_references_differing_only_by_the_presence_of_a_uid_are_one_parent():
    facts = _podset_chain(ref("StrimziPodSet", "ps", "core.strimzi.io", uid="u-1"), ref("StrimziPodSet", "ps", "core.strimzi.io"))
    assert resolve(facts) == ClusterIdentity(status="resolved", kafka_cluster="example-a", source="owner-chain")


def test_parent_references_differing_only_by_the_presence_of_an_api_group_are_one_parent():
    facts = _podset_chain(ref("StrimziPodSet", "ps", "core.strimzi.io"), ref("StrimziPodSet", "ps", ""), ref("strimzipodset", "ps"))
    assert resolve(facts).kafka_cluster == "example-a"


def test_parent_references_with_two_different_uids_conflict():
    facts = _podset_chain(ref("StrimziPodSet", "ps", "core.strimzi.io", uid="u-1"), ref("StrimziPodSet", "ps", "core.strimzi.io", uid="u-2"))
    assert resolve(facts) == ClusterIdentity(status="unresolved", reason="conflicting_identity")


def test_parent_references_with_two_different_api_groups_conflict():
    facts = _podset_chain(ref("StrimziPodSet", "ps", "core.strimzi.io"), ref("StrimziPodSet", "ps", "other.example.com"))
    assert resolve(facts).reason == "conflicting_identity"


def test_parent_references_of_a_core_kind_treat_an_empty_group_as_core():
    pod_parent = [ref("ConfigMap", "cm", ""), ref("ConfigMap", "cm", "core")]
    facts = [fact("Pod", POD["name"], parent=r) for r in pod_parent] + [fact("ConfigMap", "cm", label="example-a")]
    assert resolve(facts).kafka_cluster == "example-a"
    other = [fact("Pod", POD["name"], parent=r) for r in (ref("ConfigMap", "cm", ""), ref("ConfigMap", "cm", "apps"))]
    assert resolve(other + [fact("ConfigMap", "cm", label="example-a")]).reason == "conflicting_identity"


def test_parent_references_of_different_objects_still_conflict():
    facts = _podset_chain(ref("StrimziPodSet", "ps", "core.strimzi.io"), ref("StrimziPodSet", "other", "core.strimzi.io"))
    assert resolve(facts).reason == "conflicting_identity"


def test_a_malformed_label_gives_malformed_identity_and_is_never_read_as_a_name():
    for value in (True, 7, ["example-a"], {"n": "example-a"}):
        got = resolve([fact("Pod", POD["name"], label=value)])
        assert got == ClusterIdentity(status="unresolved", reason="malformed_identity"), value


def test_a_malformed_label_beside_a_usable_owner_chain_is_still_malformed():
    got = resolve([fact("Pod", POD["name"], label=True, parent=ref("Kafka", "example-a", "kafka.strimzi.io"))])
    assert got == ClusterIdentity(status="unresolved", reason="malformed_identity")


@pytest.mark.parametrize("value", ["example-a\u200b", "\ufeffexample-a", "\u0435\u0445ample-a", "\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45-a", "example-a.", "example_a", "EXAMPLE-A", "-a", "a" * 254, " example-a", "example-a\n"])
def test_names_that_cannot_be_a_cluster_name_are_malformed(value):
    assert not is_cluster_name(value)
    assert resolve([fact("Pod", POD["name"], label=value)]).reason == "malformed_identity"
    parent = resolve([fact("Pod", POD["name"], parent=ref("Kafka", value, "kafka.strimzi.io"))])
    assert parent.reason == "malformed_identity"
    assert resolve([], kind="Kafka", name=value).reason == "malformed_identity"


def test_is_cluster_name_table():
    for ok in ("a", "example-a", "a.b-c", "a.b", "a-b.c-d", "0", "a" * 253, "a1"):
        assert is_cluster_name(ok), ok
    for bad in ("example..b", "example.-b", "example-.b", "example-a\n", "", "-", "a-", "-a", ".a", "a.", "A", "a b", "a/b", None, 5, True, ["a"], b"a", "a" * 254):
        assert not is_cluster_name(bad), bad


@pytest.mark.parametrize("bad_ref", [
    {"kind": "Kafka", "name": "example-b", "api_group": 5},
    {"kind": "Kafka", "name": "example-b", "api_group": True},
    {"kind": "Kafka", "name": "example-b", "api_group": ["x"]},
    {"kind": "Kafka", "name": "example-b", "namespace": 5},
    {"kind": "Kafka", "name": "example-b", "cluster": ["x"]},
    {"kind": "Kafka", "name": 5},
    {"kind": None, "name": "example-b"},
    {"kind": " ", "name": "example-b"},
    ["Kafka", "example-b"],
    "Kafka/example-b",
])
def test_a_malformed_parent_reference_is_not_resolved_alone_or_beside_a_usable_one(bad_ref):
    assert resolve([fact("Pod", POD["name"], parent=bad_ref)]).reason == "malformed_identity"
    usable = fact("Pod", POD["name"], parent=ref("Kafka", "example-a", "kafka.strimzi.io"))
    got = resolve([usable, fact("Pod", POD["name"], parent=bad_ref)])
    assert got == ClusterIdentity(status="unresolved", reason="malformed_identity")


def test_malformed_evidence_on_the_owner_chain_makes_the_identity_malformed():
    facts = [
        fact("Pod", POD["name"], parent=ref("StrimziPodSet", "ps", "core.strimzi.io")),
        fact("StrimziPodSet", "ps", api_group="core.strimzi.io", parent={"kind": "Kafka", "name": "example-a", "api_group": 5}),
    ]
    assert resolve(facts).reason == "malformed_identity"


def test_conflicting_keeps_its_reason_when_malformed_evidence_is_also_present():
    facts = [fact("Pod", POD["name"], label="example-a"), fact("Pod", POD["name"], label="example-b"), fact("Pod", POD["name"], label=True)]
    assert resolve(facts).reason == "conflicting_identity"


def test_an_exception_while_resolving_is_malformed_identity_not_no_identity(monkeypatch):
    from ksre import identity

    def boom(*a, **k):
        raise RuntimeError("forced")

    monkeypatch.setattr(identity, "_walk", boom)
    got = resolve([fact("Pod", POD["name"], label="example-a")])
    assert got == ClusterIdentity(status="unresolved", reason="malformed_identity")


def test_input_that_cannot_be_resolved_is_malformed_identity_without_monkeypatching():
    good = fact("Pod", POD["name"], label="example-a")
    for over in ({"now": "garbage"}, {"now": None}):
        assert resolve([good], **over).reason == "malformed_identity", over


@pytest.mark.parametrize("raw", ["example-a", ["example-a"], 5, True])
def test_an_ownership_observation_that_is_not_an_object_is_malformed_not_dropped(raw):
    assert resolve([fact("Pod", POD["name"], label="example-a"), fact("Pod", POD["name"], raw_obs=raw)]).reason == "malformed_identity"
    # for a fact of another object it is irrelevant
    other = fact("Pod", "other-pod", raw_obs=raw)
    assert resolve([fact("Pod", POD["name"], label="example-a"), other]).kafka_cluster == "example-a"

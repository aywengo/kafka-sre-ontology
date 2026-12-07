"""Tests for the deterministic ownership resolver (src/ksre/ownership.py)."""

from __future__ import annotations

from pathlib import Path
import yaml
import pytest

from ksre.ownership import Target, resolve_ownership

FIXTURES = Path(__file__).parent / "fixtures" / "ownership"
OPERATIONAL = Path(__file__).parent.parent / "operational"


@pytest.fixture
def ownership_doc() -> dict:
    with open(OPERATIONAL / "ownership.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


@pytest.fixture
def known_owner_facts() -> list[dict]:
    with open(FIXTURES / "known_owner.yaml", encoding="utf-8") as f:
        data = yaml.safe_load(f)
        return data["facts"]


@pytest.fixture
def stale_or_conflicting_cases() -> dict:
    with open(FIXTURES / "stale_or_conflicting.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)["cases"]


def test_known_owner_resolves_and_blocks_live_secret_patch(ownership_doc, known_owner_facts):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )
    # Observed at 2026-11-29T22:00:00Z with max_age 3600; evaluated at 22:30:00Z (fresh)
    result = resolve_ownership(ownership_doc, target, known_owner_facts, "2026-11-29T22:30:00Z")

    assert result.status == "resolved"
    assert result.grants_write_authority is False
    assert result.canonical_mutation_path == "gitops_commit"
    assert result.safe_change_target == "ksre:resource/gitops-kafka-repo"
    assert result.blocked is True
    assert "ksre:ownership-invariant/R1" in result.invariants_violated
    assert "kubectl patch secret" in result.prohibited_actions
    assert result.missing_evidence == []


def test_stale_facts_return_unresolved_and_request_evidence(ownership_doc, stale_or_conflicting_cases):
    stale_facts = stale_or_conflicting_cases["stale_case"]["facts"]
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )
    # Observed on 2026-11-20 with max_age 300; evaluated on 2026-11-29 (stale)
    result = resolve_ownership(ownership_doc, target, stale_facts, "2026-11-29T22:30:00Z")

    assert result.status == "ownership_unresolved"
    assert result.grants_write_authority is False
    assert result.canonical_mutation_path is None
    assert result.reason == "evidence_stale"
    assert "ksre:collector/inspect-tls-cert-metadata" in result.missing_evidence


def test_conflicting_controller_returns_unresolved(ownership_doc, stale_or_conflicting_cases):
    conflicting_facts = stale_or_conflicting_cases["conflicting_case"]["facts"]
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )
    # Evaluated when fresh, but reconciling_controller is conflicting
    result = resolve_ownership(ownership_doc, target, conflicting_facts, "2026-11-29T22:30:00Z")

    assert result.status == "ownership_unresolved"
    assert result.grants_write_authority is False
    assert result.canonical_mutation_path is None
    assert "ksre:collector/inspect-argocd-sync-drift" in result.missing_evidence


def test_missing_facts_return_unresolved(ownership_doc):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Pod",
        name="example-cluster-kafka-0",
        action="kubectl delete pod",
    )
    result = resolve_ownership(ownership_doc, target, [], "2026-11-29T22:30:00Z")

    assert result.status == "ownership_unresolved"
    assert result.grants_write_authority is False
    assert result.canonical_mutation_path is None
    assert len(result.missing_evidence) > 0


def test_target_bound_full_identity_matching(ownership_doc, known_owner_facts):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        api_group="custom.unmatched.group",
        action="kubectl patch secret",
    )
    result = resolve_ownership(ownership_doc, target, known_owner_facts, "2026-11-29T22:30:00Z")
    assert result.status == "ownership_unresolved"
    assert result.reason == "no_evidence_for_target"


def test_unrelated_gitops_fact_does_not_resolve_stale_target_link(ownership_doc):
    bundle = [
        # Stale target fact
        {
            "id": "ksre:fact/stale-target",
            "target": {
                "cluster": "example-cluster",
                "namespace": "kafka",
                "kind": "Secret",
                "name": "example-cluster-cluster-ca-cert",
            },
            "claim": "Stale target fact.",
            "applies_when": {"kafka_version_range": ">=3.7.0", "sync_state": "Synced"},
            "observed_at": "2026-11-20T00:00:00Z",
            "max_age_seconds": 300,
            "evidence_ref": {
                "collector_id": "ksre:collector/inspect-resource-ownership",
                "ref": "secret/example-cluster-cluster-ca-cert",
            },
            "ownership_observation": {
                "reconciling_controller": "kafka.strimzi.io/cluster-operator",
                "owned_live_resource": "ksre:resource/operator-ca-secret",
                "sync_state": "Synced",
            },
            "preconditions": [],
            "contraindications": [],
            "grants_write_authority": False,
        },
        # Fresh GitOps fact for an UNRELATED deployment
        {
            "id": "ksre:fact/unrelated-gitops",
            "target": {
                "cluster": "other-cluster",
                "namespace": "other-namespace",
                "kind": "Kafka",
                "name": "other-kafka",
            },
            "claim": "Fresh GitOps fact for unrelated cluster.",
            "applies_when": {"kafka_version_range": ">=3.7.0", "sync_state": "Synced"},
            "observed_at": "2026-11-29T22:00:00Z",
            "max_age_seconds": 3600,
            "evidence_ref": {
                "collector_id": "ksre:collector/inspect-argocd-sync-drift",
                "ref": "app/other-app",
            },
            "ownership_observation": {
                "git_source": "https://github.com/example/other-gitops",
                "reconciling_controller": "argoproj.io/application",
                "owned_live_resource": "ksre:resource/strimzi-kafka-cr",
                "sync_state": "Synced",
            },
            "preconditions": [],
            "contraindications": [],
            "grants_write_authority": False,
        },
    ]
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )
    result = resolve_ownership(ownership_doc, target, bundle, "2026-11-29T22:30:00Z")
    assert result.status == "ownership_unresolved"
    assert result.reason == "evidence_stale"


def test_collector_without_ownership_telemetry_rejected_as_evidence(ownership_doc, known_owner_facts):
    # Mutate collector_id to one that only emits cert expiration, not ownership
    bad_facts = [
        dict(
            known_owner_facts[0],
            evidence_ref={
                "collector_id": "ksre:collector/inspect-tls-cert-metadata",
                "ref": "secret/example-cluster-cluster-ca-cert",
            },
        ),
        known_owner_facts[1],
    ]
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )
    result = resolve_ownership(ownership_doc, target, bad_facts, "2026-11-29T22:30:00Z")
    assert result.status == "ownership_unresolved"
    assert result.reason == "invalid_collector_telemetry"
    assert "ksre:collector/inspect-resource-ownership" in result.missing_evidence


def test_unknown_unregistered_resource_returns_unresolved(ownership_doc):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="CustomService",
        name="my-service",
        action="kubectl delete service",
    )
    result = resolve_ownership(ownership_doc, target, [], "2026-11-29T22:30:00Z")
    assert result.status == "ownership_unresolved"
    assert result.ownership_status == "ownership_unresolved"
    assert result.grants_write_authority is False


def test_typed_operation_matching_and_separated_verdict_fields(ownership_doc, known_owner_facts):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        verb="patch",
    )
    result = resolve_ownership(ownership_doc, target, known_owner_facts, "2026-11-29T22:30:00Z")
    assert result.status == "resolved"
    assert result.ownership_status == "resolved"
    assert result.action_verdict == "prohibited"
    assert result.blocked is True
    assert result.prohibited_live_action == {
        "invariant_id": "ksre:ownership-invariant/R1",
        "on_violation": "block_destructive",
    }
    assert result.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    assert result.ultimate_desired_state_owner == "https://github.com/example/kafka-gitops"
    assert result.canonical_mutation_path == "gitops_commit"
    assert result.grants_write_authority is False


def test_unassessed_verdict_for_non_prohibited_action(ownership_doc, known_owner_facts):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        verb="get",
    )
    result = resolve_ownership(ownership_doc, target, known_owner_facts, "2026-11-29T22:30:00Z")
    assert result.status == "resolved"
    assert result.ownership_status == "resolved"
    assert result.action_verdict == "unassessed"
    assert result.blocked is False
    assert result.prohibited_live_action is None
    assert result.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    assert result.ultimate_desired_state_owner == "https://github.com/example/kafka-gitops"
    assert result.grants_write_authority is False


def test_direct_kafka_cr_query_resolves(ownership_doc, known_owner_facts):
    target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Kafka",
        name="example-cluster",
        verb="patch",
    )
    result = resolve_ownership(ownership_doc, target, known_owner_facts, "2026-11-29T22:30:00Z")
    assert result.status == "resolved"
    assert result.ownership_status == "resolved"
    assert result.action_verdict == "prohibited"
    assert result.blocked is True
    assert result.prohibited_live_action == {
        "invariant_id": "ksre:ownership-invariant/R3",
        "on_violation": "deny_and_redirect_to_gitops",
    }
    assert result.immediate_redirect == "ksre:resource/gitops-kafka-repo"
    assert result.ultimate_desired_state_owner == "https://github.com/example/kafka-gitops"
    assert result.canonical_mutation_path == "gitops_commit"
    assert result.grants_write_authority is False


def test_same_namespace_two_deployments_isolation(ownership_doc):
    facts_a = [
        {
            "id": "ksre:fact/cluster-a-secret",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Secret", "name": "cluster-a-ca-cert"},
            "claim": "CA Secret for cluster-a.",
            "applies_when": {"kafka_version_range": ">=3.7.0"},
            "observed_at": "2026-11-29T22:00:00Z",
            "max_age_seconds": 3600,
            "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership", "ref": "secret/a"},
            "ownership_observation": {
                "reconciling_controller": "kafka.strimzi.io/cluster-operator",
                "owned_live_resource": "ksre:resource/operator-ca-secret",
                "parent_reference": {
                    "cluster": "prod",
                    "namespace": "kafka",
                    "api_group": "kafka.strimzi.io",
                    "kind": "Kafka",
                    "name": "cluster-a",
                },
                "sync_state": "Synced",
            },
            "preconditions": [],
            "contraindications": [],
            "grants_write_authority": False,
        },
        {
            "id": "ksre:fact/cluster-a-kafka",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "cluster-a"},
            "claim": "Kafka CR for cluster-a.",
            "applies_when": {"kafka_version_range": ">=3.7.0"},
            "observed_at": "2026-11-29T22:00:00Z",
            "max_age_seconds": 3600,
            "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift", "ref": "app/a"},
            "ownership_observation": {
                "git_source": "https://github.com/example/gitops-a",
                "gitops_application": "app/cluster-a",
                "reconciling_controller": "argoproj.io/application",
                "owned_live_resource": "ksre:resource/strimzi-kafka-cr",
                "sync_state": "Synced",
            },
            "preconditions": [],
            "contraindications": [],
            "grants_write_authority": False,
        },
    ]

    facts_b = [
        {
            "id": "ksre:fact/cluster-b-secret",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Secret", "name": "cluster-b-ca-cert"},
            "claim": "CA Secret for cluster-b.",
            "applies_when": {"kafka_version_range": ">=3.7.0"},
            "observed_at": "2026-11-29T22:00:00Z",
            "max_age_seconds": 3600,
            "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership", "ref": "secret/b"},
            "ownership_observation": {
                "reconciling_controller": "kafka.strimzi.io/cluster-operator",
                "owned_live_resource": "ksre:resource/operator-ca-secret",
                "parent_reference": {
                    "cluster": "prod",
                    "namespace": "kafka",
                    "api_group": "kafka.strimzi.io",
                    "kind": "Kafka",
                    "name": "cluster-b",
                },
                "sync_state": "Synced",
            },
            "preconditions": [],
            "contraindications": [],
            "grants_write_authority": False,
        },
        {
            "id": "ksre:fact/cluster-b-kafka",
            "target": {"cluster": "prod", "namespace": "kafka", "kind": "Kafka", "name": "cluster-b"},
            "claim": "Kafka CR for cluster-b.",
            "applies_when": {"kafka_version_range": ">=3.7.0"},
            "observed_at": "2026-11-29T22:00:00Z",
            "max_age_seconds": 3600,
            "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift", "ref": "app/b"},
            "ownership_observation": {
                "git_source": "https://github.com/example/gitops-b",
                "gitops_application": "app/cluster-b",
                "reconciling_controller": "argoproj.io/application",
                "owned_live_resource": "ksre:resource/strimzi-kafka-cr",
                "sync_state": "Synced",
            },
            "preconditions": [],
            "contraindications": [],
            "grants_write_authority": False,
        },
    ]

    target_a = Target(cluster="prod", namespace="kafka", kind="Secret", name="cluster-a-ca-cert", verb="patch")

    # 1. Target A with only A's facts
    res_a_alone = resolve_ownership(ownership_doc, target_a, facts_a, "2026-11-29T22:30:00Z")
    assert res_a_alone.status == "resolved"
    assert res_a_alone.ultimate_desired_state_owner == "https://github.com/example/gitops-a"

    # 2. Target A with both A's and B's facts present in the same namespace -> identical result
    res_a_with_b = resolve_ownership(ownership_doc, target_a, facts_a + facts_b, "2026-11-29T22:30:00Z")
    assert res_a_with_b == res_a_alone

    # 3. Target A with only B's facts -> unresolved (cannot steal B's parent link)
    res_a_without_a = resolve_ownership(ownership_doc, target_a, facts_b, "2026-11-29T22:30:00Z")
    assert res_a_without_a.status == "ownership_unresolved"

    # 4. Target A when A's parent CR fact is removed (even though B's full chain exists in same namespace) -> unresolved
    res_a_no_parent = resolve_ownership(ownership_doc, target_a, [facts_a[0]] + facts_b, "2026-11-29T22:30:00Z")
    assert res_a_no_parent.status == "ownership_unresolved"
    assert res_a_no_parent.reason == "missing_parent_cr_evidence"


def test_observed_sync_state_vs_applies_when_condition(ownership_doc, known_owner_facts):
    target = Target(cluster="example-cluster", namespace="kafka", kind="Kafka", name="example-cluster")

    # (a) applies_when.sync_state: "Synced" with ownership_observation.sync_state: "OutOfSync" -> unresolved
    facts_outofsync = [
        dict(
            known_owner_facts[1],
            applies_when={"kafka_version_range": ">=3.7.0", "sync_state": "Synced"},
            ownership_observation=dict(known_owner_facts[1]["ownership_observation"], sync_state="OutOfSync"),
        )
    ]
    res_a = resolve_ownership(ownership_doc, target, facts_outofsync, "2026-11-29T22:30:00Z")
    assert res_a.status == "ownership_unresolved"
    assert res_a.reason == "gitops_out_of_sync"

    # (b) applies_when.sync_state: "Synced" with absent ownership_observation.sync_state -> unresolved
    obs_no_sync = dict(known_owner_facts[1]["ownership_observation"])
    obs_no_sync.pop("sync_state", None)
    facts_no_sync = [
        dict(
            known_owner_facts[1],
            applies_when={"kafka_version_range": ">=3.7.0", "sync_state": "Synced"},
            ownership_observation=obs_no_sync,
        )
    ]
    res_b = resolve_ownership(ownership_doc, target, facts_no_sync, "2026-11-29T22:30:00Z")
    assert res_b.status == "ownership_unresolved"
    assert res_b.reason == "gitops_out_of_sync"

    # (c) fresh observed sync_state: "Synced" matching condition -> resolved
    res_c = resolve_ownership(ownership_doc, target, [known_owner_facts[1]], "2026-11-29T22:30:00Z")
    assert res_c.status == "resolved"


def test_missing_collector_catalog_returns_unresolved(ownership_doc, known_owner_facts):
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert")
    empty_catalog_doc = {"version": "0.2.0", "namespace": "ksre", "collectors": []}
    res = resolve_ownership(ownership_doc, target, known_owner_facts, "2026-11-29T22:30:00Z", collectors_doc=empty_catalog_doc)
    assert res.status == "ownership_unresolved"
    assert res.reason == "missing_collector_catalog"


def test_gitops_binding_requires_synced_even_when_applies_when_omits_sync_state(ownership_doc, known_owner_facts):
    target = Target(cluster="example-cluster", namespace="kafka", kind="Kafka", name="example-cluster")

    # applies_when completely omits sync_state
    cr_fact_base = dict(known_owner_facts[1])
    cr_fact_base["applies_when"] = {"kafka_version_range": ">=3.7.0"}

    # 1. observed sync_state is None / absent -> unresolved ("gitops_out_of_sync")
    obs_none = dict(cr_fact_base["ownership_observation"])
    obs_none.pop("sync_state", None)
    res_none = resolve_ownership(
        ownership_doc,
        target,
        [dict(cr_fact_base, ownership_observation=obs_none)],
        "2026-11-29T22:30:00Z",
    )
    assert res_none.status == "ownership_unresolved"
    assert res_none.reason == "gitops_out_of_sync"
    assert "ksre:collector/inspect-argocd-sync-drift" in res_none.missing_evidence

    # 2. observed sync_state is OutOfSync -> unresolved ("gitops_out_of_sync")
    obs_out = dict(cr_fact_base["ownership_observation"], sync_state="OutOfSync")
    res_out = resolve_ownership(
        ownership_doc,
        target,
        [dict(cr_fact_base, ownership_observation=obs_out)],
        "2026-11-29T22:30:00Z",
    )
    assert res_out.status == "ownership_unresolved"
    assert res_out.reason == "gitops_out_of_sync"
    assert "ksre:collector/inspect-argocd-sync-drift" in res_out.missing_evidence

    # 3. observed sync_state is Synced -> resolved
    obs_synced = dict(cr_fact_base["ownership_observation"], sync_state="Synced")
    res_synced = resolve_ownership(
        ownership_doc,
        target,
        [dict(cr_fact_base, ownership_observation=obs_synced)],
        "2026-11-29T22:30:00Z",
    )
    assert res_synced.status == "resolved"


def test_conflicting_git_sources_returns_unresolved(ownership_doc, known_owner_facts):
    # Case A: Operator CR target with conflicting git_sources
    cr_target = Target(cluster="example-cluster", namespace="kafka", kind="Kafka", name="example-cluster")
    cr_fact_1 = dict(known_owner_facts[1], id="ksre:fact/kafka-cr-gitops-1")
    cr_fact_2 = dict(
        known_owner_facts[1],
        id="ksre:fact/kafka-cr-gitops-2",
        ownership_observation=dict(
            known_owner_facts[1]["ownership_observation"],
            git_source="https://github.com/example/conflicting-gitops",
        ),
    )

    res_cr = resolve_ownership(ownership_doc, cr_target, [cr_fact_1, cr_fact_2], "2026-11-29T22:30:00Z")
    assert res_cr.status == "ownership_unresolved"
    assert res_cr.reason == "conflicting_git_source"
    assert "ksre:collector/inspect-argocd-sync-drift" in res_cr.missing_evidence

    # Case B: Child resource target (Secret) whose parent CR facts have conflicting git_sources
    secret_target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
    )
    secret_fact = known_owner_facts[0]
    res_child = resolve_ownership(
        ownership_doc,
        secret_target,
        [secret_fact, cr_fact_1, cr_fact_2],
        "2026-11-29T22:30:00Z",
    )
    assert res_child.status == "ownership_unresolved"
    assert res_child.reason == "conflicting_git_source"
    assert "ksre:collector/inspect-argocd-sync-drift" in res_child.missing_evidence


def test_conflicting_parents_returns_unresolved_in_both_orders(ownership_doc, known_owner_facts):
    secret_target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
    )
    base_secret_fact = known_owner_facts[0]
    cr_fact_a = known_owner_facts[1]
    cr_fact_b = dict(
        known_owner_facts[1],
        id="ksre:fact/kafka-cr-cluster-b",
        target=dict(known_owner_facts[1]["target"], name="cluster-b"),
    )

    # Observation A names parent Kafka cluster "example-cluster"
    obs_a = dict(
        base_secret_fact,
        id="ksre:fact/secret-parent-a",
        ownership_observation=dict(
            base_secret_fact["ownership_observation"],
            parent_reference={
                "cluster": "example-cluster",
                "namespace": "kafka",
                "api_group": "kafka.strimzi.io",
                "kind": "Kafka",
                "name": "example-cluster",
            },
        ),
    )

    # Observation B names parent Kafka cluster "cluster-b"
    obs_b = dict(
        base_secret_fact,
        id="ksre:fact/secret-parent-b",
        ownership_observation=dict(
            base_secret_fact["ownership_observation"],
            parent_reference={
                "cluster": "example-cluster",
                "namespace": "kafka",
                "api_group": "kafka.strimzi.io",
                "kind": "Kafka",
                "name": "cluster-b",
            },
        ),
    )

    # 1. Order [obs_a, obs_b]
    res_ab = resolve_ownership(
        ownership_doc,
        secret_target,
        [obs_a, obs_b, cr_fact_a, cr_fact_b],
        "2026-11-29T22:30:00Z",
    )
    assert res_ab.status == "ownership_unresolved"
    assert res_ab.ownership_status == "ownership_unresolved"
    assert res_ab.action_verdict == "unassessed"
    assert res_ab.grants_write_authority is False
    assert res_ab.canonical_mutation_path is None
    assert res_ab.safe_change_target is None
    assert res_ab.immediate_redirect is None
    assert res_ab.ultimate_desired_state_owner is None
    assert res_ab.reason == "conflicting_parent_references"
    assert res_ab.missing_evidence == ["ksre:collector/inspect-resource-ownership"]

    # 2. Order [obs_b, obs_a]
    res_ba = resolve_ownership(
        ownership_doc,
        secret_target,
        [obs_b, obs_a, cr_fact_a, cr_fact_b],
        "2026-11-29T22:30:00Z",
    )
    assert res_ba.status == "ownership_unresolved"
    assert res_ba.ownership_status == "ownership_unresolved"
    assert res_ba.action_verdict == "unassessed"
    assert res_ba.grants_write_authority is False
    assert res_ba.canonical_mutation_path is None
    assert res_ba.safe_change_target is None
    assert res_ba.immediate_redirect is None
    assert res_ba.ultimate_desired_state_owner is None
    assert res_ba.reason == "conflicting_parent_references"
    assert res_ba.missing_evidence == ["ksre:collector/inspect-resource-ownership"]


def test_missing_or_conflicting_gitops_application(ownership_doc, known_owner_facts):
    cr_target = Target(cluster="example-cluster", namespace="kafka", kind="Kafka", name="example-cluster")
    secret_target = Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
    )
    secret_fact = known_owner_facts[0]
    cr_fact_base = known_owner_facts[1]

    # 1. Direct Kafka CR query omitting gitops_application -> ownership_unresolved
    obs_no_app = dict(cr_fact_base["ownership_observation"])
    obs_no_app.pop("gitops_application", None)
    cr_fact_no_app = dict(cr_fact_base, ownership_observation=obs_no_app)

    res_cr_no_app = resolve_ownership(ownership_doc, cr_target, [cr_fact_no_app], "2026-11-29T22:30:00Z")
    assert res_cr_no_app.status == "ownership_unresolved"
    assert res_cr_no_app.reason == "missing_gitops_application"
    assert res_cr_no_app.canonical_mutation_path is None
    assert res_cr_no_app.safe_change_target is None
    assert res_cr_no_app.immediate_redirect is None
    assert res_cr_no_app.ultimate_desired_state_owner is None
    assert res_cr_no_app.grants_write_authority is False
    assert "ksre:collector/inspect-argocd-sync-drift" in res_cr_no_app.missing_evidence

    # 2. Child Secret query whose parent Kafka CR fact omits gitops_application -> ownership_unresolved
    res_child_no_app = resolve_ownership(
        ownership_doc,
        secret_target,
        [secret_fact, cr_fact_no_app],
        "2026-11-29T22:30:00Z",
    )
    assert res_child_no_app.status == "ownership_unresolved"
    assert res_child_no_app.reason == "missing_gitops_application"
    assert res_child_no_app.canonical_mutation_path is None
    assert res_child_no_app.safe_change_target is None
    assert res_child_no_app.immediate_redirect is None
    assert res_child_no_app.ultimate_desired_state_owner is None
    assert res_child_no_app.grants_write_authority is False
    assert "ksre:collector/inspect-argocd-sync-drift" in res_child_no_app.missing_evidence

    # 3. Two different gitops_application names pointing at the same git_source
    cr_fact_app_1 = dict(
        cr_fact_base,
        id="ksre:fact/kafka-cr-app-1",
        ownership_observation=dict(cr_fact_base["ownership_observation"], gitops_application="app/kafka-app-1"),
    )
    cr_fact_app_2 = dict(
        cr_fact_base,
        id="ksre:fact/kafka-cr-app-2",
        ownership_observation=dict(cr_fact_base["ownership_observation"], gitops_application="app/kafka-app-2"),
    )

    # 3a. Direct Kafka CR query with conflicting apps in both orders
    res_cr_apps_12 = resolve_ownership(
        ownership_doc, cr_target, [cr_fact_app_1, cr_fact_app_2], "2026-11-29T22:30:00Z"
    )
    assert res_cr_apps_12.status == "ownership_unresolved"
    assert res_cr_apps_12.reason == "conflicting_gitops_application"
    assert res_cr_apps_12.canonical_mutation_path is None
    assert res_cr_apps_12.safe_change_target is None
    assert res_cr_apps_12.immediate_redirect is None
    assert res_cr_apps_12.ultimate_desired_state_owner is None
    assert res_cr_apps_12.grants_write_authority is False
    assert "ksre:collector/inspect-argocd-sync-drift" in res_cr_apps_12.missing_evidence

    res_cr_apps_21 = resolve_ownership(
        ownership_doc, cr_target, [cr_fact_app_2, cr_fact_app_1], "2026-11-29T22:30:00Z"
    )
    assert res_cr_apps_21.status == "ownership_unresolved"
    assert res_cr_apps_21.reason == "conflicting_gitops_application"
    assert res_cr_apps_21.canonical_mutation_path is None
    assert res_cr_apps_21.safe_change_target is None
    assert res_cr_apps_21.immediate_redirect is None
    assert res_cr_apps_21.ultimate_desired_state_owner is None
    assert res_cr_apps_21.grants_write_authority is False
    assert "ksre:collector/inspect-argocd-sync-drift" in res_cr_apps_21.missing_evidence

    # 3b. Child Secret query with conflicting apps on parent in both orders
    res_child_apps_12 = resolve_ownership(
        ownership_doc, secret_target, [secret_fact, cr_fact_app_1, cr_fact_app_2], "2026-11-29T22:30:00Z"
    )
    assert res_child_apps_12.status == "ownership_unresolved"
    assert res_child_apps_12.reason == "conflicting_gitops_application"
    assert res_child_apps_12.canonical_mutation_path is None
    assert res_child_apps_12.safe_change_target is None
    assert res_child_apps_12.immediate_redirect is None
    assert res_child_apps_12.ultimate_desired_state_owner is None
    assert res_child_apps_12.grants_write_authority is False
    assert "ksre:collector/inspect-argocd-sync-drift" in res_child_apps_12.missing_evidence

    res_child_apps_21 = resolve_ownership(
        ownership_doc, secret_target, [secret_fact, cr_fact_app_2, cr_fact_app_1], "2026-11-29T22:30:00Z"
    )
    assert res_child_apps_21.status == "ownership_unresolved"
    assert res_child_apps_21.reason == "conflicting_gitops_application"
    assert res_child_apps_21.canonical_mutation_path is None
    assert res_child_apps_21.safe_change_target is None
    assert res_child_apps_21.immediate_redirect is None
    assert res_child_apps_21.ultimate_desired_state_owner is None
    assert res_child_apps_21.grants_write_authority is False
    assert "ksre:collector/inspect-argocd-sync-drift" in res_child_apps_21.missing_evidence

    # 4. Duplicate identical observations of the same complete chain -> still resolved!
    dup_secret_fact_1 = dict(secret_fact, id="ksre:fact/secret-dup-1")
    dup_secret_fact_2 = dict(secret_fact, id="ksre:fact/secret-dup-2")
    dup_cr_fact_1 = dict(cr_fact_base, id="ksre:fact/cr-dup-1")
    dup_cr_fact_2 = dict(cr_fact_base, id="ksre:fact/cr-dup-2")

    res_dup_chain = resolve_ownership(
        ownership_doc,
        secret_target,
        [dup_secret_fact_1, dup_secret_fact_2, dup_cr_fact_1, dup_cr_fact_2],
        "2026-11-29T22:30:00Z",
    )
    assert res_dup_chain.status == "resolved"
    assert res_dup_chain.ownership_status == "resolved"
    assert res_dup_chain.grants_write_authority is False
    assert res_dup_chain.ultimate_desired_state_owner == "https://github.com/example/kafka-gitops"




def _secret_target() -> Target:
    return Target(
        cluster="example-cluster",
        namespace="kafka",
        kind="Secret",
        name="example-cluster-cluster-ca-cert",
        action="kubectl patch secret",
    )


def _with_kafka_cluster(facts: list[dict], kafka_cluster: str) -> list[dict]:
    labelled = [dict(f) for f in facts]
    labelled[0]["ownership_observation"] = dict(labelled[0]["ownership_observation"], kafka_cluster=kafka_cluster)
    return labelled


def test_label_that_disagrees_with_the_owner_chain_is_unresolved(ownership_doc, known_owner_facts):
    facts = _with_kafka_cluster(known_owner_facts, "other-cluster")
    result = resolve_ownership(ownership_doc, _secret_target(), facts, "2026-11-29T22:30:00Z")
    assert result.status == "ownership_unresolved"
    assert result.ownership_status == "ownership_unresolved"
    assert result.action_verdict == "unassessed"
    assert result.grants_write_authority is False
    assert result.canonical_mutation_path is None
    assert result.reason == "conflicting_cluster_identity"
    assert result.missing_evidence == ["ksre:collector/inspect-resource-ownership"]


def test_label_that_agrees_with_the_owner_chain_changes_nothing(ownership_doc, known_owner_facts):
    plain = resolve_ownership(ownership_doc, _secret_target(), known_owner_facts, "2026-11-29T22:30:00Z")
    facts = _with_kafka_cluster(known_owner_facts, "example-cluster")
    labelled = resolve_ownership(ownership_doc, _secret_target(), facts, "2026-11-29T22:30:00Z")
    assert plain.status == labelled.status == "resolved"
    assert plain == labelled


def test_stale_conflicting_label_is_not_used_so_the_existing_reason_stands(ownership_doc, known_owner_facts):
    # The only evidence is stale, so the identity check has nothing to use.
    facts = _with_kafka_cluster(known_owner_facts, "other-cluster")
    facts[0]["observed_at"] = "2026-11-29T20:00:00Z"
    facts[0]["max_age_seconds"] = 60
    result = resolve_ownership(ownership_doc, _secret_target(), facts, "2026-11-29T22:30:00Z")
    assert result.reason == "evidence_stale"

"""Tests for the deterministic ownership resolver (src/ksre/ownership.py)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import yaml
import pytest

from ksre import verdicts
from ksre.ownership import OperationRule, Target, is_operation_prohibited, operation_rule, resolve_ownership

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
    # A read: nothing prohibits it, so the conflict is reported (a prohibited verb stays prohibited).
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", verb="get")
    result = resolve_ownership(ownership_doc, target, facts, "2026-11-29T22:30:00Z")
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


# --- StatefulSet and StrimziPodSet ----------------------------------------------------------------------------

NOW = "2026-11-29T22:30:00Z"
OPERATOR = "kafka.strimzi.io/cluster-operator"


def _workload_fact(kind: str, name: str, group: str, parent: tuple[str, str, str] | None, controller: str | None, resource: str) -> dict:
    observation: dict = {"owned_live_resource": resource}
    if controller is not None:
        observation["reconciling_controller"] = controller
    if parent is not None:
        observation["parent_reference"] = {
            "cluster": "example-cluster",
            "namespace": "kafka",
            "api_group": parent[0],
            "kind": parent[1],
            "name": parent[2],
        }
    return {
        "id": f"ksre:fact/{name}-ownership",
        "target": {"cluster": "example-cluster", "namespace": "kafka", "kind": kind, "name": name, "api_group": group},
        "claim": f"{kind} {name} is owned by the Strimzi Cluster Operator.",
        "applies_when": {},
        "observed_at": "2026-11-29T22:00:00Z",
        "max_age_seconds": 3600,
        "evidence_ref": {"collector_id": "ksre:collector/inspect-resource-ownership", "ref": f"{kind.lower()}/{name}", "digest": "sha256:d41d8cd98f00b204e9800998ecf8427e"},
        "ownership_observation": observation,
        "preconditions": [],
        "contraindications": [],
        "grants_write_authority": False,
    }


def _gitops_fact(kind: str, name: str, resource: str) -> dict:
    return {
        "id": f"ksre:fact/{name}-gitops",
        "target": {"cluster": "example-cluster", "namespace": "kafka", "kind": kind, "name": name, "api_group": "kafka.strimzi.io"},
        "claim": f"{kind} {name} is synchronized by Argo CD from Git desired state.",
        "applies_when": {"sync_state": "Synced"},
        "observed_at": "2026-11-29T22:00:00Z",
        "max_age_seconds": 3600,
        "evidence_ref": {"collector_id": "ksre:collector/inspect-argocd-sync-drift", "ref": "app/kafka-cluster-apps", "digest": "sha256:e3b0c44298fc1c149afbf4c8996fb924"},
        "ownership_observation": {
            "git_source": "https://github.com/example/kafka-gitops",
            "gitops_application": "app/kafka-cluster-apps",
            "reconciling_controller": "argoproj.io/application",
            "owned_live_resource": resource,
            "sync_state": "Synced",
        },
        "preconditions": [],
        "contraindications": [],
        "grants_write_authority": False,
    }


def _statefulset_facts(controller: str | None = OPERATOR) -> list[dict]:
    return [
        _workload_fact("StatefulSet", "example-cluster-kafka", "apps", ("kafka.strimzi.io", "Kafka", "example-cluster"), controller, "ksre:resource/broker-statefulset"),
        _gitops_fact("Kafka", "example-cluster", "ksre:resource/strimzi-kafka-cr"),
    ]


def _podset_facts(controller: str | None = OPERATOR) -> list[dict]:
    return [
        _workload_fact("StrimziPodSet", "example-cluster-broker", "core.strimzi.io", ("kafka.strimzi.io", "KafkaNodePool", "broker"), controller, "ksre:resource/broker-strimzipodset"),
        _gitops_fact("KafkaNodePool", "broker", "ksre:resource/strimzi-nodepool-cr"),
    ]


def _statefulset(verb: str) -> Target:
    return Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", api_group="apps", verb=verb)


def _podset(verb: str) -> Target:
    return Target(cluster="example-cluster", namespace="kafka", kind="StrimziPodSet", name="example-cluster-broker", api_group="core.strimzi.io", verb=verb)


def _redirect_verdict(res, gate: str = "tool-execution") -> dict:
    return verdicts.operation_verdict(
        forbidden_operations=None,
        on_violation=res.prohibited_live_action["on_violation"],
        redirect_target=res.immediate_redirect,
        gate_context=gate,
    )


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_statefulset_patch_is_redirected_to_the_kafka_cr(ownership_doc, gate):
    res = resolve_ownership(ownership_doc, _statefulset("patch"), _statefulset_facts(), NOW)
    assert res.status == "resolved"
    assert res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R4"]
    assert res.prohibited_live_action == {"invariant_id": "ksre:ownership-invariant/R4", "on_violation": "deny_and_redirect_to_cr"}
    assert res.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    payload = _redirect_verdict(res, gate)
    assert payload["verdict"] == "repair"
    assert [v["redirect_target"] for v in payload["violations"]] == ["ksre:resource/strimzi-kafka-cr"]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_strimzipodset_patch_is_redirected_to_the_node_pool_cr(ownership_doc, gate):
    res = resolve_ownership(ownership_doc, _podset("patch"), _podset_facts(), NOW)
    assert res.status == "resolved"
    assert res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R5"]
    assert res.prohibited_live_action == {"invariant_id": "ksre:ownership-invariant/R5", "on_violation": "deny_and_redirect_to_cr"}
    assert res.immediate_redirect == "ksre:resource/strimzi-nodepool-cr"
    payload = _redirect_verdict(res, gate)
    assert payload["verdict"] == "repair"
    assert [v["redirect_target"] for v in payload["violations"]] == ["ksre:resource/strimzi-nodepool-cr"]


def _podset_owned_by_kafka(controller: str | None = OPERATOR) -> list[dict]:
    return [
        _workload_fact(
            "StrimziPodSet",
            "example-cluster-broker",
            "core.strimzi.io",
            ("kafka.strimzi.io", "Kafka", "example-cluster"),
            controller,
            "ksre:resource/broker-strimzipodset",
        ),
        _gitops_fact("Kafka", "example-cluster", "ksre:resource/strimzi-kafka-cr"),
    ]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_strimzipodset_owned_by_kafka_redirects_to_the_kafka_cr(ownership_doc, gate):
    res = resolve_ownership(ownership_doc, _podset("patch"), _podset_owned_by_kafka(), NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R5"]
    assert res.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    payload = _redirect_verdict(res, gate)
    assert payload["verdict"] == "repair"
    assert [v["redirect_target"] for v in payload["violations"]] == ["ksre:resource/strimzi-kafka-cr"]


@pytest.mark.parametrize("make_target,make_facts", [(_statefulset, _statefulset_facts), (_podset, _podset_facts)])
@pytest.mark.parametrize("verb", ["get", "annotate", "label"])
def test_read_and_annotate_verbs_on_the_workloads_are_not_blocked(ownership_doc, make_target, make_facts, verb):
    res = resolve_ownership(ownership_doc, make_target(verb), make_facts(), NOW)
    assert res.status == "resolved"
    assert res.blocked is False
    assert res.prohibited_live_action is None


def test_statefulset_reconciled_by_another_controller_is_never_redirected(ownership_doc):
    res = resolve_ownership(ownership_doc, _statefulset("patch"), _statefulset_facts("example.io/other-operator"), NOW)
    assert res.status == "ownership_unresolved"
    assert res.reason == "conflicting_reconciliation"
    assert res.reason != "unregistered_resource"
    assert res.blocked is False
    assert res.immediate_redirect is None
    assert res.prohibited_live_action is None


def test_statefulset_without_an_observed_reconciler_is_held_not_redirected(ownership_doc):
    res = resolve_ownership(ownership_doc, _statefulset("patch"), _statefulset_facts(None), NOW)
    assert res.status == "ownership_unresolved"
    assert res.reason == "missing_reconciler_evidence"
    assert res.missing_evidence == ["ksre:collector/inspect-resource-ownership"]
    assert res.blocked is False
    assert res.immediate_redirect is None
    assert res.prohibited_live_action is None
    assert res.grants_write_authority is False


def test_statefulset_with_a_stale_reconciler_observation_is_not_matched(ownership_doc):
    facts = _statefulset_facts()
    facts[0]["observed_at"] = "2026-11-29T20:00:00Z"
    res = resolve_ownership(ownership_doc, _statefulset("patch"), facts, NOW)
    assert res.status == "ownership_unresolved"
    assert res.reason == "evidence_stale"
    assert res.blocked is False and res.immediate_redirect is None


def test_strimzipodset_needs_no_reconciler_evidence(ownership_doc):
    res = resolve_ownership(ownership_doc, _podset("patch"), _podset_facts(None), NOW)
    assert res.status == "resolved"
    assert res.blocked is True
    assert res.immediate_redirect == "ksre:resource/strimzi-nodepool-cr"


def test_only_the_statefulset_requires_reconciler_evidence(ownership_doc):
    flagged = {r["kind"] for r in ownership_doc["resources"] if r.get("requires_reconciler_evidence")}
    assert flagged == {"StatefulSet"}


# --- operation_rule -------------------------------------------------------------------------------------------


def test_operation_rule_prohibits_every_verb_of_r4_and_r5(ownership_doc):
    verbs = ["delete", "patch", "edit", "scale", "apply", "replace", "set", "rollout", "update", "deletecollection"]
    for kind, group, inv, redirect, res_id in [
        ("StatefulSet", "apps", "ksre:ownership-invariant/R4", "ksre:resource/strimzi-kafka-cr", "ksre:resource/broker-statefulset"),
        # R5's catalog names a node pool. Without an observed parent the specific redirect is withheld.
        ("StrimziPodSet", "core.strimzi.io", "ksre:ownership-invariant/R5", None, "ksre:resource/broker-strimzipodset"),
    ]:
        for verb in verbs:
            rule = operation_rule(ownership_doc, verb=verb, resource_kind=kind, api_group=group, reconciling_controller=OPERATOR)
            assert rule == OperationRule("prohibited", res_id, inv, "deny_and_redirect_to_cr", redirect)


@pytest.mark.parametrize(
    "parent_kind,redirect",
    [("Kafka", "ksre:resource/strimzi-kafka-cr"), ("KafkaNodePool", "ksre:resource/strimzi-nodepool-cr"), ("KafkaCluster", "ksre:resource/strimzi-kafka-cr")],
)
def test_operation_rule_uses_the_observed_parent_for_r5(ownership_doc, parent_kind, redirect):
    rule = operation_rule(
        ownership_doc,
        verb="patch",
        resource_kind="StrimziPodSet",
        api_group="core.strimzi.io",
        parent_kind=parent_kind,
    )
    assert rule == OperationRule(
        "prohibited",
        "ksre:resource/broker-strimzipodset",
        "ksre:ownership-invariant/R5",
        "deny_and_redirect_to_cr",
        redirect,
    )


def test_operation_rule_withholds_the_r5_redirect_without_a_parent(ownership_doc):
    rule = operation_rule(ownership_doc, verb="patch", resource_kind="StrimziPodSet", api_group="core.strimzi.io")
    assert rule.status == "prohibited" and rule.redirect_target is None


@pytest.mark.parametrize(
    "parent_kind,parent_group,redirect",
    [
        ("Kafka", "kafka.strimzi.io", "ksre:resource/strimzi-kafka-cr"),
        ("Kafka", "Kafka.Strimzi.IO", "ksre:resource/strimzi-kafka-cr"),
        ("KafkaCluster", "kafka.strimzi.io", "ksre:resource/strimzi-kafka-cr"),
        ("KafkaNodePool", "kafka.strimzi.io", "ksre:resource/strimzi-nodepool-cr"),
        ("Kafka", "", "ksre:resource/strimzi-kafka-cr"),
        ("Kafka", "other.example.com", None),
        ("KafkaCluster", "other.example.com", None),
        ("KafkaNodePool", "other.example.com", None),
    ],
)
def test_r5_redirect_follows_the_registered_parent_group(ownership_doc, parent_kind, parent_group, redirect):
    rule = operation_rule(
        ownership_doc,
        verb="patch",
        resource_kind="StrimziPodSet",
        api_group="core.strimzi.io",
        parent_kind=parent_kind,
        parent_api_group=parent_group,
    )
    assert rule.status == "prohibited"
    assert rule.invariant == "ksre:ownership-invariant/R5"
    assert rule.redirect_target == redirect


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_r5_withholds_the_redirect_when_the_parent_group_conflicts(ownership_doc, gate):
    """A Kafka-kind parent in another API group keeps the prohibition and does not name a Strimzi resource."""
    facts = _podset_owned_by_kafka()
    facts[0]["ownership_observation"]["parent_reference"]["api_group"] = "other.example.com"
    facts[1]["target"]["api_group"] = "other.example.com"
    res = resolve_ownership(ownership_doc, _podset("patch"), facts, NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R5"]
    assert res.immediate_redirect is None
    payload = _redirect_verdict(res, gate)
    assert payload["verdict"] == "repair"
    assert "redirect_target" not in payload["violations"][0]


@pytest.mark.parametrize("gate", ["tool-execution", "proposal"])
def test_r5_uses_the_group_stated_on_the_matched_parent_when_the_reference_omits_it(ownership_doc, gate):
    """A child reference with no API group still sees the group on the matched parent fact."""
    facts = _podset_owned_by_kafka()
    del facts[0]["ownership_observation"]["parent_reference"]["api_group"]
    facts[1]["target"]["api_group"] = "operator.example.com"
    res = resolve_ownership(ownership_doc, _podset("patch"), facts, NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R5"]
    assert res.immediate_redirect is None
    payload = _redirect_verdict(res, gate)
    assert payload["verdict"] == "repair"
    assert "redirect_target" not in payload["violations"][0]


def test_r5_keeps_the_redirect_when_the_parent_group_is_absent_everywhere(ownership_doc):
    facts = _podset_owned_by_kafka()
    del facts[0]["ownership_observation"]["parent_reference"]["api_group"]
    del facts[1]["target"]["api_group"]
    res = resolve_ownership(ownership_doc, _podset("patch"), facts, NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.immediate_redirect == "ksre:resource/strimzi-kafka-cr"


@pytest.mark.parametrize(
    "verb,prohibited",
    [("rollout status", False), ("rollout history", False), ("rollout restart", True), ("rollout", True)],
)
def test_rollout_subcommands_are_read_or_mutating(ownership_doc, verb, prohibited):
    for kind, group, controller in (
        ("StatefulSet", "apps", OPERATOR),
        ("StrimziPodSet", "core.strimzi.io", None),
    ):
        rule = operation_rule(
            ownership_doc, verb=verb, resource_kind=kind, api_group=group, reconciling_controller=controller
        )
        assert (rule.status == "prohibited") is prohibited, (kind, verb, rule)


def test_kubectl_rollout_status_and_history_are_not_prohibited(ownership_doc):
    invariant = next(inv for inv in ownership_doc["invariants"] if inv["id"] == "ksre:ownership-invariant/R4")
    for action in ("kubectl rollout status statefulset", "kubectl rollout history statefulset"):
        target = Target(cluster="", namespace="", kind="StatefulSet", name="", api_group="apps", action=action)
        assert is_operation_prohibited(target, invariant) is False, action
    restart = Target(
        cluster="", namespace="", kind="StatefulSet", name="", api_group="apps", action="kubectl rollout restart statefulset"
    )
    assert is_operation_prohibited(restart, invariant) is True


@pytest.mark.parametrize(
    "action",
    [
        "kubectl rollout status statefulset",
        "kubectl rollout history statefulset",
        "kubectl rollout -n kafka status statefulset",
        "kubectl rollout --namespace kafka history statefulset",
        "kubectl rollout --namespace=kafka status statefulset",
        "rollout -n kafka status statefulset",
    ],
)
@pytest.mark.parametrize("verb", ["", "rollout"])
def test_rollout_read_queries_with_a_bare_verb_or_a_namespace_option_are_not_prohibited(ownership_doc, action, verb):
    invariant = next(inv for inv in ownership_doc["invariants"] if inv["id"] == "ksre:ownership-invariant/R4")
    target = Target(cluster="", namespace="", kind="StatefulSet", name="", api_group="apps", action=action, verb=verb)
    assert is_operation_prohibited(target, invariant) is False


@pytest.mark.parametrize(
    "action",
    [
        "kubectl rollout restart statefulset",
        "kubectl rollout -n kafka restart statefulset",
        "kubectl rollout --namespace kafka restart statefulset",
        "kubectl rollout",
        "kubectl rollout -n",
        "kubectl rollout --context=prod status statefulset",
        "kubectl rollout statefulset",
    ],
)
def test_ambiguous_rollout_and_restart_stay_prohibited(ownership_doc, action):
    invariant = next(inv for inv in ownership_doc["invariants"] if inv["id"] == "ksre:ownership-invariant/R4")
    for verb in ("", "rollout"):
        target = Target(cluster="", namespace="", kind="StatefulSet", name="", api_group="apps", action=action, verb=verb)
        assert is_operation_prohibited(target, invariant) is True, (action, verb)


def test_operation_rule_defaults_to_the_shipped_model():
    rule = operation_rule(verb="patch", resource_kind="StatefulSet", api_group="apps", reconciling_controller=OPERATOR)
    assert rule.status == "prohibited" and rule.invariant == "ksre:ownership-invariant/R4"


def test_operation_rule_permits_reads_and_annotations(ownership_doc):
    for kind, group, res_id in [
        ("StatefulSet", "apps", "ksre:resource/broker-statefulset"),
        ("StrimziPodSet", "core.strimzi.io", "ksre:resource/broker-strimzipodset"),
    ]:
        for verb in ("get", "annotate", "label", "describe"):
            rule = operation_rule(ownership_doc, verb=verb, resource_kind=kind, api_group=group, reconciling_controller=OPERATOR)
            assert rule == OperationRule("permitted", res_id)


def test_operation_rule_matches_kind_and_verb_case_insensitively_and_group_loosely(ownership_doc):
    kw = {"reconciling_controller": OPERATOR}
    assert operation_rule(ownership_doc, verb="PATCH", resource_kind="statefulset", api_group="APPS", **kw).status == "prohibited"
    assert operation_rule(ownership_doc, verb="delete", resource_kind="StatefulSet", **kw).status == "prohibited"
    assert operation_rule(ownership_doc, verb="delete", resource_kind="StatefulSet", api_group="", **kw).status == "prohibited"


def test_operation_rule_other_group_never_hides_a_prohibition_and_never_permits(ownership_doc):
    # A prohibited verb stands whatever the group; every reconciler rule still applies afterwards.
    assert operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="example.io") == OperationRule(
        "unresolved", "ksre:resource/broker-statefulset", reason="missing_reconciler_evidence"
    )
    assert operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="example.io", reconciling_controller=OPERATOR) == OperationRule(
        "prohibited", "ksre:resource/broker-statefulset", "ksre:ownership-invariant/R4", "deny_and_redirect_to_cr", "ksre:resource/strimzi-kafka-cr"
    )
    assert operation_rule(ownership_doc, verb="delete", resource_kind="StrimziPodSet", api_group="apps") == OperationRule(
        "prohibited", "ksre:resource/broker-strimzipodset", "ksre:ownership-invariant/R5", "deny_and_redirect_to_cr", None
    )
    # A verb that nothing prohibits, or a kind that is not registered, stays unregistered.
    assert operation_rule(ownership_doc, verb="get", resource_kind="StrimziPodSet", api_group="apps") == OperationRule("unregistered")
    assert operation_rule(ownership_doc, verb="get", resource_kind="StatefulSet", api_group="example.io", reconciling_controller=OPERATOR) == OperationRule("unregistered")
    assert operation_rule(ownership_doc, verb="delete", resource_kind="Deployment", api_group="apps") == OperationRule("unregistered")


def test_operation_rule_core_kinds_treat_empty_and_core_as_one_group(ownership_doc):
    for group in ("", "core"):
        rule = operation_rule(ownership_doc, verb="delete", resource_kind="PersistentVolumeClaim", api_group=group)
        assert rule.status == "prohibited" and rule.invariant == "ksre:ownership-invariant/R2"
        assert rule.on_violation == "block_destructive"
    # A wrong group never hides the prohibition (R2); a verb that nothing prohibits stays unregistered.
    assert operation_rule(ownership_doc, verb="delete", resource_kind="PersistentVolumeClaim", api_group="apps").invariant == "ksre:ownership-invariant/R2"
    assert operation_rule(ownership_doc, verb="get", resource_kind="PersistentVolumeClaim", api_group="apps").status == "unregistered"


def test_operation_rule_existing_invariants(ownership_doc):
    rule = operation_rule(ownership_doc, verb="patch", resource_kind="Kafka", api_group="kafka.strimzi.io")
    assert rule == OperationRule("prohibited", "ksre:resource/strimzi-kafka-cr", "ksre:ownership-invariant/R3", "deny_and_redirect_to_gitops", "ksre:resource/gitops-kafka-repo")


def test_operation_rule_never_raises_on_odd_input(ownership_doc):
    odd = [None, 1, 1.5, True, [], {}, b"patch", ("patch",)]
    for value in odd:
        assert operation_rule(ownership_doc, verb=value, resource_kind="StatefulSet").status == "unregistered"
        assert operation_rule(ownership_doc, verb="patch", resource_kind=value).status == "unregistered"
        assert operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group=value).status == "unregistered"
    assert operation_rule(ownership_doc, verb="", resource_kind="StatefulSet").status == "unregistered"
    assert operation_rule({}, verb="patch", resource_kind="StatefulSet").status == "unregistered"
    assert operation_rule({"resources": "x", "invariants": 3}, verb="patch", resource_kind="StatefulSet").status == "unregistered"
    assert operation_rule({"resources": [None, 3, {"kind": 1}], "invariants": [None]}, verb="patch", resource_kind="StatefulSet").status == "unregistered"


def test_operation_rule_with_several_matching_resources_prefers_prohibited():
    doc = {
        "resources": [
            {"id": "ksre:resource/first", "group": "apps", "kind": "StatefulSet"},
            {"id": "ksre:resource/second", "group": "", "kind": "StatefulSet"},
            {"id": "ksre:resource/third", "group": "apps", "kind": "StatefulSet"},
        ],
        "invariants": [
            {"id": "ksre:ownership-invariant/R8", "target_resource": "ksre:resource/second", "on_violation": "block_destructive", "prohibited_operations": [{"verb": "patch"}]},
            {"id": "ksre:ownership-invariant/R9", "target_resource": "ksre:resource/third", "on_violation": "deny_and_redirect_to_cr", "redirect_target": "ksre:resource/first", "prohibited_operations": [{"verb": "patch"}]},
        ],
    }
    rule = operation_rule(doc, verb="patch", resource_kind="StatefulSet", api_group="apps")
    assert rule.status == "prohibited" and rule.invariant == "ksre:ownership-invariant/R8" and rule.resource == "ksre:resource/second"
    assert operation_rule(doc, verb="get", resource_kind="StatefulSet", api_group="apps") == OperationRule("permitted", "ksre:resource/first")


def test_shipped_model_registers_statefulset_and_strimzipodset(ownership_doc):
    groups = {(r["kind"], r["group"]) for r in ownership_doc["resources"]}
    assert {"StatefulSet", "StrimziPodSet"} <= {kind for kind, _ in groups}
    assert ("StatefulSet", "apps") in groups and ("StrimziPodSet", "core.strimzi.io") in groups


def test_every_redirect_target_is_closer_to_the_source_of_truth(ownership_doc):
    rank = {t["id"]: t["rank"] for t in ownership_doc["tiers"]}
    resources = {r["id"]: r for r in ownership_doc["resources"]}
    redirecting = [i for i in ownership_doc["invariants"] if str(i["on_violation"]).startswith("deny_and_redirect_")]
    assert {i["id"] for i in redirecting} >= {"ksre:ownership-invariant/R3", "ksre:ownership-invariant/R4", "ksre:ownership-invariant/R5"}
    for inv in redirecting:
        target = resources[inv["target_resource"]]
        assert inv["redirect_target"] in resources, inv["id"]
        assert rank[resources[inv["redirect_target"]]["tier"]] < rank[target["tier"]], inv["id"]


# --- operation_rule: operator-managed ---------------------------------------------------------------------------


def test_operation_rule_statefulset_without_a_reconciler_is_unresolved(ownership_doc):
    expected = OperationRule("unresolved", "ksre:resource/broker-statefulset", reason="missing_reconciler_evidence")
    for given in (None, "", "   "):
        rule = operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="apps", reconciling_controller=given)
        assert rule == expected
    assert operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="apps") == expected
    assert operation_rule(ownership_doc, verb="get", resource_kind="StatefulSet", api_group="apps") == expected


def test_operation_rule_other_reconciler_is_unresolved_for_every_resource_that_declares_one(ownership_doc):
    other = "example.io/other-operator"
    for kind, group, res_id in [
        ("StatefulSet", "apps", "ksre:resource/broker-statefulset"),
        ("StrimziPodSet", "core.strimzi.io", "ksre:resource/broker-strimzipodset"),
        ("PersistentVolumeClaim", "", "ksre:resource/broker-pvc"),
        ("Kafka", "kafka.strimzi.io", "ksre:resource/strimzi-kafka-cr"),
    ]:
        rule = operation_rule(ownership_doc, verb="patch", resource_kind=kind, api_group=group, reconciling_controller=other)
        assert rule == OperationRule("unresolved", res_id, reason="conflicting_reconciliation")


def test_operation_rule_a_resource_without_the_flag_needs_no_reconciler(ownership_doc):
    assert operation_rule(ownership_doc, verb="patch", resource_kind="StrimziPodSet", api_group="core.strimzi.io").status == "prohibited"
    assert operation_rule(ownership_doc, verb="get", resource_kind="StrimziPodSet", api_group="core.strimzi.io").status == "permitted"
    rule = operation_rule(ownership_doc, verb="patch", resource_kind="StrimziPodSet", api_group="core.strimzi.io", reconciling_controller=OPERATOR)
    assert rule.status == "prohibited" and rule.invariant == "ksre:ownership-invariant/R5"


def test_operation_rule_the_matching_reconciler_lets_the_invariants_decide(ownership_doc):
    rule = operation_rule(ownership_doc, verb="update", resource_kind="StatefulSet", api_group="apps", reconciling_controller=OPERATOR)
    assert rule.status == "prohibited" and rule.reason is None
    assert operation_rule(ownership_doc, verb="label", resource_kind="StatefulSet", api_group="apps", reconciling_controller=OPERATOR) == OperationRule("permitted", "ksre:resource/broker-statefulset")


def test_operation_rule_a_reconciler_that_is_not_a_string_is_unresolved(ownership_doc):
    for value in (1, 1.5, True, [], {}, b"x", (OPERATOR,)):
        for kind, group in (("StatefulSet", "apps"), ("StrimziPodSet", "core.strimzi.io")):
            rule = operation_rule(ownership_doc, verb="patch", resource_kind=kind, api_group=group, reconciling_controller=value)
            assert rule.status == "unresolved" and rule.reason == "missing_reconciler_evidence"


def test_operation_rule_unregistered_wins_over_the_reconciler(ownership_doc):
    # A verb that nothing prohibits is never matched through a wrong group, so the reconciler is not consulted.
    rule = operation_rule(ownership_doc, verb="get", resource_kind="StatefulSet", api_group="example.io", reconciling_controller="x")
    assert rule == OperationRule("unregistered")
    # A prohibited verb is matched through the wrong group and the reconciler rules then apply.
    rule = operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="example.io", reconciling_controller="x")
    assert rule == OperationRule("unresolved", "ksre:resource/broker-statefulset", reason="conflicting_reconciliation")


def test_operation_rule_prohibited_wins_over_unresolved_when_several_resources_match():
    doc = {
        "resources": [
            {"id": "ksre:resource/a", "group": "apps", "kind": "StatefulSet", "reconciled_by": "x/y"},
            {"id": "ksre:resource/b", "group": "apps", "kind": "StatefulSet"},
        ],
        "invariants": [{"id": "ksre:ownership-invariant/R8", "target_resource": "ksre:resource/b", "on_violation": "block_destructive", "prohibited_operations": [{"verb": "patch"}]}],
    }
    assert operation_rule(doc, verb="patch", resource_kind="StatefulSet", api_group="apps", reconciling_controller="z/z").status == "prohibited"
    assert operation_rule(doc, verb="get", resource_kind="StatefulSet", api_group="apps", reconciling_controller="z/z") == OperationRule("unresolved", "ksre:resource/a", reason="conflicting_reconciliation")


def test_r4_and_r5_prohibit_the_api_verbs_update_and_deletecollection(ownership_doc):
    for inv_id in ("ksre:ownership-invariant/R4", "ksre:ownership-invariant/R5"):
        inv = next(i for i in ownership_doc["invariants"] if i["id"] == inv_id)
        assert len(inv["prohibited_operations"]) == 10
        assert {"update", "deletecollection"} <= {p["verb"] for p in inv["prohibited_operations"]}
        assert not any("update" in a or "deletecollection" in a for a in inv["prohibited_actions"])
        assert {p["verb"] for p in inv["prohibited_operations"]}.isdisjoint({"annotate", "label"})


@pytest.mark.parametrize("verb", ["update", "deletecollection"])
def test_resolver_prohibits_the_api_verbs_on_the_workloads(ownership_doc, verb):
    for make_target, make_facts, inv_id in [(_statefulset, _statefulset_facts, "R4"), (_podset, _podset_facts, "R5")]:
        res = resolve_ownership(ownership_doc, make_target(verb), make_facts(), NOW)
        assert res.blocked is True and res.invariants_violated == [f"ksre:ownership-invariant/{inv_id}"]


# --- identity conflict never hides a prohibition ----------------------------------------------------------------


def _conflicting_second_fact(facts: list[dict]) -> list[dict]:
    second = dict(facts[0])
    second["id"] = "ksre:fact/second-ownership"
    second["ownership_observation"] = dict(facts[0]["ownership_observation"], kafka_cluster="other-cluster")
    return [*facts, second]


def test_identity_conflict_does_not_hide_a_prohibition(ownership_doc, known_owner_facts):
    facts = _conflicting_second_fact(_with_kafka_cluster(known_owner_facts, "example-cluster"))
    result = resolve_ownership(ownership_doc, _secret_target(), facts, NOW)
    assert result.status == "resolved" and result.action_verdict == "prohibited"
    assert result.blocked is True and result.invariants_violated == ["ksre:ownership-invariant/R1"]


def test_identity_conflict_on_a_verb_nothing_prohibits_is_still_reported(ownership_doc, known_owner_facts):
    facts = _conflicting_second_fact(_with_kafka_cluster(known_owner_facts, "example-cluster"))
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", verb="get")
    result = resolve_ownership(ownership_doc, target, facts, NOW)
    assert result.status == "ownership_unresolved" and result.reason == "conflicting_cluster_identity"
    assert result.action_verdict == "unassessed" and result.blocked is False


# --- a resource of another kind is never the matched resource ---------------------------------------------------


def test_owned_live_resource_of_another_kind_is_a_mismatch(ownership_doc):
    facts = _statefulset_facts(None)
    facts[0]["ownership_observation"]["owned_live_resource"] = "ksre:resource/broker-strimzipodset"
    res = resolve_ownership(ownership_doc, _statefulset("get"), facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "resource_kind_mismatch"
    assert res.missing_evidence == ["ksre:collector/inspect-resource-ownership"]
    assert res.blocked is False and res.action_verdict == "unassessed"
    # A prohibited verb is not hidden by the wrong named resource: the kind-based match finds R4, and the
    # reconciler rules still apply (no observed reconciler holds it).
    held = resolve_ownership(ownership_doc, _statefulset("patch"), facts, NOW)
    assert held.status == "ownership_unresolved" and held.reason == "missing_reconciler_evidence"


def test_owned_live_resource_of_another_kind_is_a_mismatch_even_with_a_reconciler(ownership_doc):
    facts = _statefulset_facts()
    facts[0]["ownership_observation"]["owned_live_resource"] = "ksre:resource/broker-strimzipodset"
    res = resolve_ownership(ownership_doc, _statefulset("get"), facts, NOW)
    assert res.reason == "resource_kind_mismatch"


def test_owned_live_resource_of_the_right_kind_but_another_group_is_a_mismatch_unless_prohibited(ownership_doc):
    facts = _podset_facts()
    facts[0]["target"]["api_group"] = "example.io"
    target = Target(cluster="example-cluster", namespace="kafka", kind="StrimziPodSet", name="example-cluster-broker", verb="get")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.reason == "resource_kind_mismatch"
    # A prohibited verb is not hidden by the wrong group: R5 redirects it.
    res = resolve_ownership(ownership_doc, replace(target, verb="patch"), facts, NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R5"]
    assert res.immediate_redirect == "ksre:resource/strimzi-nodepool-cr"


def test_statefulset_fact_of_another_api_group_is_redirected_when_prohibited_and_unregistered_otherwise(ownership_doc):
    facts = _statefulset_facts()
    facts[0]["target"]["api_group"] = "example.io"
    del facts[0]["ownership_observation"]["owned_live_resource"]
    target = Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", verb="get")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "unregistered_resource"
    # The prohibited verb stands with the Strimzi operator observed; the reconciler rules apply after the match.
    patch = replace(target, verb="patch")
    res = resolve_ownership(ownership_doc, patch, facts, NOW)
    assert res.status == "resolved" and res.blocked is True and res.invariants_violated == ["ksre:ownership-invariant/R4"]
    assert res.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    other = _statefulset_facts("example.io/other-operator")
    other[0]["target"]["api_group"] = "example.io"
    assert resolve_ownership(ownership_doc, patch, other, NOW).reason == "conflicting_reconciliation"
    bare = _statefulset_facts(None)
    bare[0]["target"]["api_group"] = "example.io"
    assert resolve_ownership(ownership_doc, patch, bare, NOW).reason == "missing_reconciler_evidence"


# --- a wrong API group of the operation must not hide a prohibition (K3) -------------------------------------


def _kafka_target(group: str, verb: str) -> Target:
    return Target(cluster="example-cluster", namespace="kafka", kind="Kafka", name="example-cluster", api_group=group, verb=verb)


def test_kafka_patch_with_a_wrong_group_is_still_blocked_by_r3(ownership_doc, known_owner_facts):
    res = resolve_ownership(ownership_doc, _kafka_target("core", "patch"), known_owner_facts, NOW)
    assert res.status == "resolved" and res.action_verdict == "prohibited" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R3"]
    assert res.safe_change_target == "ksre:resource/gitops-kafka-repo"
    # the right group gives the same answer
    right = resolve_ownership(ownership_doc, _kafka_target("kafka.strimzi.io", "patch"), known_owner_facts, NOW)
    assert (right.status, right.invariants_violated) == (res.status, res.invariants_violated)


def test_kafka_with_a_wrong_group_and_nothing_prohibited_is_a_kind_mismatch(ownership_doc, known_owner_facts):
    res = resolve_ownership(ownership_doc, _kafka_target("core", "get"), known_owner_facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "resource_kind_mismatch"
    assert res.blocked is False and res.action_verdict == "unassessed"


def test_kafka_with_a_wrong_group_and_no_named_resource_is_unregistered_when_nothing_prohibits(ownership_doc, known_owner_facts):
    facts = [dict(f, ownership_observation={k: v for k, v in f["ownership_observation"].items() if k != "owned_live_resource"}) for f in known_owner_facts]
    res = resolve_ownership(ownership_doc, _kafka_target("core", "get"), facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "unregistered_resource"
    # the kind-only fallback also finds the prohibition
    blocked = resolve_ownership(ownership_doc, _kafka_target("core", "patch"), facts, NOW)
    assert blocked.status == "resolved" and blocked.invariants_violated == ["ksre:ownership-invariant/R3"]


def test_secret_with_a_wrong_group_is_not_matched_to_any_fact_as_in_0_3_0(ownership_doc, known_owner_facts):
    # For a core kind the facts of the target are matched on the group first (identity.target_matches), so a Secret
    # whose operation states another group has no evidence at all; this is the result of 0.3.0 too.
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", api_group="apps", verb="patch")
    res = resolve_ownership(ownership_doc, target, known_owner_facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "no_evidence_for_target"
    assert res.blocked is False and res.grants_write_authority is False


def test_statefulset_operation_in_another_group_with_the_operator_observed_is_redirected(ownership_doc):
    # The facts state the registered group (apps); only the operation names example.io. With the operation's group
    # ignored, R4 prohibits patch, so the StatefulSet is matched and the reconciler rules then apply as usual.
    target = Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", api_group="example.io", verb="patch")
    facts = _statefulset_facts()
    # the facts of the target are matched on the group first, so they must not state a conflicting one
    for f in facts:
        f["target"].pop("api_group", None)
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R4"]
    assert res.immediate_redirect == "ksre:resource/strimzi-kafka-cr"
    # no prohibition for a verb that is not prohibited: the group mismatch stands
    get = resolve_ownership(ownership_doc, Target(**{**target.__dict__, "verb": "get"}), facts, NOW)
    assert get.status == "ownership_unresolved" and get.reason == "resource_kind_mismatch"
    # the reconciler rules still apply after the match
    held = resolve_ownership(ownership_doc, target, _statefulset_facts(None), NOW)
    assert held.status == "ownership_unresolved"


def test_statefulset_operation_in_another_group_without_the_operator_is_held(ownership_doc):
    target = Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", api_group="example.io", verb="patch")
    facts = _statefulset_facts("example.io/other-operator")
    for f in facts:
        f["target"].pop("api_group", None)
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "conflicting_reconciliation"
    assert res.blocked is False and res.immediate_redirect is None


def test_owned_live_resource_of_another_kind_stays_a_mismatch_whatever_the_group(ownership_doc):
    facts = _statefulset_facts()
    facts[0]["ownership_observation"]["owned_live_resource"] = "ksre:resource/broker-strimzipodset"
    facts[0]["target"].pop("api_group")  # facts that state no group are matched whatever group the operation names
    for group in ("apps", "example.io"):
        target = Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", api_group=group, verb="get")
        res = resolve_ownership(ownership_doc, target, facts, NOW)
        assert res.reason == "resource_kind_mismatch" and res.blocked is False, group
        # a prohibited verb is matched by the kind, never hidden by the named resource of another kind
        patch = resolve_ownership(ownership_doc, replace(target, verb="patch"), facts, NOW)
        assert patch.status == "resolved" and patch.invariants_violated == ["ksre:ownership-invariant/R4"], group


def test_the_reconciler_is_compared_after_stripping_both_sides():
    resource = {"id": "x", "kind": "StatefulSet", "reconciled_by": " kafka.strimzi.io/cluster-operator "}
    from ksre.ownership import _reconciliation_problem

    assert _reconciliation_problem(resource, "kafka.strimzi.io/cluster-operator") is None
    assert _reconciliation_problem(resource, "  kafka.strimzi.io/cluster-operator\n") is None
    assert _reconciliation_problem(resource, "example.io/other") == "conflicting_reconciliation"


# --- a wrong API group stated by the operation and the facts never hides a prohibition (0.3.0 regressions) ----------


def _state_group(facts: list[dict], group: str, kind: str) -> list[dict]:
    """Facts in which the facts about objects of kind state the API group (the others, such as a parent, are kept)."""
    stated = [dict(f, target=dict(f["target"])) for f in facts]
    for f in stated:
        if f["target"]["kind"] == kind:
            f["target"]["api_group"] = group
    return stated


def test_kafka_patch_with_a_wrong_group_stated_by_the_operation_and_the_facts_is_blocked_by_r3(ownership_doc, known_owner_facts):
    target = Target(cluster="example-cluster", namespace="kafka", kind="Kafka", name="example-cluster", api_group="example.io", verb="patch")
    res = resolve_ownership(ownership_doc, target, _state_group(known_owner_facts, "example.io", "Kafka"), NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R3"]
    assert res.safe_change_target == "ksre:resource/gitops-kafka-repo"
    # a verb that nothing prohibits is still never permitted through the wrong group
    held = resolve_ownership(ownership_doc, replace(target, verb="get"), _state_group(known_owner_facts, "example.io", "Kafka"), NOW)
    assert held.status == "ownership_unresolved" and held.blocked is False


def test_secret_apply_with_a_wrong_group_naming_the_operator_secret_is_blocked_by_r1(ownership_doc, known_owner_facts):
    facts = _state_group(known_owner_facts, "example.io", "Secret")
    assert any(f["ownership_observation"].get("owned_live_resource") for f in facts)
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", api_group="example.io", verb="apply")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == ["ksre:ownership-invariant/R1"]
    held = resolve_ownership(ownership_doc, replace(target, verb="get"), facts, NOW)
    assert held.status == "ownership_unresolved" and held.reason == "resource_kind_mismatch"


@pytest.mark.parametrize(
    "kind,group,verb,facts_for,controller",
    [
        ("StrimziPodSet", "apps", "delete", _podset_facts, OPERATOR),
        ("StatefulSet", "example.io", "patch", _statefulset_facts, OPERATOR),
        ("StatefulSet", "example.io", "patch", _statefulset_facts, "example.io/other-operator"),
        ("StatefulSet", "example.io", "patch", _statefulset_facts, None),
        ("StrimziPodSet", "apps", "get", _podset_facts, OPERATOR),
        ("StatefulSet", "example.io", "get", _statefulset_facts, OPERATOR),
    ],
)
def test_operation_rule_and_resolve_ownership_agree_on_a_wrong_group(ownership_doc, kind, group, verb, facts_for, controller):
    name = "example-cluster-kafka" if kind == "StatefulSet" else "example-cluster-broker"
    facts = facts_for(controller)
    facts[0]["target"].pop("api_group")  # the facts state no group, so only the operation's group is wrong
    del facts[0]["ownership_observation"]["owned_live_resource"]
    target = Target(cluster="example-cluster", namespace="kafka", kind=kind, name=name, api_group=group, verb=verb)
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    parent = facts[0]["ownership_observation"].get("parent_reference") or {}
    rule = operation_rule(
        ownership_doc,
        verb=verb,
        resource_kind=kind,
        api_group=group,
        reconciling_controller=controller,
        parent_kind=parent.get("kind"),
    )
    if rule.status == "prohibited":
        assert (res.status, res.blocked, res.invariants_violated, res.immediate_redirect) == ("resolved", True, [rule.invariant], rule.redirect_target)
    elif rule.status == "unresolved":
        assert (res.status, res.reason, res.blocked) == ("ownership_unresolved", rule.reason, False)
    else:
        assert rule.status == "unregistered"
        assert (res.status, res.reason, res.blocked) == ("ownership_unresolved", "unregistered_resource", False)


def test_the_observed_reconciler_is_stripped_in_both_functions(ownership_doc):
    padded = " kafka.strimzi.io/cluster-operator\n"
    rule = operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="apps", reconciling_controller=padded)
    assert rule.status == "prohibited" and rule.invariant == "ksre:ownership-invariant/R4"
    res = resolve_ownership(ownership_doc, _statefulset("patch"), _statefulset_facts(padded), NOW)
    assert res.status == "resolved" and res.invariants_violated == ["ksre:ownership-invariant/R4"]
    # a different reconciler is still a conflict in both
    other = operation_rule(ownership_doc, verb="patch", resource_kind="StatefulSet", api_group="apps", reconciling_controller="example.io/other ")
    assert other.reason == "conflicting_reconciliation"
    assert resolve_ownership(ownership_doc, _statefulset("patch"), _statefulset_facts("example.io/other "), NOW).reason == "conflicting_reconciliation"


# --- a named resource of another kind, and two resources of one kind, never hide a prohibition -----------------


def test_delete_secret_whose_fact_names_a_statefulset_resource_is_blocked_by_r1(ownership_doc, known_owner_facts):
    facts = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in known_owner_facts]
    facts[0]["ownership_observation"]["owned_live_resource"] = "ksre:resource/broker-statefulset"
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", verb="delete")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "resolved" and res.blocked is True and res.invariants_violated == ["ksre:ownership-invariant/R1"]
    # nothing prohibits a read: the mismatch stands, never a permit
    got = resolve_ownership(ownership_doc, replace(target, verb="get"), facts, NOW)
    assert got.status == "ownership_unresolved" and got.reason == "resource_kind_mismatch"


def _two_statefulset_doc(ownership_doc):
    import copy

    doc = copy.deepcopy(ownership_doc)
    first = next(r for r in doc["resources"] if r["id"] == "ksre:resource/broker-statefulset")
    second = dict(copy.deepcopy(first), id="ksre:resource/other-statefulset", group="other.example.io", reconciled_by="example.io/other-operator")
    doc["resources"].append(second)
    inv = next(i for i in doc["invariants"] if i["target_resource"] == first["id"])
    doc["invariants"].append(dict(copy.deepcopy(inv), id="ksre:ownership-invariant/R4b", target_resource=second["id"], redirect_target="ksre:resource/strimzi-nodepool-cr"))
    return doc, first, second


def test_two_resources_of_one_kind_in_a_wrong_group_resolve_to_the_first_in_both_functions(ownership_doc):
    doc, first, _ = _two_statefulset_doc(ownership_doc)
    facts = _statefulset_facts()
    facts[0]["target"].pop("api_group")
    del facts[0]["ownership_observation"]["owned_live_resource"]
    target = Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", api_group="wrong.example.io", verb="delete")
    res = resolve_ownership(doc, target, facts, NOW)
    rule = operation_rule(doc, verb="delete", resource_kind="StatefulSet", api_group="wrong.example.io", reconciling_controller=OPERATOR)
    assert rule.status == "prohibited" and rule.resource == first["id"]
    assert res.status == "resolved" and res.blocked is True
    assert res.invariants_violated == [rule.invariant] and res.immediate_redirect == rule.redirect_target


@pytest.mark.parametrize("verb", ["delete", "get"])
def test_several_resources_of_the_kind_that_all_fit_resolve_to_the_first_prohibiting_in_both_functions(ownership_doc, verb):
    doc, first, second = _two_statefulset_doc(ownership_doc)
    second["reconciled_by"] = first["reconciled_by"]
    facts = _statefulset_facts()
    facts[0]["target"].pop("api_group")
    del facts[0]["ownership_observation"]["owned_live_resource"]
    target = Target(cluster="example-cluster", namespace="kafka", kind="StatefulSet", name="example-cluster-kafka", verb=verb)  # empty group: both fit
    res = resolve_ownership(doc, target, facts, NOW)
    rule = operation_rule(doc, verb=verb, resource_kind="StatefulSet", reconciling_controller=OPERATOR)
    if verb == "delete":
        assert rule.status == "prohibited" and rule.resource == first["id"]
        assert res.status == "resolved" and res.blocked is True
        assert res.invariants_violated == [rule.invariant] and res.immediate_redirect == rule.redirect_target
    else:
        assert rule.status == "permitted"
        assert res.status == "ownership_unresolved" and res.reason == "unregistered_resource"


# --- malformed identity evidence holds an operation that nothing prohibits -----------------------------------


def _malformed_label(facts):
    out = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in facts]
    out[0]["ownership_observation"]["kafka_cluster"] = True  # present but not a cluster name
    return out


def test_malformed_identity_evidence_holds_an_operation_nothing_prohibits(ownership_doc, known_owner_facts):
    facts = _malformed_label(known_owner_facts)
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", verb="get")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "malformed_cluster_identity"
    assert res.action_verdict == "unassessed" and res.blocked is False and res.grants_write_authority is False
    assert res.missing_evidence == ["ksre:collector/inspect-resource-ownership"]


def test_malformed_identity_evidence_never_hides_a_prohibition(ownership_doc, known_owner_facts):
    res = resolve_ownership(ownership_doc, _secret_target(), _malformed_label(known_owner_facts), NOW)
    assert res.status == "resolved" and res.blocked is True and res.invariants_violated == ["ksre:ownership-invariant/R1"]


def test_a_non_string_parent_namespace_is_held_as_malformed_identity(ownership_doc, known_owner_facts):
    # Slice 7: malformed target evidence is no longer keyed (it used to be looked up and fail the parent check).
    facts = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in known_owner_facts]
    facts[0]["ownership_observation"]["parent_reference"] = dict(facts[0]["ownership_observation"]["parent_reference"], namespace=5)
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", verb="get")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "malformed_cluster_identity"


# --- resolve_ownership never raises on malformed evidence ------------------------------------------------------

_MALFORMED_PARENTS = [
    {"kind": "Kafka", "name": "a", "api_group": 5},
    {"kind": 5, "name": "a"},
    ["a"],
]


def _malformed_cases(known_owner_facts):
    pod_facts = [_workload_fact("Pod", "example-cluster-broker-0", "", ("core.strimzi.io", "StrimziPodSet", "ps"), OPERATOR, "ksre:resource/broker-pod")]
    return {
        "StatefulSet": ("example-cluster-kafka", "apps", _statefulset_facts()),
        "StrimziPodSet": ("example-cluster-broker", "core.strimzi.io", _podset_facts()),
        "Secret": ("example-cluster-cluster-ca-cert", "", [dict(f) for f in known_owner_facts]),
        "Pod": ("example-cluster-broker-0", "", pod_facts),
    }


@pytest.mark.parametrize("shape", range(len(_MALFORMED_PARENTS)))
@pytest.mark.parametrize("kind", ["StatefulSet", "StrimziPodSet", "Secret", "Pod"])
@pytest.mark.parametrize("verb", ["delete", "get"])
def test_a_malformed_parent_reference_never_raises_and_never_hides_a_prohibition(ownership_doc, known_owner_facts, kind, verb, shape):
    name, group, facts = _malformed_cases(known_owner_facts)[kind]
    facts = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in facts]
    facts[0]["ownership_observation"]["parent_reference"] = _MALFORMED_PARENTS[shape]
    target = Target(cluster="example-cluster", namespace="kafka", kind=kind, name=name, api_group=group, verb=verb)
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    rule = operation_rule(ownership_doc, verb=verb, resource_kind=kind, api_group=group, reconciling_controller=OPERATOR)
    if rule.status == "prohibited":
        assert res.status == "resolved" and res.blocked is True
        assert res.invariants_violated == [rule.invariant] and res.immediate_redirect == rule.redirect_target
    else:
        assert res.status == "ownership_unresolved" and res.blocked is False
        assert res.reason == "malformed_cluster_identity"
    if kind in ("StatefulSet", "StrimziPodSet") and verb == "delete":
        assert res.invariants_violated == ["ksre:ownership-invariant/" + ("R4" if kind == "StatefulSet" else "R5")]


def test_a_malformed_secret_fixture_is_blocked_by_r1(ownership_doc, known_owner_facts):
    facts = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in known_owner_facts]
    facts[0]["ownership_observation"]["parent_reference"] = {"kind": "Kafka", "name": "a", "api_group": 5}
    res = resolve_ownership(ownership_doc, _secret_target(), facts, NOW)
    assert res.blocked is True and res.invariants_violated == ["ksre:ownership-invariant/R1"]


def test_randomized_malformed_facts_never_raise(ownership_doc, known_owner_facts):
    import random

    rng = random.Random(7)
    junk = [None, 5, True, "x", "", [], ["a"], {}, {"n": 1}, 1.5, b"x"]
    fields = ["parent_reference", "reconciling_controller", "owned_live_resource", "git_source", "gitops_application", "sync_state", "kafka_cluster"]
    cases = _malformed_cases(known_owner_facts)
    for _ in range(400):
        kind = rng.choice(list(cases))
        name, group, facts = cases[kind]
        facts = [dict(f, ownership_observation=dict(f["ownership_observation"]), target=dict(f["target"])) for f in facts]
        victim = rng.choice(facts)
        roll = rng.random()
        if roll < 0.2:
            victim["ownership_observation"] = rng.choice(junk)
        elif roll < 0.3:
            victim[rng.choice(["applies_when", "evidence_ref", "target", "observed_at"])] = rng.choice(junk)
        else:
            victim["ownership_observation"][rng.choice(fields)] = rng.choice(junk)
        verb = rng.choice(["get", "delete", "patch", ""])
        target = Target(cluster="example-cluster", namespace="kafka", kind=kind, name=name, api_group=group, verb=verb)
        res = resolve_ownership(ownership_doc, target, facts, NOW)
        assert res.status in ("resolved", "ownership_unresolved")
        for v in (group, "apps", "example.io", 5, None):
            operation_rule(ownership_doc, verb=verb, resource_kind=kind, api_group=v, reconciling_controller=rng.choice(junk))


def test_the_backstop_fails_closed(ownership_doc, monkeypatch):
    from ksre import ownership

    monkeypatch.setattr(ownership, "_resolve_ownership", lambda *a, **k: 1 / 0)
    res = resolve_ownership(ownership_doc, _statefulset("get"), _statefulset_facts(), NOW)
    assert res.status == "ownership_unresolved" and res.reason == "evidence_unreadable" and res.blocked is False


# --- malformed parent-fact evidence and applies_when hold, but never hide a prohibition ----------------------------


def _cases_with_parent_facts(known_owner_facts):
    secret = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in known_owner_facts]
    sts = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in _statefulset_facts()]
    return {
        "Secret": ("example-cluster-cluster-ca-cert", "", secret, "ksre:ownership-invariant/R1"),
        "StatefulSet": ("example-cluster-kafka", "apps", sts, "ksre:ownership-invariant/R4"),
    }


@pytest.mark.parametrize("field,value", [("gitops_application", True), ("gitops_application", 5), ("git_source", 5)])
@pytest.mark.parametrize("kind", ["Secret", "StatefulSet"])
def test_malformed_parent_fact_evidence_never_hides_a_prohibition(ownership_doc, known_owner_facts, kind, field, value):
    name, group, facts, inv = _cases_with_parent_facts(known_owner_facts)[kind]
    facts[1]["ownership_observation"][field] = value  # the parent Kafka fact
    target = Target(cluster="example-cluster", namespace="kafka", kind=kind, name=name, api_group=group, verb="delete")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "resolved" and res.blocked is True and res.invariants_violated == [inv]
    assert res.immediate_redirect
    held = resolve_ownership(ownership_doc, replace(target, verb="get"), facts, NOW)
    assert held.status == "ownership_unresolved" and held.reason == "malformed_cluster_identity" and held.blocked is False


@pytest.mark.parametrize("value", ["OutOfSync", 5, ["sync_state"], True])
def test_a_non_object_applies_when_is_malformed_evidence(ownership_doc, known_owner_facts, value):
    facts = [dict(f) for f in known_owner_facts]
    facts[0]["applies_when"] = value
    target = Target(cluster="example-cluster", namespace="kafka", kind="Secret", name="example-cluster-cluster-ca-cert", verb="get")
    res = resolve_ownership(ownership_doc, target, facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "malformed_cluster_identity" and res.blocked is False
    blocked = resolve_ownership(ownership_doc, _secret_target(), facts, NOW)
    assert blocked.status == "resolved" and blocked.blocked is True and blocked.invariants_violated == ["ksre:ownership-invariant/R1"]


@pytest.mark.parametrize("breakage", ["observation", "reconciler"])
def test_a_statefulset_delete_whose_only_reconciler_evidence_is_malformed_is_held_by_the_reconciler_rules(ownership_doc, breakage):
    facts = [dict(f, ownership_observation=dict(f["ownership_observation"])) for f in _statefulset_facts()]
    if breakage == "observation":
        facts[0]["ownership_observation"] = "x"
    else:
        facts[0]["ownership_observation"]["reconciling_controller"] = ["kafka.strimzi.io/cluster-operator"]
    res = resolve_ownership(ownership_doc, _statefulset("delete"), facts, NOW)
    assert res.status == "ownership_unresolved" and res.reason == "missing_reconciler_evidence" and res.blocked is False


@pytest.mark.parametrize("target", [{"cluster": "k", "namespace": "n", "kind": 5, "name": "t", "verb": "get"}, {"kind": ["x"]}])
def test_an_unreadable_request_fails_closed_with_a_matching_explanation(ownership_doc, target):
    res = resolve_ownership(ownership_doc, target, _statefulset_facts(), NOW)
    assert res.status == "ownership_unresolved" and res.blocked is False
    assert res.reason in ("evidence_unreadable", "no_evidence_for_target")
    if res.reason == "evidence_unreadable":
        assert "request" in res.explanation

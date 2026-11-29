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
    assert result.ultimate_desired_state_owner == "ksre:resource/gitops-kafka-repo"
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
    assert result.ultimate_desired_state_owner == "ksre:resource/gitops-kafka-repo"
    assert result.grants_write_authority is False

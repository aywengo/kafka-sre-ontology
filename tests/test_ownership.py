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

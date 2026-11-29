"""Tests for the action risk and precondition evaluator (src/ksre/actions.py)."""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from ksre.actions import evaluate_action_preconditions

OPERATIONAL = Path(__file__).parent.parent / "operational"


@pytest.fixture
def actions_doc() -> dict:
    with open(OPERATIONAL / "actions.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_action_preconditions_unmet_when_facts_missing(actions_doc):
    # delete-broker-pvc requires storage-status, isr-status, broker-health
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


def test_action_requires_approval_when_preconditions_met(actions_doc):
    facts = [
        {
            "id": "ksre:fact/storage",
            "evidence_ref": {"collector_id": "ksre:collector/inspect-storage-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/isr",
            "evidence_ref": {"collector_id": "ksre:collector/inspect-isr-status"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
        {
            "id": "ksre:fact/broker",
            "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health"},
            "observed_at": "2026-11-29T22:25:00Z",
            "max_age_seconds": 600,
        },
    ]
    # Without explicit human approval
    result = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        approved_by_human=False,
    )
    assert result.status == "requires_approval"
    assert result.grants_write_authority is False
    assert result.requires_human_approval is True
    assert result.action_class == "ksre:action-class/destructive"

    # With explicit human approval
    result_approved = evaluate_action_preconditions(
        actions_doc=actions_doc,
        action_id="ksre:action/delete-broker-pvc",
        observed_facts=facts,
        now="2026-11-29T22:30:00Z",
        approved_by_human=True,
    )
    assert result_approved.status == "ready_for_execution"
    assert result_approved.grants_write_authority is False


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


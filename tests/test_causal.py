"""Tests for the causal fault-propagation diagnostic planner (src/ksre/causal.py)."""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from ksre.causal import plan_diagnostic_investigation

OPERATIONAL = Path(__file__).parent.parent / "operational"


@pytest.fixture
def causal_doc() -> dict:
    with open(OPERATIONAL / "causal.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_plan_diagnostic_investigation_urp_spike(causal_doc):
    plan = plan_diagnostic_investigation(causal_doc, "ksre:symptom/urp-spike")
    assert plan.symptom_id == "ksre:symptom/urp-spike"
    assert plan.grants_write_authority is False
    assert "ksre:root-cause/cfs-quota-too-low" in plan.candidate_root_causes
    assert "ksre:root-cause/disk-iops-exhausted" in plan.candidate_root_causes
    assert "ksre:state/follower-fetch-timeout" in plan.upstream_states
    assert "ksre:collector/inspect-cfs-cpu-throttling" in plan.verification_collectors
    assert "ksre:collector/inspect-isr-status" in plan.verification_collectors
    assert "ksre:action/enable-unclean-leader-election" in plan.prohibited_premature_actions
    assert "ksre:action/restart-broker" in plan.prohibited_premature_actions


def test_plan_diagnostic_investigation_storage_exhaustion(causal_doc):
    plan = plan_diagnostic_investigation(causal_doc, "ksre:symptom/broker-crashloop")
    assert plan.symptom_id == "ksre:symptom/broker-crashloop"
    assert plan.grants_write_authority is False
    assert "ksre:root-cause/storage-resize-not-supported" in plan.candidate_root_causes
    assert "ksre:state/storage-exhaustion" in plan.upstream_states
    assert "ksre:action/delete-broker-pvc" in plan.prohibited_premature_actions
    assert "ksre:collector/inspect-storage-status" in plan.verification_collectors


def test_plan_diagnostic_investigation_tls_handshake(causal_doc):
    plan = plan_diagnostic_investigation(causal_doc, "ksre:symptom/tls-handshake-failure")
    assert plan.symptom_id == "ksre:symptom/tls-handshake-failure"
    assert plan.grants_write_authority is False
    assert "ksre:root-cause/ca-cert-expired" in plan.candidate_root_causes
    assert "ksre:action/overwrite-ca-secret" in plan.prohibited_premature_actions
    assert "ksre:collector/inspect-tls-cert-metadata" in plan.verification_collectors


def test_plan_unknown_symptom(causal_doc):
    plan = plan_diagnostic_investigation(causal_doc, "ksre:symptom/unknown")
    assert plan.verification_collectors == []
    assert plan.prohibited_premature_actions == []
    assert plan.grants_write_authority is False


def test_plan_with_bundled_model():
    plan = plan_diagnostic_investigation(None, "ksre:symptom/urp-spike")
    assert plan.symptom_id == "ksre:symptom/urp-spike"
    assert "ksre:root-cause/cfs-quota-too-low" in plan.candidate_root_causes
    assert "ksre:collector/inspect-cfs-cpu-throttling" in plan.verification_collectors


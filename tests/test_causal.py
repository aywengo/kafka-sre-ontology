"""Tests for the causal fault-propagation diagnostic planner (src/ksre/causal.py)."""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from ksre.causal import plan_diagnostic_investigation, load_causal_doc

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


def test_topological_ordering_multi_length_paths():
    """Assert that on a DAG with multiple paths of different lengths (short edge A -> D

    alongside longer chain A -> B -> C -> D), every prerequisite strictly precedes
    every dependent step in the emitted plan and ordering is deterministic.
    """
    doc = {
        "version": "0.2.0",
        "namespace": "ksre",
        "root_causes": [{"id": "rc:A", "label": "Root Cause A"}],
        "intermediate_states": [
            {"id": "st:B", "label": "State B"},
            {"id": "st:C", "label": "State C"},
        ],
        "symptoms": [{"id": "sym:D", "label": "Symptom D"}],
        "edges": [
            # Short edge A -> D alongside longer chain A -> B -> C -> D
            {"from": "rc:A", "to": "sym:D", "condition": "direct propagation", "verification_collector": "col:D1"},
            {"from": "rc:A", "to": "st:B", "condition": "starts B", "verification_collector": "col:B"},
            {"from": "st:B", "to": "st:C", "condition": "B leads to C", "verification_collector": "col:C"},
            {"from": "st:C", "to": "sym:D", "condition": "C leads to D", "verification_collector": "col:D2"},
        ],
    }

    plan1 = plan_diagnostic_investigation(doc, "sym:D")
    plan2 = plan_diagnostic_investigation(doc, "sym:D")

    # Assert determinism across calls
    assert plan1.ordered_investigation_steps == plan2.ordered_investigation_steps

    step_pairs = [(s["from"], s["to"]) for s in plan1.ordered_investigation_steps]
    idx_ab = step_pairs.index(("rc:A", "st:B"))
    idx_bc = step_pairs.index(("st:B", "st:C"))
    idx_cd = step_pairs.index(("st:C", "sym:D"))
    idx_ad = step_pairs.index(("rc:A", "sym:D"))

    # Prerequisite chain: A -> B must precede B -> C, which must precede C -> D
    assert idx_ab < idx_bc
    assert idx_bc < idx_cd
    assert idx_ab < idx_cd
    assert plan1.grants_write_authority is False


def test_topological_ordering_asymmetric_diamond():
    """Assert topological ordering on asymmetric diamond DAG:

    Root S -> A -> C -> Symptom Terminal
    Root S -> B -> Symptom Terminal
    """
    doc = {
        "version": "0.2.0",
        "namespace": "ksre",
        "root_causes": [{"id": "rc:S", "label": "Root S"}],
        "intermediate_states": [
            {"id": "st:A", "label": "State A"},
            {"id": "st:B", "label": "State B"},
            {"id": "st:C", "label": "State C"},
        ],
        "symptoms": [{"id": "sym:terminal", "label": "Symptom Terminal"}],
        "edges": [
            {"from": "rc:S", "to": "st:A", "condition": "branch 1 start", "verification_collector": "col:A"},
            {"from": "st:A", "to": "st:C", "condition": "branch 1 continue", "verification_collector": "col:C"},
            {"from": "st:C", "to": "sym:terminal", "condition": "branch 1 finish", "verification_collector": "col:term-a"},
            {"from": "rc:S", "to": "st:B", "condition": "branch 2 start", "verification_collector": "col:B"},
            {"from": "st:B", "to": "sym:terminal", "condition": "branch 2 finish", "verification_collector": "col:term-b"},
        ],
    }

    plan = plan_diagnostic_investigation(doc, "sym:terminal")
    steps = [(s["from"], s["to"]) for s in plan.ordered_investigation_steps]

    # S -> A must precede A -> C, which must precede C -> terminal
    assert steps.index(("rc:S", "st:A")) < steps.index(("st:A", "st:C"))
    assert steps.index(("st:A", "st:C")) < steps.index(("st:C", "sym:terminal"))
    # S -> B must precede B -> terminal
    assert steps.index(("rc:S", "st:B")) < steps.index(("st:B", "sym:terminal"))
    assert plan.grants_write_authority is False


def test_duplicate_causal_node_id_rejected():
    """Unit test confirming loader/evaluator rejects duplicate node IDs with ValueError."""
    doc = {
        "version": "0.2.0",
        "namespace": "ksre",
        "root_causes": [{"id": "node:dup", "label": "Root Cause"}],
        "intermediate_states": [{"id": "node:dup", "label": "Intermediate State"}],
        "symptoms": [{"id": "sym:T", "label": "Symptom"}],
        "edges": [],
    }
    with pytest.raises(ValueError, match="Duplicate causal node id"):
        plan_diagnostic_investigation(doc, "sym:T")

"""Tests for operational schemas and cross-reference validation (ownership, collectors, facts)."""

from __future__ import annotations

from pathlib import Path
import yaml
import pytest

from ksre import cli, validate

ROOT = Path(__file__).parent.parent
DEFINITIONS = ROOT / "definitions"
OPERATIONAL = ROOT / "operational"
FIXTURES = Path(__file__).parent / "fixtures"


def test_shipped_operational_files_are_clean():
    res = validate.run(DEFINITIONS, None, OPERATIONAL)
    assert not res.problems, "\n".join(str(p) for p in res.problems)
    assert res.operational_files == 2


def test_definitions_0_1_0_compat_fixture_is_accepted():
    compat_fixture = FIXTURES / "validate" / "definitions_0_1_0_compat.yaml"
    res = validate.run(compat_fixture, None)
    assert not res.problems, "\n".join(str(p) for p in res.problems)
    assert res.definition_files == 1
    assert "severity" in res.terms
    assert "remediation" in res.terms


def test_cli_validate_with_operational(capsys):
    ret = cli.main(["validate", "--definitions", str(DEFINITIONS), "--operational", str(OPERATIONAL)])
    assert ret == 0
    out = capsys.readouterr().out
    assert "7 terms" in out
    assert "2 operational file(s)" in out


def test_ownership_dangling_tier_rejected(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "tiers": [{"id": "ksre:tier/alpha", "label": "Alpha", "rank": 0, "authority_description": "d"}],
        "resources": [
            {
                "id": "ksre:resource/r1",
                "group": "core",
                "kind": "Pod",
                "tier": "ksre:tier/unknown",
                "owned_by_controller": False,
                "canonical_mutation_path": "direct_api_call",
            }
        ],
        "invariants": [],
    }
    f = tmp_path / "ownership.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("unknown tier 'ksre:tier/unknown'" in str(p) for p in res.problems)


def test_ownership_parent_cycle_rejected(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "tiers": [{"id": "ksre:tier/alpha", "label": "Alpha", "rank": 0, "authority_description": "d"}],
        "resources": [
            {
                "id": "ksre:resource/r1",
                "group": "core",
                "kind": "Pod",
                "tier": "ksre:tier/alpha",
                "owned_by_controller": True,
                "parent_resource": "ksre:resource/r2",
                "canonical_mutation_path": "direct_api_call",
            },
            {
                "id": "ksre:resource/r2",
                "group": "core",
                "kind": "StatefulSet",
                "tier": "ksre:tier/alpha",
                "owned_by_controller": True,
                "parent_resource": "ksre:resource/r1",
                "canonical_mutation_path": "direct_api_call",
            },
        ],
        "invariants": [],
    }
    f = tmp_path / "ownership.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("cycle detected in parent_resource chain" in str(p) for p in res.problems)


def test_collector_action_class_must_be_read(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "collectors": [
            {
                "id": "ksre:collector/bad-collector",
                "intent": "mutate something",
                "action_class": "ksre:action-class/write",
                "target_scope": {
                    "requires_namespace": True,
                    "requires_cluster": True,
                    "allows_cross_namespace": False,
                    "allows_secrets": False,
                },
                "emits_telemetry_types": ["ksre:telemetry/data"],
            }
        ],
    }
    f = tmp_path / "collectors.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert res.problems
    # Fails either schema check or semantic check
    assert any("action_class" in str(p) or "write" in str(p) for p in res.problems)


def test_collector_forbids_secrets(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "collectors": [
            {
                "id": "ksre:collector/leak-secret",
                "intent": "read a secret",
                "action_class": "ksre:action-class/read",
                "target_scope": {
                    "requires_namespace": True,
                    "requires_cluster": True,
                    "allows_cross_namespace": False,
                    "allows_secrets": True,
                },
                "emits_telemetry_types": ["ksre:telemetry/secret"],
            }
        ],
    }
    f = tmp_path / "collectors.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("allows_secrets" in str(p) or "False" in str(p) or "false" in str(p) for p in res.problems)

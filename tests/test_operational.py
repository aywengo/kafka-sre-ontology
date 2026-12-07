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
    assert res.operational_files == 5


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
    assert "12 terms" in out
    assert "5 operational file(s)" in out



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


@pytest.mark.parametrize("reconciled_by", [None, "", "  "])
def test_ownership_requires_reconciler_evidence_needs_reconciled_by(tmp_path, reconciled_by):
    resource = {
        "id": "ksre:resource/r1",
        "group": "apps",
        "kind": "StatefulSet",
        "tier": "ksre:tier/alpha",
        "owned_by_controller": True,
        "requires_reconciler_evidence": True,
        "canonical_mutation_path": "operator_cr_patch",
    }
    if reconciled_by is not None:
        resource["reconciled_by"] = reconciled_by
    bad = {
        "version": "0.4.0",
        "namespace": "ksre",
        "tiers": [{"id": "ksre:tier/alpha", "label": "Alpha", "rank": 0, "authority_description": "d"}],
        "resources": [resource],
        "invariants": [],
    }
    (tmp_path / "ownership.yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("requires_reconciler_evidence needs a non-empty reconciled_by" in str(p) for p in res.problems)

    resource["reconciled_by"] = "kafka.strimzi.io/cluster-operator"
    (tmp_path / "ownership.yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    assert not validate.run(DEFINITIONS, None, tmp_path).problems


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


def test_malformed_rfc3339_observed_at_rejected(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "facts": [
            {
                "id": "ksre:fact/bad-date",
                "target": {"cluster": "c", "namespace": "n", "kind": "Pod", "name": "p"},
                "claim": "Claim with bad date format.",
                "applies_when": {"kafka_version_range": ">=3.7.0"},
                "observed_at": "not-an-rfc3339-timestamp",
                "max_age_seconds": 300,
                "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health", "ref": "pod/p"},
                "preconditions": [],
                "contraindications": [],
                "grants_write_authority": False,
            }
        ],
    }
    f = tmp_path / "bad_facts.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("date-time" in str(p) for p in res.problems)


def test_unrecognized_operational_shape_rejected(tmp_path):
    unknown = {"version": "0.2.0", "custom_field": "unknown_shape"}
    f = tmp_path / "unknown.yaml"
    f.write_text(yaml.safe_dump(unknown), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("unrecognized operational document shape" in str(p) for p in res.problems)


def test_standalone_single_fact_accepted(tmp_path):
    # Include collectors so collector reference resolves
    (tmp_path / "collectors.yaml").write_text((OPERATIONAL / "collectors.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    single_fact = {
        "id": "ksre:fact/standalone-pod-fact",
        "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
        "claim": "Standalone fact without wrapping document.",
        "applies_when": {"kafka_version_range": ">=3.7.0"},
        "observed_at": "2026-11-29T20:00:00Z",
        "max_age_seconds": 600,
        "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health", "ref": "pod/broker-0"},
        "preconditions": [],
        "contraindications": [],
        "grants_write_authority": False,
    }
    f = tmp_path / "single_fact.yaml"
    f.write_text(yaml.safe_dump(single_fact), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert not res.problems, "\n".join(str(p) for p in res.problems)


def test_fact_without_collector_catalog_rejected(tmp_path):
    fact = {
        "version": "0.2.0",
        "namespace": "ksre",
        "facts": [
            {
                "id": "ksre:fact/dangling-col",
                "target": {"cluster": "prod", "namespace": "kafka", "kind": "Pod", "name": "broker-0"},
                "claim": "References collector without catalog.",
                "applies_when": {"kafka_version_range": ">=3.7.0"},
                "observed_at": "2026-11-29T20:00:00Z",
                "max_age_seconds": 600,
                "evidence_ref": {"collector_id": "ksre:collector/inspect-broker-health", "ref": "pod/broker-0"},
                "preconditions": [],
                "contraindications": [],
                "grants_write_authority": False,
            }
        ],
    }
    f = tmp_path / "facts.yaml"
    f.write_text(yaml.safe_dump(fact), encoding="utf-8")
    # Only facts.yaml is in tmp_path, no collectors.yaml
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("unknown collector_id 'ksre:collector/inspect-broker-health'" in str(p) for p in res.problems)


def test_rfc3339_strictness_and_global_isolation():
    from jsonschema import FormatChecker
    from ksre import schemas

    # Ensure global jsonschema.FormatChecker does not have custom date-time mutation
    global_fc = FormatChecker()
    assert "date-time" not in global_fc.checkers

    # Package-scoped checker
    assert schemas.is_strict_rfc3339("2026-11-29T22:00:00Z") is True
    assert schemas.is_strict_rfc3339("2026-11-29T22:00:00+00:00") is True
    assert schemas.is_strict_rfc3339("2026-11-29T22:00:00.123Z") is True

    # Rejection of compact dates, naive timestamps, date-only, invalid values
    assert schemas.is_strict_rfc3339("20261129T000000Z") is False
    assert schemas.is_strict_rfc3339("2026-11-29T22:00:00") is False
    assert schemas.is_strict_rfc3339("2026-11-29") is False
    assert schemas.is_strict_rfc3339("not-a-date") is False
    assert schemas.is_strict_rfc3339("2026-02-31T22:00:00Z") is False


def test_bundled_package_data_directories():
    from ksre import schemas

    s_dir = schemas.schema_dir()
    assert (s_dir / schemas.DEFINITIONS).is_file()
    assert (s_dir / schemas.VERDICT).is_file()
    assert (s_dir / schemas.CONFIG_INVARIANTS).is_file()
    assert (s_dir / schemas.PARITY).is_file()

    o_dir = schemas.operational_dir()
    assert (o_dir / "collectors.yaml").is_file()
    assert (o_dir / "ownership.yaml").is_file()
    assert (o_dir / "actions.yaml").is_file()
    assert (o_dir / "causal.yaml").is_file()
    assert (o_dir / "config_invariants.yaml").is_file()

    d_dir = schemas.definitions_dir()
    assert (d_dir / "safety.yaml").is_file()
    assert (d_dir / "verification.yaml").is_file()


def test_action_permanent_data_loss_cannot_be_write(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "actions": [
            {
                "id": "ksre:action/bad-write",
                "label": "Bad Write",
                "description": "Claims to be write but causes permanent data loss.",
                "action_class": "ksre:action-class/write",
                "blast_radius": "topic",
                "reversibility": "permanent_data_loss",
                "requires_human_approval": False,
                "preconditions": ["Always check."],
                "required_collectors": ["ksre:collector/inspect-storage-status"],
            }
        ],
    }
    f = tmp_path / "actions.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("must have action_class: ksre:action-class/destructive" in str(p) for p in res.problems)


def test_destructive_action_must_require_human_approval(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "actions": [
            {
                "id": "ksre:action/unapproved-destructive",
                "label": "Unapproved Destructive",
                "description": "Destructive action without human approval.",
                "action_class": "ksre:action-class/destructive",
                "blast_radius": "broker",
                "reversibility": "permanent_data_loss",
                "requires_human_approval": False,
                "preconditions": ["Always check."],
                "required_collectors": ["ksre:collector/inspect-storage-status"],
            }
        ],
    }
    f = tmp_path / "actions.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("must have requires_human_approval: true" in str(p) for p in res.problems)


def test_action_dangling_collector_ref_rejected(tmp_path):
    (tmp_path / "collectors.yaml").write_text((OPERATIONAL / "collectors.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "actions": [
            {
                "id": "ksre:action/dangling-col",
                "label": "Dangling Collector",
                "description": "References unknown collector.",
                "action_class": "ksre:action-class/destructive",
                "blast_radius": "cluster",
                "reversibility": "permanent_data_loss",
                "requires_human_approval": True,
                "preconditions": ["Check."],
                "required_collectors": ["ksre:collector/non-existent"],
            }
        ],
    }
    f = tmp_path / "actions.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("unknown required_collector 'ksre:collector/non-existent'" in str(p) for p in res.problems)


def test_causal_graph_cycle_rejected(tmp_path):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "symptoms": [
            {"id": "ksre:symptom/s1", "label": "S1", "description": "D"}
        ],
        "intermediate_states": [
            {"id": "ksre:state/s2", "label": "S2", "description": "D"}
        ],
        "root_causes": [
            {"id": "ksre:root-cause/r1", "label": "R1", "description": "D"}
        ],
        "edges": [
            {
                "from": "ksre:root-cause/r1",
                "to": "ksre:state/s2",
                "condition": "C1",
                "verification_collector": "ksre:collector/inspect-broker-health",
            },
            {
                "from": "ksre:state/s2",
                "to": "ksre:symptom/s1",
                "condition": "C2",
                "verification_collector": "ksre:collector/inspect-broker-health",
            },
            {
                "from": "ksre:symptom/s1",
                "to": "ksre:root-cause/r1",
                "condition": "Cycle edge",
                "verification_collector": "ksre:collector/inspect-broker-health",
            },
        ],
    }
    f = tmp_path / "causal.yaml"
    f.write_text(yaml.safe_dump(bad), encoding="utf-8")
    res = validate.run(DEFINITIONS, None, tmp_path)
    assert any("cycle detected in causal graph" in str(p) for p in res.problems)


def test_standalone_actions_unknown_collector_exits_2(tmp_path, capsys):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "actions": [
            {
                "id": "ksre:action/test-action",
                "label": "Test Action",
                "description": "Desc.",
                "action_class": "ksre:action-class/read",
                "blast_radius": "broker",
                "reversibility": "lossless_rollback",
                "requires_human_approval": False,
                "preconditions": ["Check precondition."],
                "required_collectors": ["ksre:collector/non-existent-collector"],
            }
        ],
    }
    act_file = tmp_path / "actions.yaml"
    act_file.write_text(yaml.safe_dump(bad), encoding="utf-8")
    code = cli.main(["validate", "--definitions", str(DEFINITIONS), "--operational", str(act_file)])
    out = capsys.readouterr().out
    assert code == 2
    assert "unknown required_collector 'ksre:collector/non-existent-collector'" in out


def test_standalone_causal_unknown_action_exits_2(tmp_path, capsys):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "symptoms": [{"id": "ksre:symptom/sym", "label": "S", "description": "D"}],
        "intermediate_states": [{"id": "ksre:state/st", "label": "ST", "description": "D"}],
        "root_causes": [{"id": "ksre:root-cause/rc", "label": "R", "description": "D"}],
        "edges": [
            {
                "from": "ksre:root-cause/rc",
                "to": "ksre:state/st",
                "condition": "C1",
                "verification_collector": "ksre:collector/inspect-broker-health",
                "prohibited_premature_actions": ["ksre:action/non-existent-action"],
            },
            {
                "from": "ksre:state/st",
                "to": "ksre:symptom/sym",
                "condition": "C2",
                "verification_collector": "ksre:collector/inspect-broker-health",
            },
        ],
    }
    causal_file = tmp_path / "causal.yaml"
    causal_file.write_text(yaml.safe_dump(bad), encoding="utf-8")
    code = cli.main(["validate", "--definitions", str(DEFINITIONS), "--operational", str(causal_file)])
    out = capsys.readouterr().out
    assert code == 2
    assert "unknown prohibited_premature_action 'ksre:action/non-existent-action'" in out


def test_bundle_with_duplicate_action_ids_exits_2(tmp_path, capsys):
    bad = {
        "version": "0.2.0",
        "namespace": "ksre",
        "actions": [
            {
                "id": "ksre:action/restart-broker",
                "label": "Restart Broker",
                "description": "Desc.",
                "action_class": "ksre:action-class/write",
                "blast_radius": "broker",
                "reversibility": "lossless_rollback",
                "requires_human_approval": False,
                "preconditions": ["Broker is healthy."],
                "required_collectors": ["ksre:collector/inspect-broker-health"],
            },
            {
                "id": "ksre:action/restart-broker",
                "label": "Duplicate Restart Broker",
                "description": "Desc.",
                "action_class": "ksre:action-class/write",
                "blast_radius": "broker",
                "reversibility": "lossless_rollback",
                "requires_human_approval": False,
                "preconditions": ["Broker is healthy."],
                "required_collectors": ["ksre:collector/inspect-broker-health"],
            },
        ],
    }
    act_file = tmp_path / "actions.yaml"
    act_file.write_text(yaml.safe_dump(bad), encoding="utf-8")
    code = cli.main(["validate", "--definitions", str(DEFINITIONS), "--operational", str(act_file)])
    out = capsys.readouterr().out
    assert code == 2
    assert "duplicate action id 'ksre:action/restart-broker'" in out


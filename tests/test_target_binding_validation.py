"""Validation of the target_binding.cluster_identity declaration of an action and of the identity telemetry."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from ksre import validate

ROOT = Path(__file__).parent.parent
DEFINITIONS = ROOT / "definitions"
OPERATIONAL = ROOT / "operational"
RESTART = "ksre:action/restart-broker"
OWN = "ksre:collector/inspect-resource-ownership"
ISR = "ksre:collector/inspect-isr-status"
HEALTH = "ksre:collector/inspect-broker-health"
STORAGE = "ksre:collector/inspect-storage-status"  # emits no identity telemetry
TELEMETRY = "ksre:telemetry/kafka-cluster-identity"


def edited(tmp_path, change_action=None, change_collectors=None):
    """A copy of the shipped operational directory with the restart-broker action or the collectors edited."""
    target = tmp_path / "operational"
    shutil.copytree(OPERATIONAL, target)
    for name, key, change, ident in (
        ("actions.yaml", "actions", change_action, RESTART),
        ("collectors.yaml", "collectors", change_collectors, None),
    ):
        if change is None:
            continue
        path = target / name
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if ident:
            change(next(a for a in doc[key] if a["id"] == ident))
        else:
            change(doc)
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return target


def problems(tmp_path, **kw):
    return [str(p) for p in validate.run(DEFINITIONS, None, edited(tmp_path, **kw)).problems]


def declaration(action):
    return action["target_binding"]["cluster_identity"]


def test_shipped_declaration_is_clean():
    assert [str(p) for p in validate.run(DEFINITIONS, None, OPERATIONAL).problems] == []


def test_shipped_declaration_and_telemetry():
    actions = yaml.safe_load((OPERATIONAL / "actions.yaml").read_text(encoding="utf-8"))
    by_id = {a["id"]: a for a in actions["actions"]}
    assert declaration(by_id[RESTART]) == {
        "label": "strimzi.io/cluster",
        "fallback": "owner-chain",
        "identity_collector": OWN,
        "bound_collectors": [ISR, HEALTH, OWN],
    }
    assert [i for i, a in by_id.items() if "target_binding" in a] == [RESTART]
    assert OWN in by_id[RESTART]["required_collectors"]
    collectors = {c["id"]: c for c in yaml.safe_load((OPERATIONAL / "collectors.yaml").read_text(encoding="utf-8"))["collectors"]}
    assert [i for i, c in collectors.items() if TELEMETRY in c["emits_telemetry_types"]] == [HEALTH, OWN, ISR]
    assert actions["version"] == yaml.safe_load((OPERATIONAL / "collectors.yaml").read_text(encoding="utf-8"))["version"] == "0.4.0"


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda d: d.pop("label"), "label"),
        (lambda d: d.pop("fallback"), "fallback"),
        (lambda d: d.pop("identity_collector"), "identity_collector"),
        (lambda d: d.pop("bound_collectors"), "bound_collectors"),
        (lambda d: d.update(extra=1), "extra"),
        (lambda d: d.update(label="app.example.com/cluster"), "strimzi.io/cluster"),
        (lambda d: d.update(fallback="none"), "owner-chain"),
        (lambda d: d.update(bound_collectors=[]), "bound_collectors"),
        (lambda d: d.update(bound_collectors=[ISR, ISR]), "bound_collectors"),
        (lambda d: d.update(bound_collectors=["not-a-collector-id"]), "bound_collectors"),
        (lambda d: d.update(identity_collector="not-a-collector-id"), "identity_collector"),
    ],
)
def test_schema_rejects_a_malformed_declaration(tmp_path, mutate, expected):
    found = problems(tmp_path, change_action=lambda a: mutate(declaration(a)))
    assert found and any(expected in p for p in found), found


def test_schema_rejects_unknown_members_of_target_binding(tmp_path):
    found = problems(tmp_path, change_action=lambda a: a["target_binding"].update(other={}))
    assert found and any("other" in p for p in found)


def test_unknown_identity_collector_is_rejected(tmp_path):
    found = problems(tmp_path, change_action=lambda a: declaration(a).update(identity_collector="ksre:collector/not-there"))
    assert any("unknown identity_collector 'ksre:collector/not-there'" in p for p in found), found


def test_identity_collector_must_emit_the_identity_telemetry(tmp_path):
    def change(a):
        declaration(a)["identity_collector"] = STORAGE  # a collector that is not an identity collector

    found = problems(tmp_path, change_action=change)
    assert any(f"identity_collector {STORAGE!r} does not emit {TELEMETRY}" in p for p in found), found


def test_identity_collector_must_be_a_required_collector(tmp_path):
    found = problems(tmp_path, change_action=lambda a: a["required_collectors"].remove(OWN))
    assert any(f"identity_collector {OWN!r} must be one of the required_collectors" in p for p in found), found


def test_unknown_bound_collector_is_rejected(tmp_path):
    found = problems(tmp_path, change_action=lambda a: declaration(a)["bound_collectors"].append("ksre:collector/not-there"))
    assert any("unknown bound_collector 'ksre:collector/not-there'" in p for p in found), found


def test_bound_collector_must_emit_the_identity_telemetry(tmp_path):
    found = problems(tmp_path, change_action=lambda a: declaration(a)["bound_collectors"].append(STORAGE))
    assert any(f"bound_collector {STORAGE!r} does not emit {TELEMETRY}" in p for p in found), found


def test_removing_the_telemetry_from_a_collector_is_caught(tmp_path):
    def change(doc):
        for c in doc["collectors"]:
            if c["id"] == ISR:
                c["emits_telemetry_types"].remove(TELEMETRY)

    found = problems(tmp_path, change_collectors=change)
    assert any(f"bound_collector {ISR!r} does not emit {TELEMETRY}" in p for p in found), found


def test_standalone_actions_file_is_checked_against_the_bundled_collectors(tmp_path):
    path = edited(tmp_path, change_action=lambda a: declaration(a).update(bound_collectors=[STORAGE])) / "actions.yaml"
    res = validate.run(DEFINITIONS, None, path)
    assert any(f"bound_collector {STORAGE!r} does not emit {TELEMETRY}" in str(p) for p in res.problems)

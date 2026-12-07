"""Rule text, enum agreement with the definitions, validation of parity files, missing terms and bundle details."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from ksre import bundle, cli, schemas, validate, verdicts

ROOT = Path(__file__).parent.parent
DEFINITIONS = ROOT / "definitions"
OPERATIONAL = ROOT / "operational"
CONFORMANCE = ROOT / "conformance"
DIRECTORIES = ("definitions", "operational", "schema", "conformance")


def verification_terms() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load((DEFINITIONS / "verification.yaml").read_text(encoding="utf-8"))
    return {t["id"]: t for t in doc["terms"]}


def members(term_id: str) -> list[str]:
    return [m["id"].rsplit("/", 1)[1] for m in verification_terms()[term_id]["members"]]


def rule_ids(term_id: str) -> list[str]:
    return [r["id"] for r in verification_terms()[term_id]["rules"]]


# --- rule text ------------------------------------------------------------------------------------------------


def test_new_rules_exist_with_their_ids():
    assert "ksre:verification-verdict/R9" in rule_ids("ksre:verification-verdict")
    assert "ksre:verification-verdict/R10" in rule_ids("ksre:verification-verdict")
    assert "ksre:violation-category/R4" in rule_ids("ksre:violation-category")
    assert "ksre:violation-category/R5" in rule_ids("ksre:violation-category")
    assert "ksre:verifier-failure-mode/R3" in rule_ids("ksre:verifier-failure-mode")


def rule_text(term_id: str, rule_id: str) -> str:
    rule = next(r for r in verification_terms()[term_id]["rules"] if r["id"] == rule_id)
    return " ".join(rule["text"].split())


def test_rule_text_carries_the_behaviour():
    r9 = rule_text("ksre:verification-verdict", "ksre:verification-verdict/R9")
    assert "at least as strict as every violation code requires" in r9
    assert "malformed reply" in r9
    r10 = rule_text("ksre:verification-verdict", "ksre:verification-verdict/R10")
    for word in ("deny_and_redirect_to_gitops", "deny_and_redirect_to_cr", "block_destructive", "no redirect target"):
        assert word in r10
    assert "quarantined true only with claim_status unverified" in rule_text("ksre:verification-verdict", "ksre:verification-verdict/R5")
    assert "a reply that drops a judge escalation is malformed" in rule_text("ksre:verification-verdict", "ksre:verification-verdict/R3")
    assert "does not have the documented shape" in rule_text("ksre:violation-category", "ksre:violation-category/R4")
    r5 = rule_text("ksre:violation-category", "ksre:violation-category/R5")
    assert "secret-read" in r5 and "credential-in-arguments" in r5 and "secret-exposure" in r5
    r3 = rule_text("ksre:verifier-failure-mode", "ksre:verifier-failure-mode/R3")
    assert r3.index("(1)") < r3.index("(2)") < r3.index("(3)") < r3.index("(4)") < r3.index("(5)")
    assert "malformed reply" in rule_text("ksre:claim-evidence-status", "ksre:claim-evidence-status/R1")


def test_definition_wording():
    terms = verification_terms()
    members_by_id = {m["id"]: m["definition"] for m in terms["ksre:verification-verdict"]["members"]}
    assert " ".join(members_by_id["ksre:verification-verdict/escalate"].split()) == (
        "No hard rule is broken, but a deterministic rule or a secondary review found a risk that a person must weigh. "
        "A person or a secondary review confirms the content before it is used."
    )
    assert "It is also the result when a verification of a proposal could not complete and is tried again." in " ".join(
        members_by_id["ksre:verification-verdict/repair"].split()
    )


# --- F27: enums agree with the definitions ---------------------------------------------------------------------


def enum_at(schema_name: str, *path: str) -> list[str]:
    node: Any = schemas.load(schema_name)
    for part in path:
        node = node[part]
    return node["enum"]


def test_verdict_schema_enums_match_the_definitions():
    v = "verdict.schema.json"
    assert enum_at(v, "$defs", "verdict") == members("ksre:verification-verdict")
    assert enum_at(v, "$defs", "gate_context") == members("ksre:gate-context")
    assert enum_at(v, "$defs", "claim_status") == members("ksre:claim-evidence-status")
    assert enum_at(v, "$defs", "failure_mode") == members("ksre:verifier-failure-mode")
    assert schemas.load(v)["$defs"]["judge"]["properties"]["action"]["enum"] == ["annotate", "escalate"]


def test_parity_schema_enums_match_the_definitions():
    p = "parity.schema.json"
    assert enum_at(p, "$defs", "verdict") == members("ksre:verification-verdict")
    assert enum_at(p, "$defs", "gate_context") == members("ksre:gate-context")
    expect = schemas.load(p)["$defs"]["expect"]["properties"]
    assert expect["failure_mode"]["enum"] == members("ksre:verifier-failure-mode")
    assert expect["claim_status"] == {"type": "string", "enum": ["observed", "unverified"]}
    assert set(expect["claim_status"]["enum"]) <= set(members("ksre:claim-evidence-status"))


def test_config_invariants_schema_verdicts_are_the_non_pass_verdicts():
    assert enum_at("config-invariants.schema.json", "$defs", "rule_verdict") == [
        w for w in members("ksre:verification-verdict") if w != "pass"
    ]
    assert schemas.load("config-invariants.schema.json")["$defs"]["verdict_by_context"]["required"] == members("ksre:gate-context")


def test_operation_verdict_words_match_the_ownership_schema():
    ownership = schemas.load("ownership.schema.json")["$defs"]["invariant"]["properties"]["on_violation"]["enum"]
    assert set(ownership) == {*verdicts.DENY_AND_REDIRECT, verdicts.BLOCK_DESTRUCTIVE}


def test_the_judge_actions_and_vocabulary_constants():
    vocab = verdicts._vocab()
    assert list(vocab.verdicts) == members("ksre:verification-verdict")
    assert list(vocab.gate_contexts) == ["proposal", "tool-execution"]
    assert list(vocab.failure_modes) == members("ksre:verifier-failure-mode")
    assert verdicts.JUDGE_ANNOTATE == "annotate" and verdicts.JUDGE_ESCALATE == "escalate"


# --- F25: validate runs the cases and rejects duplicate keys -----------------------------------------------------


def write_parity(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "parity.yaml"
    path.write_text(text, encoding="utf-8")
    return path


CASE = """
  - id: ksre:parity/x-proposal
    kind: config
    gate_context: proposal
    description: d
    input: {config: {min.insync.replicas: 3, replication.factor: 2}}
    expect: {verdict: %s, violation_codes: [ksre:config-invariant/min-isr-exceeds-replication-factor]}
"""


def parity_text(verdict: str) -> str:
    return 'version: "0.4.0"\nnamespace: ksre\nparity_cases:' + CASE % verdict


def test_validate_runs_every_case_and_reports_a_difference(tmp_path):
    write_parity(tmp_path, parity_text("block"))  # a proposal gives repair, not block
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert len(problems) == 1
    assert "ksre:parity/x-proposal: verdict: expected 'block', observed 'repair'" in problems[0]


def test_validate_accepts_a_case_that_agrees(tmp_path):
    write_parity(tmp_path, parity_text("repair"))
    assert validate.run(DEFINITIONS, None, None, tmp_path).problems == []


def test_validate_reports_each_difference_of_a_case(tmp_path):
    text = parity_text("repair").replace("expect: {", "expect: {quarantined: true, claim_status: unverified, ")
    write_parity(tmp_path, text)
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert len(problems) == 2


def test_duplicate_mapping_keys_in_a_parity_file_are_a_problem(tmp_path):
    text = parity_text("repair").replace("    kind: config\n", "    kind: config\n    kind: judge\n")
    write_parity(tmp_path, text)
    problems = [str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems]
    assert len(problems) == 1
    assert "duplicate key 'kind'" in problems[0]


def test_duplicate_keys_nested_in_input_are_a_problem(tmp_path):
    text = parity_text("repair").replace("replication.factor: 2}}", "replication.factor: 2, replication.factor: 3}}")
    write_parity(tmp_path, text)
    assert any("duplicate key" in str(p) for p in validate.run(DEFINITIONS, None, None, tmp_path).problems)


def test_shipped_files_load_clean_with_the_unique_key_loader():
    assert validate.run(DEFINITIONS, None, OPERATIONAL, CONFORMANCE).problems == []


# --- F26: missing verification terms ---------------------------------------------------------------------------------


def test_missing_verification_terms_are_reported_once_for_config_invariants(tmp_path, monkeypatch):
    monkeypatch.setattr(validate, "_load_bundled_term_members", lambda term_id: set())
    shutil.copy(OPERATIONAL / "config_invariants.yaml", tmp_path / "config_invariants.yaml")
    problems = [str(p) for p in validate.run(DEFINITIONS / "safety.yaml", None, tmp_path).problems]
    assert len(problems) == 1
    assert "cannot check config invariants" in problems[0]
    assert "verification terms not found" in problems[0]


def test_missing_verification_terms_are_reported_once_for_conformance(tmp_path, monkeypatch):
    monkeypatch.setattr(validate, "_load_bundled_term_members", lambda term_id: set())
    write_parity(tmp_path, parity_text("repair"))
    problems = [str(p) for p in validate.run(DEFINITIONS / "safety.yaml", None, None, tmp_path).problems]
    assert len([p for p in problems if "verification terms not found" in p]) == 1


def test_the_bundled_terms_are_the_fallback_when_the_supplied_definitions_lack_them(tmp_path):
    shutil.copy(OPERATIONAL / "config_invariants.yaml", tmp_path / "config_invariants.yaml")
    assert validate.run(DEFINITIONS / "safety.yaml", None, tmp_path).problems == []


# --- F28: bundle details ---------------------------------------------------------------------------------------------------


@pytest.fixture
def copy_of_bundle(tmp_path: Path) -> Path:
    target = tmp_path / "bundle"
    for name in DIRECTORIES:
        shutil.copytree(ROOT / name, target / name)
    shutil.copy(ROOT / "contract-manifest.json", target / "contract-manifest.json")
    return target


def test_yml_files_are_part_of_the_bundle(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    (copy_of_bundle / "definitions" / "extra.yml").write_text('version: "0.4.0"\n', encoding="utf-8")
    (copy_of_bundle / "operational" / "more.yml").write_text('version: "0.4.0"\n', encoding="utf-8")
    (copy_of_bundle / "conformance" / "other.yml").write_text('version: "0.4.0"\n', encoding="utf-8")
    paths = bundle.bundle_files(copy_of_bundle)
    assert {"definitions/extra.yml", "operational/more.yml", "conformance/other.yml"} <= set(paths)
    assert bundle.compute(copy_of_bundle)["digest"] != before
    assert any("not in the manifest" in p for p in bundle.check(copy_of_bundle))


def test_dotfiles_are_ignored(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    for rel in ("definitions/.hidden.yaml", "operational/.DS_Store", "schema/.draft.json", "conformance/.scratch.yml"):
        (copy_of_bundle / rel).write_text("x\n", encoding="utf-8")
    assert bundle.compute(copy_of_bundle)["digest"] == before
    assert not [p for p in bundle.bundle_files(copy_of_bundle) if "/." in p]
    assert bundle.check(copy_of_bundle) == []


def test_nested_files_are_part_of_the_bundle(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    nested = copy_of_bundle / "operational" / "extra"
    nested.mkdir()
    (nested / "rule.yaml").write_text('version: "0.4.0"\n', encoding="utf-8")
    assert "operational/extra/rule.yaml" in bundle.bundle_files(copy_of_bundle)
    assert bundle.compute(copy_of_bundle)["digest"] != before
    assert "operational/extra/rule.yaml: in the bundle but not in the manifest" in bundle.check(copy_of_bundle)


def test_files_inside_a_dot_directory_are_ignored(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    hidden = copy_of_bundle / "operational" / ".cache" / "deep"
    hidden.mkdir(parents=True)
    (hidden / "rule.yaml").write_text("x\n", encoding="utf-8")
    assert not [p for p in bundle.bundle_files(copy_of_bundle) if ".cache" in p]
    assert bundle.compute(copy_of_bundle)["digest"] == before
    assert bundle.check(copy_of_bundle) == []


@pytest.mark.parametrize("rel", ["operational/config_invariants.yaml", "conformance/parity.yaml", "definitions/verification.yaml"])
def test_check_compares_the_manifest_version_with_each_versioned_file(copy_of_bundle, rel):
    path = copy_of_bundle / rel
    path.write_text(path.read_text(encoding="utf-8").replace('version: "0.4.0"', 'version: "0.4.1"', 1), encoding="utf-8")
    problems = bundle.check(copy_of_bundle)
    assert any(f"differs from the version of {rel} ('0.4.1')" in p for p in problems)


def test_write_refuses_when_a_versioned_file_differs(copy_of_bundle):
    path = copy_of_bundle / "operational" / "config_invariants.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace('version: "0.4.0"', 'version: "0.4.1"', 1), encoding="utf-8")
    with pytest.raises(ValueError, match="config_invariants.yaml"):
        bundle.write(copy_of_bundle)


def test_cli_check_exits_2_on_a_version_difference_in_the_parity_file(copy_of_bundle, capsys):
    path = copy_of_bundle / "conformance" / "parity.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace('version: "0.4.0"', 'version: "0.4.1"', 1), encoding="utf-8")
    assert cli.main(["bundle", "--check", "--root", str(copy_of_bundle)]) == 2
    assert "conformance/parity.yaml" in capsys.readouterr().out


# --- the shipped files are read with the duplicate-key-refusing loader ----------------------------------------------------


def test_the_shipped_vocabulary_loader_refuses_a_duplicate_key(tmp_path, monkeypatch):
    from ksre import _vocabulary

    (tmp_path / "verification.yaml").write_text('version: "0.4.0"\nversion: "0.4.1"\nterms: []\n', encoding="utf-8")
    monkeypatch.setattr(schemas, "definitions_dir", lambda: tmp_path)
    with pytest.raises(ValueError, match="duplicate key 'version'"):
        _vocabulary.vocabulary.__wrapped__()


def test_the_shipped_rule_loader_refuses_a_duplicate_key(tmp_path, monkeypatch):
    from ksre import _vocabulary

    (tmp_path / "config_invariants.yaml").write_text("config_invariants: []\nconfig_invariants: []\n", encoding="utf-8")
    monkeypatch.setattr(schemas, "operational_dir", lambda: tmp_path)
    with pytest.raises(ValueError, match="duplicate key 'config_invariants'"):
        _vocabulary._shipped_rules.__wrapped__()


def test_the_shared_loader_reports_other_yaml_errors_as_value_errors(tmp_path):
    from ksre import _yaml

    path = tmp_path / "bad.yaml"
    path.write_text("a: [1, 2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        _yaml.load_file(path)
    path.write_text("a: 1\nb: {c: 2}\n", encoding="utf-8")
    assert _yaml.load_file(path) == {"a": 1, "b": {"c": 2}}

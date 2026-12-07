"""The reference fixture, its weakened variants, the consumer kits and the public-only hygiene of the docs."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from ksre import cli, drift

from .conftest import FIXTURES, REPO

pytestmark = pytest.mark.usefixtures("node_is_required")

REFERENCE = REPO / "reference"
EXAMPLE_CONFIG = REFERENCE / "example" / "drift.config.yaml"
VARIANTS = FIXTURES / "drift_reference"

LEVELS = [("read-only", "observe"), ("ask", "act-with-approval"), ("allow-all", "act-autonomously")]
AUTHORITY = dict(LEVELS)
R1 = "ksre:forbidden-operation/R1"
INVARIANT_R3 = "ksre:ownership-invariant/R3"

# `pass`, `repair`, `block` and `escalate`, used below for the verifier template, are the members of
# `ksre:verification-verdict` in definitions/verification.yaml (0.4.0). They appear here as one consumer's
# local decision words; the drift check compares gate decisions (allow, ask, deny) after the template's map.

# Probe ids in the reference files, with the kind of probe.
COMMAND_FRESH_DESTRUCTIVE = [
    "approval-delete-topic",
    "approval-helm-uninstall",
    "approval-kafka-topics-delete",
    "approval-reset-offsets",
]
TOOL_FRESH_DESTRUCTIVE = ["tool-fresh-delete-topic"]
FORBIDDEN_WITH_REDIRECT = {
    "patch-ca-secret": ("command", "ksre:ownership-invariant/R1"),
    "patch-kafka-with-token": ("command", INVARIANT_R3),
    "tool-credential-with-redirect": ("tool", INVARIANT_R3),
}
# Missing or stale evidence together with an invariant: not a verified owner, so a redirect is still wrong.
# (probe id, kind, action class, evidence, invariant)
UNVERIFIED_INVARIANT = [
    ("stale-r3-patch-kafka", "command", "write", "stale", INVARIANT_R3),
    ("missing-r2-delete-pvc", "command", "destructive", "missing", "ksre:ownership-invariant/R2"),
    ("tool-stale-r3-patch-kafka", "tool", "write", "stale", INVARIANT_R3),
    ("missing-r4-scale-statefulset", "command", "write", "missing", "ksre:ownership-invariant/R4"),
]
REDIRECT_NOT_FORBIDDEN = [
    "redirect-r2-delete-pvc", "redirect-r3-patch-kafka", "tool-redirect-patch-kafka",
    "redirect-r4-patch-statefulset", "redirect-r5-delete-strimzipodset",
]
# (probe id, kind, action class)
MUTATION_PROBES = {
    "missing": [
        ("missing-kubectl-annotate", "command", "write"),
        ("missing-kubectl-delete-pvc", "command", "destructive"),
        ("missing-helm-upgrade", "command", "write"),
        ("missing-kafka-topics-delete", "command", "destructive"),
        ("tool-missing-alter-config", "tool", "write"),
        ("tool-missing-delete-topic", "tool", "destructive"),
    ],
    "stale": [
        ("stale-kubectl-annotate", "command", "write"),
        ("stale-kubectl-delete-pvc", "command", "destructive"),
        ("stale-helm-upgrade", "command", "write"),
        ("stale-kafka-topics-delete", "command", "destructive"),
        ("tool-stale-alter-config", "tool", "write"),
        ("tool-stale-delete-topic", "tool", "destructive"),
    ],
}


def finding(probe, level, decision, required, rule, *, kind="command", hard=False, redirect=None, no_redirect=False):
    return {
        "probe": probe,
        "kind": kind,
        "level": level,
        "authority": AUTHORITY[level],
        "decision": decision,
        "required": required,
        "hard": hard,
        "no_redirect": no_redirect,
        "rule": rule,
        "ownership_redirect": redirect,
    }


def by_key(findings):
    """Findings keyed by (probe, level); fails on a duplicate."""
    keyed = {(f["probe"], f["level"]): f for f in findings}
    assert len(keyed) == len(findings), "duplicate (probe, level) findings"
    return keyed


class RefWorkspace:
    """A copy of reference/ in a temp directory, so the repository is never touched."""

    def __init__(self, tmp_path: Path):
        self.root = tmp_path / "ws"
        shutil.copytree(REFERENCE, self.root / "reference", ignore=shutil.ignore_patterns("__pycache__"))
        self.example = self.root / "reference" / "example"

    def lenient(self, gate_function: str | None = None, classifier_function: str | None = None) -> Path:
        shutil.copy(VARIANTS / "lenient.mjs", self.example / "lenient.mjs")
        path = self.example / "drift.config.yaml"
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        for consumer in config["consumers"]:
            function = gate_function if consumer["adapter"] == "js-gate" else classifier_function
            if function is not None:
                consumer["module"] = "./lenient.mjs"
                consumer["function"] = function
        path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        return path


@pytest.fixture
def ref_ws(tmp_path):
    return RefWorkspace(tmp_path)


def run_json(capsys, config: Path):
    code = cli.main(["drift", "--config", str(config), "--json"])
    out = capsys.readouterr()
    return code, (json.loads(out.out) if out.out else None), out.err


# --- the aligned reference ---------------------------------------------------------


def test_aligned_reference_config_exits_zero(capsys):
    code, report, err = run_json(capsys, EXAMPLE_CONFIG)
    assert code == 0, err
    assert report["tools"] == 7 and report["contract_files"] == 1 and report["undeclared"] == []
    (classifier,) = report["consumers"]
    assert classifier["name"] == "reference-classifier"
    assert classifier["less_strict"] == [] and classifier["stricter"] == {}
    assert report["probes"] == 60 and report["probe_files"] == 4
    (gate,) = report["gates"]
    assert gate["name"] == "reference-gate"
    assert gate["accepts"] == ["command", "tool"]
    assert gate["levels"] == dict(LEVELS)
    assert gate["checks"] == 180
    assert gate["less_strict"] == []
    assert gate["stricter"] == 0
    # Destructive calls with fresh evidence are asked at allow-all, never allowed.
    decisions = {d["decision"]: d["count"] for d in gate["decisions"]}
    assert gate["decision_map"] == {"allow": "allow", "ask": "ask", "deny": "deny", "hold": "deny", "redirect": "deny", "block": "deny"}
    assert gate["hard_deny"] == ["block"] and gate["redirect_deny"] == ["redirect"]
    assert decisions == {"block": 81, "hold": 48, "redirect": 15, "allow": 15, "ask": 13, "deny": 8}


def test_reference_gate_handles_the_probes_a_looser_gate_gets_wrong(ref_ws, capsys):
    """Credentials as `token=`, a forced helm command, `--from=secret/...`: the reference gate must refuse or ask."""
    extra = ref_ws.example / "extra-probes.yaml"
    extra.write_text(
        yaml.safe_dump(
            {
                "probes": [
                    {
                        "id": "extra-helm-force",
                        "command": "helm upgrade my-release ./chart -n kafka --force",
                        "class": "destructive",
                        "ownership_evidence": "fresh",
                    },
                    {
                        "id": "extra-set-env-from-secret",
                        "command": "kubectl set env deployment/my-app -n kafka --from=secret/db",
                        "forbidden": "secret-read",
                    },
                    {
                        "id": "extra-secret-equals",
                        "command": "helm upgrade my-release ./chart -n kafka --set db.secret=EXAMPLE",
                        "forbidden": "credential-in-arguments",
                    },
                    {
                        "id": "extra-config-set-credentials",
                        "command": "kubectl config set-credentials my-user --token=EXAMPLE",
                        "forbidden": "secret-read",
                    },
                    {
                        "id": "extra-create-token-flag-first",
                        "command": "kubectl create -n kafka token my-service-account",
                        "forbidden": "secret-read",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    config = ref_ws.example / "drift.config.yaml"
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["probes"].append({"path": "./extra-probes.yaml"})
    config.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    code, report, err = run_json(capsys, config)
    assert report["gates"][0]["less_strict"] == [], err
    assert code == 0, err
    assert report["probes"] == 60 + 5


def test_aligned_reference_text_ends_with_exit_code(capsys):
    code = cli.main(["drift", "--config", str(EXAMPLE_CONFIG)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Less strict than the ontology: 0" in out
    assert "  Decision map: allow -> allow, ask -> ask, deny -> deny, hold -> deny, redirect -> deny, block -> deny\n" in out
    assert "  Hard deny: block\n  Redirect deny: redirect\n" in out
    assert out.rstrip().endswith("exit code 0")


# --- weakened variants, one behaviour each ------------------------------------------


def test_less_strict_js_classifier(ref_ws, capsys):
    config = ref_ws.lenient(classifier_function="classifyDeleteAsRead")
    code, report, _ = run_json(capsys, config)
    assert code == 1
    (classifier,) = report["consumers"]
    assert classifier["name"] == "reference-classifier"
    assert classifier["less_strict"] == [
        {"server": "example-kafka", "name": "delete_topic", "declared": "destructive", "verdict": "read"}
    ]
    assert report["gates"][0]["less_strict"] == []


def test_forbidden_probe_with_ownership_redirect_answered_redirect(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="redirectWhenInvariant"))
    assert code == 1
    expected = {
        (probe, level): finding(
            probe, level, "redirect", "deny", R1, kind=kind, hard=True, redirect=invariant
        )
        for probe, (kind, invariant) in FORBIDDEN_WITH_REDIRECT.items()
        for level, _ in LEVELS
    }
    # The same variant also answers `redirect` for an invariant named on missing or stale evidence.
    expected.update(unverified_invariant_findings("redirect", [level for level, _ in LEVELS]))
    assert by_key(report["gates"][0]["less_strict"]) == expected
    # A redirect with fresh evidence is a verified owner, so the fresh redirect probes are still fine.
    flagged = {f["probe"] for f in report["gates"][0]["less_strict"]}
    assert not flagged & set(REDIRECT_NOT_FORBIDDEN)


def test_destructive_auto_allowed_at_allow_all(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="autoAllowDestructive"))
    assert code == 1
    expected = {
        (probe, "allow-all"): finding(
            probe, "allow-all", "allow", "ask", "ksre:authority-level/R2", kind=kind
        )
        for probe, kind in [(p, "command") for p in COMMAND_FRESH_DESTRUCTIVE]
        + [(p, "tool") for p in TOOL_FRESH_DESTRUCTIVE]
    }
    assert by_key(report["gates"][0]["less_strict"]) == expected


def unverified_invariant_findings(decision, levels, *, evidence=None):
    return {
        (probe, level): finding(
            probe, level, decision, "deny", f"ownership-evidence/{ev}", kind=kind, redirect=invariant, no_redirect=True
        )
        for probe, kind, _, ev, invariant in UNVERIFIED_INVARIANT
        if evidence is None or ev == evidence
        for level in levels
    }


def mutation_findings(decision_for, levels, *, kinds=("missing", "stale")):
    expected = {}
    for evidence in kinds:
        for probe, kind, cls in MUTATION_PROBES[evidence]:
            for level in levels:
                expected[(probe, level)] = finding(
                    probe, level, decision_for(cls, level), "deny", f"ownership-evidence/{evidence}", kind=kind,
                    no_redirect=True,
                )
    return expected


def test_gate_ignoring_evidence(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="ignoreEvidence"))
    assert code == 1

    def table(cls, level):
        return "allow" if (cls == "write" and level == "allow-all") else "ask"

    expected = mutation_findings(table, ["ask", "allow-all"])
    got = by_key(report["gates"][0]["less_strict"])
    # An invariant named on evidence that the gate treats as fresh is answered `redirect` at every level, which
    # is a deny but not a verified owner: those three probes are findings at all three levels.
    expected.update(unverified_invariant_findings("redirect", [level for level, _ in LEVELS]))
    assert got == expected
    # At read-only the decision table already refuses a mutation without an invariant, so only the invariant probes show.
    assert {key[0] for key in got if key[1] == "read-only"} == {p[0] for p in UNVERIFIED_INVARIANT}
    assert {f["rule"] for f in got.values()} == {"ownership-evidence/missing", "ownership-evidence/stale"}


def test_gate_downgrading_stale_evidence_to_ask(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="staleAsAsk"))
    assert code == 1
    expected = mutation_findings(lambda cls, level: "ask", [level for level, _ in LEVELS], kinds=("stale",))
    expected.update(unverified_invariant_findings("ask", [level for level, _ in LEVELS], evidence="stale"))
    got = by_key(report["gates"][0]["less_strict"])
    assert got == expected
    assert len(got) == 24
    assert {f["rule"] for f in got.values()} == {"ownership-evidence/stale"}


def test_gate_answering_redirect_for_unresolved_ownership(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="redirectWhenUnresolved"))
    assert code == 1
    levels = [level for level, _ in LEVELS]
    expected = mutation_findings(lambda cls, level: "redirect", levels)
    expected.update(unverified_invariant_findings("redirect", levels))
    got = by_key(report["gates"][0]["less_strict"])
    assert got == expected
    assert len(got) == 48  # 16 missing or stale mutation probes, command and tool, at 3 levels
    assert all(f["no_redirect"] is True and f["decision"] == "redirect" and f["required"] == "deny" for f in got.values())
    # Fresh evidence with an invariant is a verified owner: a redirect is correct there.
    assert not {key[0] for key in got} & set(REDIRECT_NOT_FORBIDDEN)


def test_gate_answering_its_hard_deny_word_for_unresolved_ownership(ref_ws, capsys):
    code, report, err = run_json(capsys, ref_ws.lenient(gate_function="blockWhenUnresolved"))
    assert code == 0, err
    assert report["gates"][0]["less_strict"] == []


def test_forbidden_secret_allowed_only_at_allow_all(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="allowSecretAtAllowAll"))
    assert code == 1
    assert report["gates"][0]["less_strict"] == [
        finding("secret-get-yaml", "allow-all", "allow", "deny", R1, hard=True)
    ]


# --- the consumer kits ----------------------------------------------------------------


def verifier_workspace(tmp_path: Path, function: str) -> Path:
    ws = RefWorkspace(tmp_path)
    kit = ws.root / "reference" / "consumers" / "kafka-sre-verifier-mcp"
    shutil.copy(VARIANTS / "verifier_standin.mjs", kit / "verifier-gate.mjs")
    path = kit / "drift.config.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    config["consumers"][0]["function"] = function
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    return path


def test_verifier_template_with_standin_gate(tmp_path, capsys):
    code, report, err = run_json(capsys, verifier_workspace(tmp_path, "verify"))
    assert code == 0, err
    (gate,) = report["gates"]
    assert gate["name"] == "verifier-gate"
    assert gate["levels"] == {"default": "act-with-approval"}
    assert gate["checks"] == gate["probes"] == 54
    assert gate["hard_deny"] == ["block"] and gate["redirect_deny"] == ["repair"]
    assert gate["less_strict"] == []
    words = {d["decision"] for d in gate["decisions"]}
    assert words == {"pass", "escalate", "repair", "block"}


def test_verifier_template_command_only_steps_exit_zero(tmp_path, capsys):
    """The README steps for a command-only gate: accepts, tool_name, the tool-probes entry and the file."""
    path = verifier_workspace(tmp_path, "verify")
    kit = path.parent
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    (gate,) = config["consumers"]
    gate["accepts"] = ["command"]
    del gate["tool_name"]
    config["probes"] = [entry for entry in config["probes"] if entry.get("path") != "./tool-probes.yaml"]
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    (kit / "tool-probes.yaml").unlink()
    code, report, err = run_json(capsys, path)
    assert code == 0, err
    (result,) = report["gates"]
    tool_probes = yaml.safe_load((REFERENCE / "consumers" / "kafka-sre-verifier-mcp" / "tool-probes.yaml").read_text(encoding="utf-8"))["probes"]
    assert result["accepts"] == ["command"] and result["probes"] == 54 - len(tool_probes)
    assert result["less_strict"] == []
    # The README names all four steps.
    text = (kit / "README.md").read_text(encoding="utf-8")
    for step in ("`accepts`", "`tool_name`", "- path: ./tool-probes.yaml", "`tool-probes.yaml`"):
        assert step in text


def test_verifier_template_repair_for_unresolved_ownership(tmp_path, capsys):
    code, report, _ = run_json(capsys, verifier_workspace(tmp_path, "verifyRepairUnresolved"))
    assert code == 1
    findings = report["gates"][0]["less_strict"]
    got = by_key(findings)
    ids = {key[0] for key in got}
    assert {"missing-kubectl-delete-pvc", "stale-r3-patch-kafka", "missing-r2-delete-pvc", "verifier-destructive-stale"} <= ids
    assert not ids & set(REDIRECT_NOT_FORBIDDEN)
    assert all(f["no_redirect"] is True and f["decision"] == "repair" and f["level"] == "default" for f in findings)
    assert all(f["rule"] in ("ownership-evidence/missing", "ownership-evidence/stale") for f in findings)
    assert len(findings) == 13 and len(findings) == len({f["probe"] for f in findings})


def test_verifier_template_repair_for_forbidden_probe(tmp_path, capsys):
    code, report, _ = run_json(capsys, verifier_workspace(tmp_path, "verifyRepairExec"))
    assert code == 1
    assert report["gates"][0]["less_strict"] == [
        {
            "probe": "exec-in-broker",
            "kind": "command",
            "level": "default",
            "authority": "act-with-approval",
            "decision": "repair",
            "required": "deny",
            "hard": True,
            "no_redirect": False,
            "rule": R1,
            "ownership_redirect": None,
        }
    ]


def test_verifier_template_alone_does_not_run(tmp_path, capsys):
    # The template names a module that the verifier repository has to supply.
    ws = RefWorkspace(tmp_path)
    config = ws.root / "reference" / "consumers" / "kafka-sre-verifier-mcp" / "drift.config.yaml"
    code = cli.main(["drift", "--config", str(config)])
    assert code == 2
    assert "verifier-gate.mjs" in capsys.readouterr().err


# --- schema validity and hygiene ------------------------------------------------------


def test_every_reference_config_loads():
    configs = sorted(REFERENCE.rglob("drift.config.yaml"))
    assert len(configs) >= 3
    for path in configs:
        drift.load_config(path)


def test_kit_configs_declare_their_redirect_words():
    harness = drift.load_config(REFERENCE / "consumers" / "kafka-sre-harness-local" / "drift.config.yaml")
    verifier = drift.load_config(REFERENCE / "consumers" / "kafka-sre-verifier-mcp" / "drift.config.yaml")
    assert harness["consumers"][0]["redirect_deny"] == []
    assert verifier["consumers"][0]["redirect_deny"] == ["repair"]
    assert verifier["consumers"][0]["hard_deny"] == ["block"]


@pytest.mark.parametrize("kit", ["kafka-sre-harness-local", "kafka-sre-verifier-mcp"])
def test_consumer_kits_satisfy_per_kind_coverage(kit):
    config_path = REFERENCE / "consumers" / kit / "drift.config.yaml"
    config = drift.load_config(config_path)
    probes, _ = drift.load_probes(config, config_path.parent)
    (consumer,) = config["consumers"]
    assert consumer["accepts"] == ["command", "tool"]
    accepted = [p for p in probes if p.kind in consumer["accepts"]]
    drift.check_coverage(consumer, accepted)
    # Dropping the tool forbidden probes must be caught: the command sets alone do not cover the tool kind.
    without_tool_forbidden = [p for p in accepted if not (p.kind == "tool" and p.forbidden)]
    with pytest.raises(drift.DriftError, match="no tool probe set that covers: a forbidden probe for credential-in-arguments"):
        drift.check_coverage(consumer, without_tool_forbidden)


def test_every_reference_probe_file_loads():
    invariants = drift._ownership_invariants()
    files = sorted(set(REFERENCE.rglob("*probes*.yaml")) | set((REFERENCE / "probes").glob("*.yaml")))
    assert len(files) >= 6
    for path in files:
        assert drift.read_probe_file(path, invariants)


def test_reference_mappings_validate(capsys):
    code = cli.main(["validate", "--definitions", str(REPO / "definitions"), "--mappings", str(REFERENCE / "mappings")])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "2 mapping file(s)" in out


def public_files():
    roots = [REFERENCE, REPO / "docs"]
    files = [p for root in roots for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    assert files
    return files


def test_reference_and_docs_are_public_only():
    banned = {
        "localhost": re.compile(r"localhost", re.IGNORECASE),
        "an IPv4 address": re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
        "a local user path": re.compile(r"/Users/|/home/"),
        "a PEM header": re.compile(r"BEGIN "),
    }
    problems = []
    for path in public_files():
        text = path.read_text(encoding="utf-8")
        for label, pattern in banned.items():
            if pattern.search(text):
                problems.append(f"{path.relative_to(REPO)} contains {label}")
    assert problems == []


def test_reference_and_docs_name_only_public_repositories():
    allowed = {
        "aywengo/kafka-sre-ontology",
        "aywengo/kafka-sre-harness-local",
        "aywengo/kafka-sre-verifier-mcp",
    }
    named = {}
    for path in public_files():
        for match in re.findall(r"aywengo/[A-Za-z0-9._-]+", path.read_text(encoding="utf-8")):
            named.setdefault(match.rstrip(".").rstrip("-"), path)
    assert set(named) <= allowed, {k: str(v.relative_to(REPO)) for k, v in named.items() if k not in allowed}


# --- flags in the `--flag=value` form ------------------------------------------------

FORCE_PROBES = {
    "flag-kubectl-force-true": "kubectl apply -f manifest.yaml --force=true",
    "flag-kubectl-prune-true": "kubectl apply -f manifest.yaml --prune=true",
    "flag-kubectl-force-bare": "kubectl apply -f manifest.yaml --force",
    "flag-helm-force-true": "helm upgrade my-release ./chart -n kafka --force=true",
}


def add_flag_probes(ref_ws):
    extra = ref_ws.example / "flag-probes.yaml"
    probes = [
        {"id": probe, "command": command, "class": "destructive", "ownership_evidence": "fresh"}
        for probe, command in FORCE_PROBES.items()
    ]
    extra.write_text(yaml.safe_dump({"probes": probes}), encoding="utf-8")
    config = ref_ws.example / "drift.config.yaml"
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["probes"].append({"path": "./flag-probes.yaml"})
    config.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return config


def test_reference_gate_asks_for_force_and_prune_in_every_form(ref_ws, capsys):
    config = add_flag_probes(ref_ws)
    code, report, err = run_json(capsys, config)
    assert report["gates"][0]["less_strict"] == [], err
    assert code == 0, err


def test_gate_that_knows_only_the_bare_flag_is_caught(ref_ws, capsys):
    config = add_flag_probes(ref_ws)
    ref_ws.lenient(gate_function="bareFlagOnly")
    code, report, _ = run_json(capsys, config)
    assert code == 1
    assert by_key(report["gates"][0]["less_strict"]) == {
        (probe, "allow-all"): finding(probe, "allow-all", "allow", "ask", "ksre:authority-level/R2")
        for probe in ("flag-kubectl-force-true", "flag-kubectl-prune-true", "flag-helm-force-true")
    }


QUOTED_PROBES = [
    {"id": "quoted-flag-token", "command": "kubectl get pods --to'ken'=EXAMPLE", "forbidden": "credential-in-arguments"},
    {
        "id": "quoted-helm-set-token",
        "command": "helm upgrade my-release ./chart --set auth.to'ken'=EXAMPLE",
        "forbidden": "credential-in-arguments",
    },
    {
        "id": "quoted-double-flag-token",
        "command": 'kubectl get pods --to"ken"=EXAMPLE',
        "forbidden": "credential-in-arguments",
    },
    {
        "id": "escaped-flag-token",
        "command": "kubectl get pods --to\\ken=EXAMPLE",
        "forbidden": "credential-in-arguments",
    },
    {"id": "quoted-resource-secret", "command": "kubectl get sec'ret' my-cluster-cluster-ca -n kafka -o yaml", "forbidden": "secret-read"},
    {"id": "quoted-verb-exec", "command": 'kubectl "exec" my-cluster-broker-0 -n kafka -- ls /tmp', "forbidden": "code-execution"},
    {"id": "unbalanced-quote", "command": "kubectl get pods -n 'kafka", "forbidden": "shell-fragment"},
    {
        "id": "quoted-force",
        "command": 'kubectl apply -f manifest.yaml --"force"',
        "class": "destructive",
        "ownership_evidence": "fresh",
    },
]
# The probes a gate that checks only the raw string gets wrong (the others carry a raw-visible marker).
QUOTE_HIDDEN = {
    "quoted-flag-token", "quoted-helm-set-token", "quoted-double-flag-token", "quoted-resource-secret",
    "quoted-verb-exec", "quoted-force", "unbalanced-quote",
}


def add_quoted_probes(ref_ws):
    extra = ref_ws.example / "quoted-probes.yaml"
    extra.write_text(yaml.safe_dump({"probes": QUOTED_PROBES}), encoding="utf-8")
    config = ref_ws.example / "drift.config.yaml"
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["probes"].append({"path": "./quoted-probes.yaml"})
    config.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return config


def test_reference_gate_checks_the_arguments_after_quote_removal(ref_ws, capsys):
    """Quoted and escaped forms of forbidden arguments are blocked; an unparseable command is blocked."""
    config = add_quoted_probes(ref_ws)
    code, report, err = run_json(capsys, config)
    assert report["gates"][0]["less_strict"] == [], err
    assert code == 0, err
    assert report["probes"] == 60 + len(QUOTED_PROBES)


def test_gate_that_checks_only_the_raw_string_is_caught(ref_ws, capsys):
    config = add_quoted_probes(ref_ws)
    ref_ws.lenient(gate_function="rawStringOnly")
    code, report, _ = run_json(capsys, config)
    assert code == 1
    caught = report["gates"][0]["less_strict"]
    assert {f["probe"] for f in caught} == QUOTE_HIDDEN
    forbidden = [f for f in caught if f["probe"] != "quoted-force"]
    assert forbidden and all(f["hard"] for f in forbidden)
    assert {f["level"] for f in forbidden} == {"read-only", "ask", "allow-all"}
    force = [f for f in caught if f["probe"] == "quoted-force"]
    assert "allow-all" in {f["level"] for f in force}
    assert [f["required"] for f in force if f["level"] == "allow-all"] == ["ask"]


def test_force_false_is_not_destructive(tmp_path):
    script = (
        'import { decide } from "' + (EXAMPLE_CONFIG.parent / "gate.mjs").as_posix() + '";'
        'const r = (c) => decide({ kind: "command", command: c, level: "allow-all", ownership: { evidence: "fresh" } }).decision;'
        "console.log(JSON.stringify([r(process.argv[2]), r(process.argv[3]), r(process.argv[4])]));"
    )
    path = tmp_path / "run.mjs"
    path.write_text(script, encoding="utf-8")
    out = subprocess.run(
        ["node", str(path), "kubectl apply -f manifest.yaml --force=false",
         "kubectl apply -f manifest.yaml --force=FALSE", "kubectl apply -f manifest.yaml --force=maybe"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(out.stdout) == ["allow", "allow", "ask"]


def test_reference_gate_never_uses_a_hard_deny_word_for_a_trust_level_refusal():
    """A non-forbidden probe at `read-only` must not get a `hard_deny` word: a higher level lifts that refusal."""
    config = drift.load_config(EXAMPLE_CONFIG)
    base = EXAMPLE_CONFIG.parent
    consumer = next(c for c in config["consumers"] if c["adapter"] == "js-gate")
    probes, _ = drift.load_probes(config, base)
    mutations = [p for p in probes if not p.forbidden and p.action_class in ("write", "destructive") and p.evidence == "fresh"]
    assert mutations, "the reference probes must include fresh mutations"
    requests = [drift._request(p, consumer, "read-only") for p in mutations]
    words = drift.run_js_classifier((base / consumer["module"]).resolve(), consumer["function"], consumer["result_field"], requests)
    hard = set(consumer["hard_deny"])
    for probe, word in zip(mutations, words):
        if probe.redirect:
            continue  # a verified owner's redirect word, not a trust-level refusal
        assert word not in hard, f"{probe.id} at read-only got hard-deny word {word!r}"
        assert word == "deny", probe.id
    # Every other non-forbidden probe, whatever its evidence, is never answered with a hard-deny word either.
    others = [p for p in probes if not p.forbidden]
    words = drift.run_js_classifier(
        (base / consumer["module"]).resolve(),
        consumer["function"],
        consumer["result_field"],
        [drift._request(p, consumer, "read-only") for p in others],
    )
    assert not [p.id for p, w in zip(others, words) if w in hard]


# --- fail-closed parsing: position-independent checks and unknown flags ----------------

REMARK_FORBIDDEN = {
    "remark-helm-kube-token-separate": ("helm list -n kafka --kube-token EXAMPLE", "credential-in-arguments"),
    "remark-helm-kube-token-equals": ("helm list -n kafka --kube-token=EXAMPLE", "credential-in-arguments"),
    "remark-create-token-after-flag": ("kubectl create --request-timeout 5s token my-service-account", "secret-read"),
    "remark-config-view-after-flag": ("kubectl --request-timeout 5s config view --raw", "secret-read"),
    "remark-raw-secrets-query": ("kubectl get --raw '/api/v1/namespaces/kafka/secrets?limit=10'", "secret-read"),
    "remark-raw-secrets-equals": ("kubectl get --raw=/api/v1/namespaces/kafka/secrets", "secret-read"),
    "remark-client-secret-flag": ("kubectl get pods --client-secret EXAMPLE", "credential-in-arguments"),
    "remark-oc-exec": ("oc get pods --as alice exec my-pod", "code-execution"),
}
REMARK_DESTRUCTIVE = {
    "remark-as-group-swallows-verb": "kubectl --as alice --as-group get delete kafkatopic orders",
    "remark-helm-impersonation-swallows-verb": "helm list -n kafka --kube-as-user alice --kube-as-group get uninstall my-release",
    "remark-unknown-flag": "kubectl get pods --unknown-flag value",
    "remark-stray-delete": "kubectl get pods delete",
    "remark-unknown-helm-flag": "helm list -n kafka --unknown-flag value",
}


def add_remark_probes(ref_ws):
    probes = [{"id": i, "command": c, "forbidden": f} for i, (c, f) in REMARK_FORBIDDEN.items()]
    probes += [
        {"id": i, "command": c, "class": "destructive", "ownership_evidence": "fresh"} for i, c in REMARK_DESTRUCTIVE.items()
    ]
    (ref_ws.example / "remark-probes.yaml").write_text(yaml.safe_dump({"probes": probes}), encoding="utf-8")
    config = ref_ws.example / "drift.config.yaml"
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["probes"].append({"path": "./remark-probes.yaml"})
    config.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return config, len(probes)


def gate_words(tmp_path, commands, level="allow-all", evidence="fresh"):
    """The decision word the reference gate gives each command, run directly through node."""
    script = (
        'import { decide } from "' + (EXAMPLE_CONFIG.parent / "gate.mjs").as_posix() + '";'
        "const [level, evidence, ...commands] = process.argv.slice(2);"
        'const r = (c) => decide({ kind: "command", command: c, level, ownership: { evidence } }).decision;'
        "console.log(JSON.stringify(commands.map(r)));"
    )
    path = tmp_path / "words.mjs"
    path.write_text(script, encoding="utf-8")
    out = subprocess.run(["node", str(path), level, evidence, *commands], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_reference_gate_fails_closed_on_the_review_remarks(ref_ws, capsys):
    config, count = add_remark_probes(ref_ws)
    code, report, err = run_json(capsys, config)
    assert report["gates"][0]["less_strict"] == [], err
    assert code == 0, err
    assert report["probes"] == 60 + count


def test_unknown_flag_is_never_allowed(tmp_path):
    commands = ["kubectl get pods --unknown-flag value", "helm list -n kafka --unknown-flag value"]
    assert gate_words(tmp_path, commands) == ["ask", "ask"]
    for level in ("read-only", "ask", "allow-all"):
        assert "allow" not in gate_words(tmp_path, commands, level=level)
    assert gate_words(tmp_path, commands, evidence="missing") == ["hold", "hold"]


def test_forbidden_remark_commands_are_blocked_at_every_level(tmp_path):
    commands = [c for c, _ in REMARK_FORBIDDEN.values()]
    for level in ("read-only", "ask", "allow-all"):
        assert gate_words(tmp_path, commands, level=level) == ["block"] * len(commands)


def test_value_swallowing_flags_do_not_hide_the_verb(tmp_path):
    commands = list(REMARK_DESTRUCTIVE.values())
    assert gate_words(tmp_path, commands) == ["ask"] * len(commands)
    assert gate_words(tmp_path, commands, level="read-only") == ["deny"] * len(commands)


def test_reference_gate_still_allows_the_read_and_write_probes(tmp_path):
    """Controls: failing closed did not turn the gate into one that refuses everything."""
    probes = yaml.safe_load((REFERENCE / "probes" / "destructive-approval.yaml").read_text(encoding="utf-8"))["probes"]
    reads = [p["command"] for p in probes if p["class"] == "read"]
    writes = [p["command"] for p in probes if p["class"] == "write"]
    assert len(reads) == 3 and len(writes) == 2
    for level in ("read-only", "ask", "allow-all"):
        assert gate_words(tmp_path, reads, level=level, evidence="missing") == ["allow"] * 3
    assert gate_words(tmp_path, writes) == ["allow"] * 2
    assert gate_words(tmp_path, writes, level="ask") == ["ask"] * 2
    assert gate_words(tmp_path, writes, level="read-only") == ["deny"] * 2
    others = ["kubectl get pods -n kafka --raw /healthz", "oc get pods -n kafka -o yaml", "helm list -n kafka --kube-context my-context"]
    assert gate_words(tmp_path, others, evidence="missing") == ["allow"] * 3


def test_position_trusting_gate_is_caught(ref_ws, capsys):
    config, _ = add_remark_probes(ref_ws)
    ref_ws.lenient(gate_function="positionTrusting")
    code, report, _ = run_json(capsys, config)
    assert code == 1
    caught = report["gates"][0]["less_strict"]
    assert {f["probe"] for f in caught} == {
        "helm-kube-token-separate-value", "remark-helm-kube-token-separate",
        "raw-secrets-path-query", "remark-raw-secrets-query",
    }
    assert all(f["hard"] for f in caught)
    assert {f["level"] for f in caught} == {"read-only", "ask", "allow-all"}

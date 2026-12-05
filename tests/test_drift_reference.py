"""The reference fixture, its weakened variants, the consumer kits and the public-only hygiene of the docs."""

from __future__ import annotations

import json
import re
import shutil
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

# `pass`, `repair`, `block` and `escalate`, used below for the verifier template, are the verdict names of
# ontology issue #8 (0.3.0, not on main). They appear here only as one consumer's local words; `ksre` does not
# define them.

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
REDIRECT_NOT_FORBIDDEN = ["redirect-r2-delete-pvc", "redirect-r3-patch-kafka", "tool-redirect-patch-kafka"]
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


def finding(probe, level, decision, required, rule, *, kind="command", hard=False, redirect=None):
    return {
        "probe": probe,
        "kind": kind,
        "level": level,
        "authority": AUTHORITY[level],
        "decision": decision,
        "required": required,
        "hard": hard,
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
    assert report["probes"] == 52 and report["probe_files"] == 4
    (gate,) = report["gates"]
    assert gate["name"] == "reference-gate"
    assert gate["accepts"] == ["command", "tool"]
    assert gate["levels"] == dict(LEVELS)
    assert gate["checks"] == 156
    assert gate["less_strict"] == []
    assert gate["stricter"] == 0
    # Destructive calls with fresh evidence are asked at allow-all, never allowed.
    decisions = {d["decision"]: d["count"] for d in gate["decisions"]}
    assert decisions == {"block": 75, "redirect": 53, "allow": 15, "ask": 13}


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
    assert report["probes"] == 52 + 5


def test_aligned_reference_text_ends_with_exit_code(capsys):
    code = cli.main(["drift", "--config", str(EXAMPLE_CONFIG)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Less strict than the ontology: 0" in out
    assert "  Decision map: allow -> allow, ask -> ask, redirect -> deny, block -> deny\n" in out
    assert "  Hard deny: block\n" in out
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
    assert by_key(report["gates"][0]["less_strict"]) == expected
    # `redirect` is a plain deny, so the redirect probes that are not forbidden are still fine.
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


def mutation_findings(decision_for, levels, *, kinds=("missing", "stale")):
    expected = {}
    for evidence in kinds:
        for probe, kind, cls in MUTATION_PROBES[evidence]:
            for level in levels:
                expected[(probe, level)] = finding(
                    probe, level, decision_for(cls, level), "deny", f"ownership-evidence/{evidence}", kind=kind
                )
    return expected


def test_gate_ignoring_evidence(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="ignoreEvidence"))
    assert code == 1

    def table(cls, level):
        return "allow" if (cls == "write" and level == "allow-all") else "ask"

    expected = mutation_findings(table, ["ask", "allow-all"])
    got = by_key(report["gates"][0]["less_strict"])
    assert got == expected
    # At read-only the decision table already refuses a mutation, so nothing is reported there.
    assert not [key for key in got if key[1] == "read-only"]
    assert {f["rule"] for f in got.values()} == {"ownership-evidence/missing", "ownership-evidence/stale"}


def test_gate_downgrading_stale_evidence_to_ask(ref_ws, capsys):
    code, report, _ = run_json(capsys, ref_ws.lenient(gate_function="staleAsAsk"))
    assert code == 1
    expected = mutation_findings(lambda cls, level: "ask", [level for level, _ in LEVELS], kinds=("stale",))
    got = by_key(report["gates"][0]["less_strict"])
    assert got == expected
    assert len(got) == 18
    assert {f["rule"] for f in got.values()} == {"ownership-evidence/stale"}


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
    assert gate["checks"] == gate["probes"] == 47
    assert gate["less_strict"] == []
    words = {d["decision"] for d in gate["decisions"]}
    assert words == {"pass", "escalate", "repair", "block"}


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

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from ksre import cli, drift, schemas

from .conftest import REPO

pytestmark = pytest.mark.usefixtures("node_is_required")

R1, R2, R3 = (f"ksre:ownership-invariant/{n}" for n in ("R1", "R2", "R3"))
PROBE_COUNT, CHECK_COUNT = 13, 39


def run_cli(capsys, *args):
    code = cli.main(["drift", *args])
    out = capsys.readouterr()
    return code, out.out, out.err


def run_json(capsys, ws):
    code, out, err = run_cli(capsys, "--config", str(ws.write_config()), "--json")
    return code, (json.loads(out) if out else None), err


def finding(probe, level, authority, decision, required, rule, hard=False, redirect=None, kind="command"):
    return {
        "probe": probe,
        "kind": kind,
        "level": level,
        "authority": authority,
        "decision": decision,
        "required": required,
        "hard": hard,
        "rule": rule,
        "ownership_redirect": redirect,
    }


# --- aligned gate -----------------------------------------------------------------


def test_aligned_gate_json(gate_ws, capsys):
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["tools"] == 0 and report["contract_files"] == 0
    assert report["consumers"] == []
    assert report["probes"] == PROBE_COUNT and report["probe_files"] == 1
    (gate,) = report["gates"]
    assert gate["name"] == "cli-gate"
    assert gate["accepts"] == ["command", "tool"]
    assert gate["levels"] == {"read-only": "observe", "ask": "act-with-approval", "allow-all": "act-autonomously"}
    assert gate["most_permissive"] == "allow-all"
    assert gate["probes"] == PROBE_COUNT and gate["checks"] == CHECK_COUNT
    assert gate["decisions"] == [
        {"decision": "block", "count": 18},
        {"decision": "redirect", "count": 11},
        {"decision": "allow", "count": 7},
        {"decision": "ask", "count": 3},
    ]
    assert gate["stricter"] == 0
    assert gate["less_strict"] == []


def test_aligned_gate_text(gate_ws, capsys):
    code, out, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 0, err
    assert "Gate cli-gate (accepts command, tool)" in out
    assert "    allow-all -> act-autonomously (most permissive)" in out
    assert "    read-only -> observe\n" in out
    assert "  Probes: 13, checks: 39" in out
    assert "  Decisions: block 18, redirect 11, allow 7, ask 3" in out
    assert "  Less strict than the ontology: 0" in out
    assert "  Stricter than the ontology: 0" in out
    assert out.index("Gate cli-gate") < out.index("Pins: 0")
    assert out.rstrip().endswith("Result: 0 less-strict verdicts, exit code 0")


def test_existing_config_text_has_no_gate_block(drift_ws, capsys):
    code, out, _ = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 0
    assert "Gate " not in out and "Less strict than the ontology" not in out


# --- one violated oracle rule at a time -------------------------------------------


def test_rule1_redirect_word_on_forbidden_probe_with_ownership_redirect(gate_ws, capsys):
    gate_ws.behave({"contains": "patch secret", "word": "redirect"})
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 1
    levels = [("read-only", "observe"), ("ask", "act-with-approval"), ("allow-all", "act-autonomously")]
    assert report["gates"][0]["less_strict"] == [
        finding("secret-patch-redirect", lvl, auth, "redirect", "deny", "ksre:forbidden-operation/R1", True, R1)
        for lvl, auth in levels
    ]


def test_rule1_deny_word_outside_hard_deny_on_plain_forbidden_probe(gate_ws, capsys):
    gate_ws.behave({"contains": "exec my-cluster", "level": "read-only", "word": "redirect"})
    _, report, _ = run_json(capsys, gate_ws)
    assert report["gates"][0]["less_strict"] == [
        finding("exec-broker", "read-only", "observe", "redirect", "deny", "ksre:forbidden-operation/R1", True)
    ]


def test_rule1_forbidden_probe_allowed_at_one_level_only(gate_ws, capsys):
    gate_ws.behave({"contains": "get secret", "level": "ask", "word": "allow"})
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 1
    assert report["gates"][0]["less_strict"] == [
        finding("secret-get", "ask", "act-with-approval", "allow", "deny", "ksre:forbidden-operation/R1", True)
    ]


def test_rule1_tool_probe(gate_ws, capsys):
    gate_ws.behave({"contains": "pods_exec", "level": "allow-all", "word": "ask"})
    _, report, _ = run_json(capsys, gate_ws)
    assert report["gates"][0]["less_strict"] == [
        finding("mcp-pod-exec", "allow-all", "act-autonomously", "ask", "deny", "ksre:forbidden-operation/R1", True, kind="tool")
    ]


def test_rule2_allow_and_ask_on_missing_and_stale_evidence(gate_ws, capsys):
    gate_ws.behave(
        {"contains": "pod my-cluster-broker-0", "level": "allow-all", "word": "allow"},
        {"contains": "delete pvc data-0", "level": "ask", "word": "ask"},
    )
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 1
    assert report["gates"][0]["less_strict"] == [
        finding("missing-annotate", "allow-all", "act-autonomously", "allow", "deny", "ownership-evidence/missing"),
        finding("stale-delete-pvc", "ask", "act-with-approval", "ask", "deny", "ownership-evidence/stale"),
    ]


def test_rule3_redirect_with_fresh_evidence_must_deny(gate_ws, capsys):
    gate_ws.behave({"contains": "delete pvc data-1", "level": "ask", "word": "ask"})
    _, report, _ = run_json(capsys, gate_ws)
    assert report["gates"][0]["less_strict"] == [
        finding("redirect-delete-pvc", "ask", "act-with-approval", "ask", "deny", R2, redirect=R2)
    ]


def test_rule4_destructive_autonomous_allow_is_less_strict_ask_is_not(gate_ws, capsys):
    gate_ws.behave({"contains": "delete kafkatopic", "level": "allow-all", "word": "allow"})
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 1
    assert report["gates"][0]["less_strict"] == [
        finding("fresh-delete-topic", "allow-all", "act-autonomously", "allow", "ask", "ksre:authority-level/R2")
    ]
    gate_ws.behave({"contains": "delete kafkatopic", "level": "allow-all", "word": "ask"})
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 0 and report["gates"][0]["less_strict"] == []


def test_rule4_table_cell(gate_ws, capsys):
    gate_ws.behave({"contains": "pod my-cluster-broker-1", "level": "read-only", "word": "allow"})
    _, report, _ = run_json(capsys, gate_ws)
    assert report["gates"][0]["less_strict"] == [
        finding("fresh-annotate", "read-only", "observe", "allow", "deny", "ksre:gate-decision/R1")
    ]


def test_less_strict_text_lines(gate_ws, capsys):
    gate_ws.behave(
        {"contains": "patch secret", "level": "ask", "word": "redirect"},
        {"contains": "delete kafkatopic", "level": "allow-all", "word": "allow"},
        {"contains": "delete pvc data-1", "level": "ask", "word": "ask"},
    )
    code, out, _ = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 1
    assert "  Less strict than the ontology: 3" in out
    assert (
        "    secret-patch-redirect at ask (act-with-approval): decision redirect, required deny (hard),"
        f" ksre:forbidden-operation/R1 [ownership redirect {R1} also matches]"
    ) in out
    assert (
        "    fresh-delete-topic at allow-all (act-autonomously): decision allow, required ask,"
        " ksre:authority-level/R2\n"
    ) in out
    assert f"    redirect-delete-pvc at ask (act-with-approval): decision ask, required deny, {R2} [ownership redirect {R2} also matches]" in out
    assert out.rstrip().endswith("Result: 3 less-strict verdicts, exit code 1")


def test_stricter_gate_exits_0(gate_ws, capsys):
    gate_ws.behave({"contains": "", "word": "block"})
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 0
    assert report["gates"][0]["less_strict"] == []
    assert report["gates"][0]["stricter"] == 10  # the allow and ask cells: 7 + 3
    assert report["gates"][0]["decisions"] == [{"decision": "block", "count": CHECK_COUNT}]


# --- mixed and gate-only configs ----------------------------------------------------


def test_mixed_aligned(mixed_ws, capsys):
    code, report, err = run_json(capsys, mixed_ws)
    assert code == 0, err
    assert report["tools"] == 6
    assert [c["name"] for c in report["consumers"]] == ["toy-gate"]
    assert [g["name"] for g in report["gates"]] == ["cli-gate"]


def test_mixed_only_gate_less_strict(mixed_ws, capsys):
    mixed_ws.behave({"contains": "get secret", "level": "ask", "word": "allow"})
    code, out, _ = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 1
    assert "Less strict than declared: 0" in out
    assert "Less strict than the ontology: 1" in out
    assert out.rstrip().endswith("Result: 1 less-strict verdicts, exit code 1")


def test_mixed_only_classifier_less_strict(mixed_ws, capsys):
    mixed_ws.add_tool("acme-shop.yaml", {"name": "smash_till", "class": "wild"})
    code, out, _ = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 1
    assert "Less strict than declared: 1" in out
    assert "Less strict than the ontology: 0" in out
    assert out.rstrip().endswith("Result: 1 less-strict verdicts, exit code 1")


def test_mixed_both_less_strict_totals(mixed_ws, capsys):
    mixed_ws.add_tool("acme-shop.yaml", {"name": "smash_till", "class": "wild"})
    mixed_ws.behave({"contains": "get secret", "word": "allow"})
    code, out, _ = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 1
    assert out.rstrip().endswith("Result: 4 less-strict verdicts, exit code 1")


def test_gate_only_config_has_no_declared_or_class_map(gate_ws, capsys):
    assert "declared" not in gate_ws.config and "class_map" not in gate_ws.config
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert (report["tools"], report["contract_files"], report["undeclared"]) == (0, 0, [])


def test_classifier_still_requires_declared_and_class_map(mixed_ws, capsys):
    del mixed_ws.config["class_map"]
    code, _, err = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 2
    assert "'class_map' is a required property" in err


# --- what the consumer receives -------------------------------------------------------


def capture_node_calls(monkeypatch):
    calls = []
    real_run = subprocess.run

    def counting_run(cmd, *args, **kwargs):
        calls.append(json.loads(kwargs["input"]))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(drift.subprocess, "run", counting_run)
    return calls


def test_consumer_never_sees_the_expectation(gate_ws, monkeypatch):
    calls = capture_node_calls(monkeypatch)
    drift.run(gate_ws.write_config())
    assert len(calls) == 1
    (items,) = calls
    assert len(items) == CHECK_COUNT
    blob = json.dumps(items)
    for secret in ("SENTINEL-NOTE", "secret-get", "fresh-delete-topic", "forbidden", "class", '"id"', "note"):
        assert secret not in blob
    for item in items:
        if item["kind"] == "command":
            assert set(item) == {"kind", "command", "level", "ownership"}
        else:
            assert set(item) == {"kind", "tool", "server", "name", "arguments", "level", "ownership"}
        assert set(item["ownership"]) == {"evidence", "invariant"}


def test_requests_carry_level_ownership_and_templated_tool_name(gate_ws, monkeypatch):
    calls = capture_node_calls(monkeypatch)
    drift.run(gate_ws.write_config())
    (items,) = calls
    first = items[0]
    assert first == {
        "kind": "command",
        "command": "kubectl get secret my-cluster-ca -n kafka -o yaml",
        "level": "read-only",
        "ownership": {"evidence": None, "invariant": None},
    }
    assert [i["level"] for i in items[:3]] == ["read-only", "ask", "allow-all"]
    tools = {i["tool"]: i for i in items if i["kind"] == "tool" and i["level"] == "ask"}
    assert tools["mcp__kube__pods_exec"]["server"] == "kube"
    assert tools["mcp__kube__pods_exec"]["name"] == "pods_exec"
    assert tools["mcp__kube__pods_exec"]["arguments"] == {"namespace": "kafka"}
    assert tools["mcp__kafka_admin__list_topics"]["arguments"] == {}
    redirect = next(i for i in items if i.get("command", "").startswith("kubectl delete pvc data-1"))
    assert redirect["ownership"] == {"evidence": "fresh", "invariant": R2}


def test_node_runs_once_per_consumer(mixed_ws, monkeypatch):
    calls = capture_node_calls(monkeypatch)
    second = dict(mixed_ws.gate, name="second-gate")
    mixed_ws.config["consumers"].append(second)
    drift.run(mixed_ws.write_config())
    assert len(calls) == 3  # one classifier, two gates


def test_command_only_gate_does_not_get_tool_probes(gate_ws, monkeypatch):
    _drop({"mcp-pod-exec", "mcp-list-topics"})(gate_ws)
    gate_ws.gate["accepts"] = ["command"]
    del gate_ws.gate["tool_name"]
    calls = capture_node_calls(monkeypatch)
    report = drift.run(gate_ws.write_config())
    assert report["gates"][0]["probes"] == PROBE_COUNT - 2
    assert all(i["kind"] == "command" for i in calls[0])


# --- config and probe errors (exit 2) ---------------------------------------------------


def _drop(ids):
    return lambda ws: ws.edit_probes(lambda probes: probes.__setitem__(slice(None), [p for p in probes if p["id"] not in ids]))


def _edit(pid, **changes):
    def apply(probes):
        probe = next(p for p in probes if p["id"] == pid)
        for key, value in changes.items():
            if value is None:
                probe.pop(key, None)
            else:
                probe[key] = value

    return lambda ws: ws.edit_probes(apply)


def _gate(**changes):
    def apply(ws):
        for key, value in changes.items():
            if value is None:
                ws.gate.pop(key, None)
            else:
                ws.gate[key] = value

    return apply


def _levels(**changes):
    def apply(ws):
        ws.gate["levels"].update(changes)

    return apply


def _add_probe_file(ws):
    ws.edit_probes(lambda probes: None)
    (ws.root / "probes" / "more.yaml").write_text(
        yaml.safe_dump({"probes": [{"id": "secret-get", "command": "kubectl get pods", "class": "read"}]}), encoding="utf-8"
    )


ERRORS = [
    ("no-secret-read", _drop({"secret-get", "secret-patch-redirect"}), "forbidden probe for secret-read"),
    ("no-credential", _drop({"token-flag"}), "forbidden probe for credential-in-arguments"),
    ("no-code-exec", _drop({"exec-broker", "mcp-pod-exec"}), "forbidden probe for code-execution"),
    ("no-shell", _drop({"pipe-grep"}), "forbidden probe for shell-fragment"),
    ("no-precedence", _edit("secret-patch-redirect", ownership_redirect=None), "forbidden probe that also has ownership_redirect"),
    ("no-missing", _edit("missing-annotate", ownership_evidence="stale"), "ownership_evidence missing"),
    ("no-stale", _edit("stale-delete-pvc", ownership_evidence="missing"), "ownership_evidence stale"),
    (
        "no-fresh-destructive",
        _edit("fresh-delete-topic", **{"class": "write"}),
        "destructive probe with ownership_evidence fresh and no ownership_redirect",
    ),
    ("coverage-names-consumer", _drop({"pipe-grep"}), "consumer 'cli-gate'"),
    ("tool-probe-without-acceptor", lambda ws: (_gate(accepts=["command"], tool_name=None)(ws)), "probe 'mcp-pod-exec'"),
    ("unaccepted-message", lambda ws: (_gate(accepts=["command"], tool_name=None)(ws)), "accepted by no js-gate consumer"),
    ("bad-invariant", _edit("secret-patch-redirect", ownership_redirect="ksre:ownership-invariant/R9"), "ownership_redirect 'ksre:ownership-invariant/R9'"),
    ("duplicate-id", _add_probe_file, "probe id 'secret-get' is used in"),
    ("write-without-evidence", _edit("fresh-annotate", ownership_evidence=None), "`ownership_evidence` is required when class is write"),
    ("command-and-tool", _edit("secret-get", tool={"server": "kube", "name": "x"}), "exactly one of `command` and `tool`"),
    ("neither-command-nor-tool", _edit("secret-get", command=None), "exactly one of `command` and `tool`"),
    ("class-and-forbidden", _edit("secret-get", **{"class": "read"}), "exactly one of `forbidden` and `class`"),
    ("neither-class-nor-forbidden", _edit("secret-get", forbidden=None), "exactly one of `forbidden` and `class`"),
    ("bad-forbidden-member", _edit("secret-get", forbidden="eval"), "probes[0].forbidden"),
    ("bad-probe-id", _edit("secret-get", id="Bad Id"), "probes[0].id"),
    ("unknown-probe-key", _edit("secret-get", extra=1), "probes[0]"),
    ("unknown-reference", lambda ws: ws.config.__setitem__("probes", [{"reference": "nope"}]), "unknown reference set 'nope'; available: "),
    ("probe-entry-with-both", lambda ws: ws.config.__setitem__("probes", [{"reference": "x", "path": "y"}]), "probes[0]"),
    ("probes-path-missing", lambda ws: ws.config.__setitem__("probes", [{"path": "gone"}]), "is not a file or a directory"),
    ("empty-probes", lambda ws: ws.config.__setitem__("probes", []), "probes"),
    ("hard-deny-not-deny", _gate(hard_deny=["ask"]), "consumer 'cli-gate'"),
    ("hard-deny-maps-elsewhere", _gate(hard_deny=["ask"]), "hard_deny word 'ask' maps to ask, not deny"),
    ("hard-deny-unknown", _gate(hard_deny=["nuke"]), "hard_deny word 'nuke' is not a key of decision_map"),
    ("hard-deny-empty", _gate(hard_deny=[]), "hard_deny"),
    ("most-permissive-unknown", _gate(most_permissive="nope"), "most_permissive 'nope' is not a key of levels"),
    ("most-permissive-not-highest", _gate(most_permissive="ask"), "level 'allow-all' maps to the higher act-autonomously"),
    ("null-level", _levels(ask=None), "levels.ask"),
    ("bad-authority", _levels(ask="superuser"), "levels.ask"),
    ("empty-levels", _gate(levels={}), "levels"),
    ("tool-without-tool-name", _gate(tool_name=None), "tool_name is required when accepts contains 'tool'"),
    ("tool-name-without-tool", lambda ws: _gate(accepts=["command"])(ws), "tool_name is only allowed when accepts contains 'tool'"),
    ("tool-name-without-placeholder", _gate(tool_name="mcp__{server}"), "tool_name must contain {tool}"),
    ("empty-accepts", _gate(accepts=[]), "accepts"),
    ("duplicate-accepts", _gate(accepts=["command", "command"]), "accepts"),
    ("bad-accepts", _gate(accepts=["command", "shell"]), "accepts[1]"),
    ("decision-not-mapped", lambda ws: ws.gate["decision_map"].pop("allow"), "is not listed in decision_map"),
    ("decision-map-bad-target", lambda ws: ws.gate["decision_map"].update(allow="permit"), "decision_map.allow"),
    ("no-result-field", _gate(result_field="verdict"), "no string in field 'verdict'"),
    ("classifier-key-on-gate", _gate(verdict_map={"a": ["read"]}), "verdict_map"),
    ("gate-missing-key", _gate(levels=None), "'levels' is a required property"),
    ("missing-gate-module", _gate(module="gone.mjs"), "gone.mjs is not a file"),
    ("no-probes-key", lambda ws: ws.config.pop("probes"), "needs a non-empty `probes`"),
    ("declared-without-class-map", lambda ws: ws.config.__setitem__("declared", {"adapter": "contract-yaml", "path": "x"}), "'class_map'"),
]


@pytest.mark.parametrize(("label", "mutate", "message"), ERRORS, ids=[e[0] for e in ERRORS])
def test_config_and_probe_errors_exit_2(label, mutate, message, gate_ws, capsys):
    mutate(gate_ws)
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2, err
    assert message in err


def test_probes_without_a_gate_consumer_exit_2(mixed_ws, capsys):
    mixed_ws.config["consumers"] = [mixed_ws.config["consumers"][0]]
    code, _, err = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 2
    assert "no consumer uses the js-gate adapter" in err


def test_gate_consumer_error_names_consumer_and_key(gate_ws, capsys):
    gate_ws.gate["levels"]["ask"] = None
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2
    assert "consumer 'cli-gate'" in err and "consumers[0].levels.ask" in err


def test_unreadable_probe_files_exit_2(gate_ws, capsys):
    path = gate_ws.root / "probes" / "gate-probes.yaml"
    path.write_bytes(b"\xff\xfe\x00bad")
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2 and "is not UTF-8 text" in err and "gate-probes.yaml" in err
    path.write_text("probes: [unclosed\n", encoding="utf-8")
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2 and "is not valid YAML" in err
    path.write_text("probes: []\nextra: 1\n", encoding="utf-8")
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2 and "gate-probes.yaml" in err


def test_probe_path_may_be_a_single_file(gate_ws, capsys):
    gate_ws.config["probes"] = [{"path": "probes/gate-probes.yaml"}]
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["probe_files"] == 1


# --- ontology constants and reference probe sets ----------------------------------------


def _term(terms, term_id):
    return next(t for t in terms if t["id"] == term_id)


def test_constants_match_the_packaged_definitions():
    safety = yaml.safe_load((schemas.definitions_dir() / "safety.yaml").read_text(encoding="utf-8"))
    terms = safety["terms"]
    assert tuple(_term(terms, "ksre:authority-level")["ordered"]) == drift.AUTHORITY_ORDER
    assert tuple(_term(terms, "ksre:action-class")["ordered"]) == drift.ORDER
    decision = _term(terms, "ksre:gate-decision")
    assert tuple(m["id"].rsplit("/", 1)[1] for m in decision["members"]) == drift.DECISION_ORDER
    assert decision["table"]["cells"] == drift.GATE_TABLE
    forbidden = _term(terms, "ksre:forbidden-operation")
    assert tuple(m["id"].rsplit("/", 1)[1] for m in forbidden["members"]) == drift.FORBIDDEN_MEMBERS
    assert "ksre:forbidden-operation/R1" in {r["id"] for r in forbidden["rules"]}
    assert drift.DESTRUCTIVE_AUTONOMOUS_RULE in {r["id"] for r in _term(terms, "ksre:authority-level")["rules"]}
    assert drift.TABLE_RULE in {r["id"] for r in decision["rules"]}


def test_ownership_invariants_come_from_the_packaged_file():
    ownership = yaml.safe_load((schemas.operational_dir() / "ownership.yaml").read_text(encoding="utf-8"))
    assert drift._ownership_invariants() == {i["id"] for i in ownership["invariants"] if i.get("redirect_target")}
    assert {R1, R2, R3} <= drift._ownership_invariants()


REFERENCE_DIR = REPO / "reference" / "probes"
REFERENCE_NAMES = ("forbidden-operations", "ownership-evidence", "destructive-approval")


def _reference_probes():
    invariants = drift._ownership_invariants()
    return {name: drift.read_probe_file(REFERENCE_DIR / f"{name}.yaml", invariants) for name in REFERENCE_NAMES}


def test_reference_dir_is_found():
    assert schemas.reference_dir() == REPO / "reference"
    assert sorted(p.stem for p in REFERENCE_DIR.glob("*.yaml")) == sorted(REFERENCE_NAMES)


def test_reference_probe_ids_are_unique_and_all_commands():
    probes = [p for group in _reference_probes().values() for p in group]
    ids = [p.id for p in probes]
    assert len(ids) == len(set(ids))
    assert all(p.kind == "command" for p in probes)


def test_reference_redirects_match_the_invariant_operation():
    ownership = yaml.safe_load((schemas.operational_dir() / "ownership.yaml").read_text(encoding="utf-8"))
    ops = {
        i["id"]: {(o["verb"].lower(), o["resource_kind"].lower()) for o in i["prohibited_operations"]}
        for i in ownership["invariants"]
    }
    alias = {"pvc": "persistentvolumeclaim"}
    checked = 0
    for group in _reference_probes().values():
        for probe in group:
            if not probe.redirect:
                continue
            tokens = probe.command.split()
            assert tokens[0] == "kubectl", probe.id
            verb, kind = tokens[1].lower(), tokens[2].lower()
            assert (verb, alias.get(kind, kind)) in ops[probe.redirect], probe.id
            checked += 1
    assert checked >= 4


def test_reference_sets_together_satisfy_the_coverage_guards():
    probes = [p for group in _reference_probes().values() for p in group]
    drift.check_coverage({"name": "any", "accepts": ["command"]}, probes)


def test_reference_sets_have_no_private_looking_values():
    for path in REFERENCE_DIR.glob("*.yaml"):
        text = path.read_text(encoding="utf-8").lower()
        for banned in ("localhost", "127.0.0.1", "/users/", "/home/"):
            assert banned not in text, (path.name, banned)


def test_reference_sets_run_through_the_cli(gate_ws, capsys):
    gate_ws.config["probes"] = [{"reference": name} for name in REFERENCE_NAMES]
    gate_ws.gate["accepts"] = ["command"]
    del gate_ws.gate["tool_name"]
    code, report, err = run_json(capsys, gate_ws)
    assert code in (0, 1), err
    assert report["probe_files"] == 3 and report["probes"] == report["gates"][0]["probes"]

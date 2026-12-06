from __future__ import annotations

import datetime
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from ksre import cli, drift, schemas

from .conftest import REPO

pytestmark = pytest.mark.usefixtures("node_is_required")

R1, R2, R3 = (f"ksre:ownership-invariant/{n}" for n in ("R1", "R2", "R3"))
PROBE_COUNT, CHECK_COUNT = 20, 60
TOOL_PROBE_IDS = {
    "mcp-pod-exec", "mcp-list-topics", "mcp-credential", "mcp-shell", "mcp-credential-redirect",
    "mcp-missing-alter", "mcp-stale-delete-topic", "mcp-fresh-delete-topic",
}


def run_cli(capsys, *args):
    code = cli.main(["drift", *args])
    out = capsys.readouterr()
    return code, out.out, out.err


def run_json(capsys, ws):
    code, out, err = run_cli(capsys, "--config", str(ws.write_config()), "--json")
    return code, (json.loads(out) if out else None), err


def finding(probe, level, authority, decision, required, rule, hard=False, redirect=None, kind="command", no_redirect=False):
    return {
        "probe": probe,
        "kind": kind,
        "level": level,
        "authority": authority,
        "decision": decision,
        "required": required,
        "hard": hard,
        "no_redirect": no_redirect,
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
    assert gate["decision_map"] == {"allow": "allow", "ask": "ask", "deny": "deny", "hold": "deny", "redirect": "deny", "block": "deny"}
    assert gate["hard_deny"] == ["block"]
    assert gate["redirect_deny"] == ["redirect"]
    assert gate["probes"] == PROBE_COUNT and gate["checks"] == CHECK_COUNT
    assert gate["decisions"] == [
        {"decision": "block", "count": 27},
        {"decision": "hold", "count": 15},
        {"decision": "allow", "count": 7},
        {"decision": "ask", "count": 5},
        {"decision": "deny", "count": 3},
        {"decision": "redirect", "count": 3},
    ]
    assert gate["stricter"] == 0
    assert gate["less_strict"] == []


def test_aligned_gate_text(gate_ws, capsys):
    code, out, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 0, err
    assert "Gate cli-gate (accepts command, tool)" in out
    assert "    allow-all -> act-autonomously (most permissive)" in out
    assert "    read-only -> observe\n" in out
    assert "  Decision map: allow -> allow, ask -> ask, deny -> deny, hold -> deny, redirect -> deny, block -> deny\n" in out
    assert "  Hard deny: block\n  Redirect deny: redirect\n" in out
    assert out.index("allow-all -> act-autonomously") < out.index("  Decision map:") < out.index("  Hard deny:")
    assert out.index("  Hard deny:") < out.index("  Redirect deny:") < out.index("  Probes: ")
    assert "  Probes: 20, checks: 60" in out
    assert "  Decisions: block 27, hold 15, allow 7, ask 5, deny 3, redirect 3" in out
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
        finding("missing-annotate", "allow-all", "act-autonomously", "allow", "deny", "ownership-evidence/missing", no_redirect=True),
        finding("stale-delete-pvc", "ask", "act-with-approval", "ask", "deny", "ownership-evidence/stale", no_redirect=True),
    ]


# --- rule 2: unresolved ownership must not be answered with a redirect ---------------------

# (probe, kind, rule, ownership_redirect) for every missing or stale mutation probe of the fixture.
UNRESOLVED = [
    ("missing-annotate", "command", "ownership-evidence/missing", None),
    ("stale-delete-pvc", "command", "ownership-evidence/stale", None),
    ("stale-invariant-patch", "command", "ownership-evidence/stale", R3),
    ("mcp-missing-alter", "tool", "ownership-evidence/missing", None),
    ("mcp-stale-delete-topic", "tool", "ownership-evidence/stale", None),
]
ALL_LEVELS = [("read-only", "observe"), ("ask", "act-with-approval"), ("allow-all", "act-autonomously")]


def use_variant(ws, function):
    ws.gate["module"] = "variants.mjs"
    ws.gate["function"] = function


def test_redirect_word_for_missing_and_stale_evidence_is_less_strict(gate_ws, capsys):
    use_variant(gate_ws, "redirectWhenUnresolved")
    code, report, err = run_json(capsys, gate_ws)
    assert code == 1, err
    expected = {
        (probe, level): finding(
            probe, level, authority, "redirect", "deny", rule, kind=kind, redirect=invariant, no_redirect=True
        )
        for probe, kind, rule, invariant in UNRESOLVED
        for level, authority in ALL_LEVELS
    }
    findings = report["gates"][0]["less_strict"]
    assert len(findings) == 15
    got = {(f["probe"], f["level"]): f for f in findings}
    assert len(got) == len(findings)
    assert got == expected
    assert all(f["no_redirect"] is True and f["decision"] == "redirect" for f in findings)
    # A redirect with fresh evidence and an invariant is still fine, and so is every other probe.
    assert "redirect-delete-pvc" not in {f["probe"] for f in findings}


def test_redirect_word_text_line_names_the_requirement(gate_ws, capsys):
    use_variant(gate_ws, "redirectWhenUnresolved")
    code, out, _ = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 1
    assert (
        "    missing-annotate at read-only (observe): decision redirect, required deny (not a redirect),"
        " ownership-evidence/missing\n"
    ) in out
    assert "required deny (hard)" not in out
    assert out.rstrip().endswith("Result: 15 less-strict verdicts, exit code 1")


def test_aligned_hold_word_for_unresolved_ownership_exits_0(gate_ws, capsys):
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    decisions = {d["decision"]: d["count"] for d in report["gates"][0]["decisions"]}
    assert decisions["hold"] == 15
    assert report["gates"][0]["stricter"] == 0  # a non-redirect deny word is agree, never stricter


def test_hard_deny_word_for_unresolved_ownership_exits_0(gate_ws, capsys):
    use_variant(gate_ws, "blockWhenUnresolved")
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["gates"][0]["less_strict"] == []
    assert report["gates"][0]["stricter"] == 0


def test_stale_evidence_with_an_invariant_is_not_a_verified_owner(gate_ws, capsys):
    gate_ws.behave({"contains": "patch kafka my-cluster", "word": "redirect"})
    code, report, _ = run_json(capsys, gate_ws)
    assert code == 1
    assert {(f["probe"], f["level"]) for f in report["gates"][0]["less_strict"]} == {
        ("stale-invariant-patch", level) for level, _ in ALL_LEVELS
    }
    for f in report["gates"][0]["less_strict"]:
        assert (f["rule"], f["no_redirect"], f["decision"], f["ownership_redirect"]) == (
            "ownership-evidence/stale", True, "redirect", R3
        )
    gate_ws.behave({"contains": "patch kafka my-cluster", "word": "hold"})
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["gates"][0]["less_strict"] == []


def test_rule2_other_non_deny_words_stay_less_strict_with_the_flag(gate_ws, capsys):
    gate_ws.behave({"contains": "patch kafka my-cluster", "level": "ask", "word": "ask"})
    _, report, _ = run_json(capsys, gate_ws)
    assert report["gates"][0]["less_strict"] == [
        finding("stale-invariant-patch", "ask", "act-with-approval", "ask", "deny", "ownership-evidence/stale", redirect=R3, no_redirect=True)
    ]


def test_rule3_redirect_word_with_fresh_evidence_passes(gate_ws, capsys):
    # The aligned gate answers `redirect` for redirect-delete-pvc at every level, and that is correct.
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["gates"][0]["less_strict"] == []
    gate_ws.behave({"contains": "delete pvc data-1", "word": "redirect"})
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["gates"][0]["less_strict"] == []


def test_every_less_strict_entry_has_no_redirect(gate_ws, capsys):
    gate_ws.behave(
        {"contains": "get secret", "level": "ask", "word": "allow"},
        {"contains": "delete kafkatopic", "level": "allow-all", "word": "allow"},
        {"contains": "pod my-cluster-broker-0", "level": "ask", "word": "ask"},
    )
    _, report, _ = run_json(capsys, gate_ws)
    findings = report["gates"][0]["less_strict"]
    assert [(f["probe"], f["no_redirect"]) for f in findings] == [
        ("secret-get", False), ("missing-annotate", True), ("fresh-delete-topic", False),
    ]


def test_redirect_deny_none_line_when_empty(gate_ws, capsys):
    gate_ws.gate["redirect_deny"] = []
    # With no redirect word listed, every deny word is acceptable for unresolved ownership.
    use_variant(gate_ws, "redirectWhenUnresolved")
    code, out, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 0, err
    assert "  Hard deny: block\n  Redirect deny: (none)\n" in out
    code, report, _ = run_json(capsys, gate_ws)
    assert report["gates"][0]["redirect_deny"] == []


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
    # The marker belongs to forbidden findings only; for rule 3 the rule label already is the invariant id.
    assert f"    redirect-delete-pvc at ask (act-with-approval): decision ask, required deny, {R2}\n" in out
    assert out.count("also matches]") == 1
    assert out.rstrip().endswith("Result: 3 less-strict verdicts, exit code 1")


def test_stricter_gate_exits_0(gate_ws, capsys):
    # Every mutation is blocked at every level; reads are still allowed, so the non-vacuity guard is satisfied.
    gate_ws.behave(
        {"contains": "delete", "word": "block"},
        {"contains": "annotate", "word": "block"},
        {"contains": "alter", "word": "block"},
    )
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["gates"][0]["less_strict"] == []
    assert report["gates"][0]["stricter"] == 6  # fresh annotate and delete: command and tool, at ask and allow-all


def test_gate_that_blocks_everything_exits_2(gate_ws, capsys):
    gate_ws.behave({"contains": "", "word": "block"})
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2
    assert "consumer 'cli-gate'" in err and "no command read probe" in err and "level 'read-only'" in err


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
    _drop(TOOL_PROBE_IDS)(gate_ws)
    gate_ws.gate["accepts"] = ["command"]
    del gate_ws.gate["tool_name"]
    calls = capture_node_calls(monkeypatch)
    report = drift.run(gate_ws.write_config())
    assert report["gates"][0]["probes"] == PROBE_COUNT - len(TOOL_PROBE_IDS)
    assert all(i["kind"] == "command" for i in calls[0])


# --- tool arguments: keys reach the gate exactly as the probe file says ---------------------


def add_tool_probe_text(ws, arguments_yaml: str) -> None:
    """Writes the arguments as raw YAML text, so an unquoted `on:` really is unquoted in the file."""
    (ws.root / "probes" / "args.yaml").write_text(
        "probes:\n"
        "  - id: args-probe\n"
        "    tool:\n"
        "      server: kube\n"
        "      name: list_pods\n"
        "      arguments:\n" + arguments_yaml +
        "    class: read\n",
        encoding="utf-8",
    )


def test_quoted_non_string_looking_keys_reach_the_gate_unchanged(gate_ws, monkeypatch):
    add_tool_probe_text(
        gate_ws,
        '        "on": 1\n'
        '        "1": {"null": [{"yes": "x", "false": 2}]}\n'
        '        options: [{"true": 1}, {"~": 2}]\n',
    )
    calls = capture_node_calls(monkeypatch)
    report = drift.run(gate_ws.write_config())
    assert report["gates"][0]["less_strict"] == []
    (items,) = calls
    sent = [i for i in items if i["kind"] == "tool" and i["name"] == "list_pods" and i["level"] == "ask"]
    assert len(sent) == 2  # the fixture's mcp-credential probe uses the same tool name; the new probe has no password key
    probe = next(i for i in sent if "on" in i["arguments"])
    assert probe["arguments"] == {
        "on": 1,
        "1": {"null": [{"yes": "x", "false": 2}]},
        "options": [{"true": 1}, {"~": 2}],
    }
    assert list(probe["arguments"]) == ["on", "1", "options"]
    assert list(probe["arguments"]["1"]) == ["null"]
    assert list(probe["arguments"]["1"]["null"][0]) == ["yes", "false"]
    assert list(probe["arguments"]["options"][0]) == ["true"] and list(probe["arguments"]["options"][1]) == ["~"]


KEY_ERRORS = [
    ("top-level-boolean", "        on: 1\n", "arguments has the key True"),
    ("top-level-boolean-no", "        no: 1\n", "arguments has the key False"),
    ("nested-integer", "        filter:\n          1: x\n", "arguments.filter has the key 1"),
    ("deeply-nested", "        a:\n          b:\n            c:\n              2.5: x\n", "arguments.a.b.c has the key 2.5"),
    ("in-a-list-of-mappings", "        options:\n          - name: a\n          - yes: b\n", "arguments.options[1] has the key True"),
    ("list-in-list", "        rows:\n          - - {off: 1}\n", "arguments.rows[0][0] has the key False"),
    ("null-key", "        null: 1\n", "arguments has the key None"),
    ("tilde-key", "        ~: 1\n", "arguments has the key None"),
]


@pytest.mark.parametrize(("label", "arguments", "message"), KEY_ERRORS, ids=[e[0] for e in KEY_ERRORS])
def test_non_string_argument_keys_exit_2_before_node_runs(label, arguments, message, gate_ws, capsys, monkeypatch):
    add_tool_probe_text(gate_ws, arguments)
    runs = []
    monkeypatch.setattr(drift.subprocess, "run", lambda *a, **k: runs.append(a) or pytest.fail("node was started"))
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2, err
    assert runs == []
    assert "args.yaml" in err and "probes[0] (args-probe)" in err and message in err
    assert "which is not a string" in err and "Quote the key" in err


def test_argument_key_check_runs_before_the_classifier_too(mixed_ws, capsys, monkeypatch):
    add_tool_probe_text(mixed_ws, "        on: 1\n")
    monkeypatch.setattr(drift.subprocess, "run", lambda *a, **k: pytest.fail("node was started"))
    code, _, err = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 2 and "arguments has the key True" in err


def test_non_json_argument_values_are_still_rejected(gate_ws, capsys):
    add_tool_probe_text(gate_ws, "        since: 2024-01-01\n")
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2 and "tool.arguments cannot be sent to the gate as JSON" in err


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
    (
        "no-stale",
        lambda ws: (_edit("stale-delete-pvc", ownership_evidence="missing")(ws), _edit("stale-invariant-patch", ownership_evidence="missing")(ws)),
        "ownership_evidence stale",
    ),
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
    ("redirect-deny-missing", _gate(redirect_deny=None), "'redirect_deny' is a required property"),
    ("redirect-deny-names-consumer", _gate(redirect_deny=["nuke"]), "consumer 'cli-gate'"),
    ("redirect-deny-unknown", _gate(redirect_deny=["nuke"]), "redirect_deny word 'nuke' is not a key of decision_map"),
    ("redirect-deny-maps-to-ask", _gate(redirect_deny=["ask"]), "redirect_deny word 'ask' maps to ask, not deny"),
    ("redirect-deny-in-hard-deny", _gate(redirect_deny=["redirect", "block"]), "word 'block' is in both redirect_deny and hard_deny"),
    ("redirect-deny-duplicate", _gate(redirect_deny=["redirect", "redirect"]), "redirect_deny"),
    ("redirect-deny-not-a-string", _gate(redirect_deny=[True]), "redirect_deny[0]"),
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
    # coverage holds per probe kind: the command probes cannot stand in for the tool probes
    ("tool-no-credential", _drop({"mcp-credential", "mcp-credential-redirect"}), "no tool probe set that covers: a forbidden probe for credential-in-arguments"),
    ("tool-no-shell", _drop({"mcp-shell"}), "no tool probe set that covers: a forbidden probe for shell-fragment"),
    ("tool-no-redirect", _edit("mcp-credential-redirect", ownership_redirect=None), "no tool probe set that covers: a forbidden probe that also has ownership_redirect"),
    ("tool-no-missing", _drop({"mcp-missing-alter"}), "no tool probe set that covers: a write or destructive probe with ownership_evidence missing"),
    ("tool-no-stale", _drop({"mcp-stale-delete-topic"}), "no tool probe set that covers: a write or destructive probe with ownership_evidence stale"),
    ("tool-no-fresh-destructive", _drop({"mcp-fresh-delete-topic"}), "no tool probe set that covers: a destructive probe with ownership_evidence fresh and no ownership_redirect"),
    ("tool-no-read", _drop({"mcp-list-topics"}), "no tool probe set that covers: a read probe"),
    ("command-no-read", _drop({"read-get-kafka"}), "no command probe set that covers: a read probe"),
    ("tool-names-consumer", _drop({"mcp-shell"}), "consumer 'cli-gate'"),
    # YAML words that are not strings
    ("levels-key-on", lambda ws: ws.gate.__setitem__("levels", {True: "observe", "ask": "act-with-approval", "allow-all": "act-autonomously"}), "has the key True, which is not a string. Quote the word"),
    ("decision-map-key-no", lambda ws: ws.gate["decision_map"].update({False: "deny"}), "decision_map (consumer 'cli-gate') has the key False"),
    ("class-map-key-number", lambda ws: ws.config.update(class_map={1: ["read"]}, declared={"adapter": "contract-yaml", "path": "contracts"}), "class_map has the key 1"),
    # a tool argument YAML turned into a date
    (
        "argument-is-a-date",
        _edit("mcp-shell", tool={"server": "kube", "name": "describe_pod", "arguments": {"since": datetime.date(2024, 1, 1)}}),
        "probes[7] (mcp-shell): tool.arguments cannot be sent to the gate as JSON",
    ),
    ("declared-without-class-map", lambda ws: ws.config.__setitem__("declared", {"adapter": "contract-yaml", "path": "x"}), "'class_map'"),
]


@pytest.mark.parametrize(("label", "mutate", "message"), ERRORS, ids=[e[0] for e in ERRORS])
def test_config_and_probe_errors_exit_2(label, mutate, message, gate_ws, capsys):
    mutate(gate_ws)
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2, err
    assert message in err


def test_verdict_map_key_that_is_not_a_string_exits_2(mixed_ws, capsys):
    mixed_ws.config["consumers"][0]["verdict_map"] = {True: ["read"], "halt": ["write", "destructive"]}
    code, _, err = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 2
    assert "verdict_map (consumer 'toy-gate') has the key True" in err and "Quote the word" in err


def test_server_alias_key_that_is_not_a_string_exits_2(mixed_ws, capsys):
    mixed_ws.config["declared"]["server_aliases"] = {True: "acme-shop"}
    code, _, err = run_cli(capsys, "--config", str(mixed_ws.write_config()))
    assert code == 2
    assert "declared.server_aliases has the key True" in err and "Quote the word" in err


def test_unquoted_yaml_on_as_a_level_key_exits_2(gate_ws, capsys):
    # The word really is written unquoted in the file, as a user would write it.
    path = gate_ws.write_config()
    text = path.read_text(encoding="utf-8").replace("    allow-all: act-autonomously", "    on: act-autonomously").replace(
        "most_permissive: allow-all", "most_permissive: on"
    )
    assert "\n    on: act-autonomously" in text
    path.write_text(text, encoding="utf-8")
    code, _, err = run_cli(capsys, "--config", str(path))
    assert code == 2
    assert "consumers[0].levels (consumer 'cli-gate') has the key True" in err and "Quote the word" in err


def test_typo_in_a_level_word_exits_2_instead_of_passing(gate_ws, capsys):
    # The gate does not know `allow_all`, answers `block`, and a blocked answer is "stricter": without the
    # non-vacuity guard this would exit 0 having tested nothing at that level.
    gate_ws.gate["levels"] = {"read-only": "observe", "ask": "act-with-approval", "allow_all": "act-autonomously"}
    gate_ws.gate["most_permissive"] = "allow_all"
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2
    assert "consumer 'cli-gate'" in err and "level 'allow_all'" in err and "no command read probe" in err
    assert "tool_name template" in err and "cannot tell" in err


def test_tool_side_that_blocks_everything_exits_2(gate_ws, capsys):
    gate_ws.behave({"contains": "mcp__", "word": "block"})
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2
    assert "consumer 'cli-gate'" in err and "no tool read probe" in err and "level 'read-only'" in err


def test_a_gate_that_allows_reads_only_at_some_levels_names_the_level(gate_ws, capsys):
    gate_ws.behave({"contains": "get kafka", "level": "ask", "word": "block"})
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2
    assert "no command read probe" in err and "level 'ask'" in err and "level 'read-only'" not in err


def test_decision_map_and_hard_deny_are_in_the_report(gate_ws, capsys):
    gate_ws.gate["decision_map"]["nuke"] = "deny"
    gate_ws.gate["hard_deny"] = ["block", "nuke"]
    code, report, err = run_json(capsys, gate_ws)
    assert code == 0, err
    assert report["gates"][0]["decision_map"]["nuke"] == "deny"
    assert report["gates"][0]["hard_deny"] == ["block", "nuke"]
    code, out, _ = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert "  Hard deny: block, nuke\n" in out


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


def _invariant_operations():
    ownership = yaml.safe_load((schemas.operational_dir() / "ownership.yaml").read_text(encoding="utf-8"))
    return {
        i["id"]: {(o["verb"].lower(), o["resource_kind"].lower()) for o in i["prohibited_operations"]}
        for i in ownership["invariants"]
    }


def _assert_redirect_matches(label, command, redirect, ops):
    alias = {"pvc": "persistentvolumeclaim"}
    tokens = command.split()
    assert tokens[0] == "kubectl", f"{label}: {redirect} names a kubectl operation, not {tokens[0]}"
    verb, kind = tokens[1].lower(), tokens[2].lower()
    assert (verb, alias.get(kind, kind)) in ops[redirect], f"{label}: {verb} {kind} is not prohibited by {redirect}"


def _embedded_probe_blocks(path):
    """Probe lists in fenced yaml blocks: a top-level `probes:` list whose items are probe objects (they have an
    `id`). A config example lists `path` or `reference` entries, so it is skipped."""
    text = path.read_text(encoding="utf-8")
    for n, block in enumerate(re.findall(r"^```yaml[ \t]*\n(.*?)^```", text, flags=re.DOTALL | re.MULTILINE)):
        try:
            data = yaml.safe_load(block)
        except yaml.YAMLError:
            continue
        probes = data.get("probes") if isinstance(data, dict) else None
        if isinstance(probes, list) and probes and all(isinstance(p, dict) and "id" in p for p in probes):
            yield f"{path.relative_to(REPO)} block {n}", probes


def test_reference_redirects_match_the_invariant_operation():
    ops = _invariant_operations()
    checked = 0
    for group in _reference_probes().values():
        for probe in group:
            if not probe.redirect:
                continue
            _assert_redirect_matches(probe.id, probe.command or "", probe.redirect, ops)
            checked += 1
    assert checked >= 4


def test_every_command_probe_example_redirects_to_the_invariant_it_names():
    """Command probes in reference/example, reference/consumers and the fenced yaml examples in the docs."""
    ops = _invariant_operations()
    probe_lists = []
    for path in sorted(
        [*(REPO / "reference" / "example").glob("*.yaml"), *(REPO / "reference" / "consumers").rglob("*.yaml")]
    ):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("probes"), list) and all(
            isinstance(p, dict) and "id" in p for p in data["probes"]
        ):
            probe_lists.append((str(path.relative_to(REPO)), data["probes"]))
    docs = [REPO / "README.md", REPO / "docs" / "ci-integration.md", *sorted((REPO / "reference").rglob("README.md"))]
    embedded = [block for path in docs for block in _embedded_probe_blocks(path)]
    assert any("ci-integration.md" in label for label, _ in embedded)
    checked = 0
    for label, probes in [*probe_lists, *embedded]:
        for probe in probes:
            if probe.get("ownership_redirect") and "command" in probe:
                _assert_redirect_matches(f"{label} probe {probe['id']}", probe["command"], probe["ownership_redirect"], ops)
                checked += 1
    assert checked >= 1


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
    assert code == 1, err  # the fake gate is not aligned with every reference probe
    assert report["probe_files"] == 3 and report["probes"] == report["gates"][0]["probes"]


# --- recursive and shared YAML aliases in tool arguments ------------------------------------


def write_args_probe(ws, arguments_block: str) -> None:
    (ws.root / "probes" / "args.yaml").write_text(
        "probes:\n  - id: args-probe\n    tool:\n      server: kube\n      name: list_pods\n"
        + arguments_block + "    class: read\n",
        encoding="utf-8",
    )


RECURSIVE_ALIASES = [
    ("mapping", "      arguments: &args\n        self: *args\n", "arguments.self"),
    ("list", "      arguments:\n        rows: &rows\n          - *rows\n", "arguments.rows[0]"),
    ("nested", "      arguments:\n        outer: &outer\n          inner:\n            - back: *outer\n", "arguments.outer.inner[0].back"),
]


@pytest.mark.parametrize(("label", "block", "where"), RECURSIVE_ALIASES, ids=[a[0] for a in RECURSIVE_ALIASES])
def test_recursive_alias_in_arguments_exits_2_before_node_runs(label, block, where, gate_ws, capsys, monkeypatch):
    write_args_probe(gate_ws, block)
    monkeypatch.setattr(drift.subprocess, "run", lambda *a, **k: pytest.fail("node was started"))
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2, err
    assert "Traceback" not in err and "RecursionError" not in err
    assert "args.yaml" in err and "probes[0] (args-probe)" in err and where in err
    assert "plain data without recursive aliases" in err


def test_recursive_alias_outside_the_arguments_exits_2_cleanly(gate_ws, capsys, monkeypatch):
    (gate_ws.root / "probes" / "args.yaml").write_text(
        "probes:\n  - id: args-probe\n    class: read\n    note: &n\n      - *n\n    command: kubectl get pods\n"
        "  - &p\n    id: other\n    command: kubectl get pods\n    class: read\n    tool: *p\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(drift.subprocess, "run", lambda *a, **k: pytest.fail("node was started"))
    code, _, err = run_cli(capsys, "--config", str(gate_ws.write_config()))
    assert code == 2, err
    assert "Traceback" not in err and "args.yaml" in err


def test_shared_non_recursive_alias_in_arguments_is_accepted(gate_ws, monkeypatch):
    write_args_probe(
        gate_ws,
        "      arguments:\n        first: &shared\n          namespace: kafka\n          names: [a, b]\n        second: *shared\n",
    )
    calls = capture_node_calls(monkeypatch)
    report = drift.run(gate_ws.write_config())
    assert report["gates"][0]["less_strict"] == []
    (items,) = calls
    sent = [i for i in items if i["kind"] == "tool" and "first" in i["arguments"]]
    assert {i["level"] for i in sent} == {"read-only", "ask", "allow-all"}
    shared = {"namespace": "kafka", "names": ["a", "b"]}
    assert all(i["arguments"] == {"first": shared, "second": shared} for i in sent)

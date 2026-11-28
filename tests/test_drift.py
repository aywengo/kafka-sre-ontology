from __future__ import annotations

import json
import subprocess

import pytest

from ksre import cli, drift

pytestmark = pytest.mark.usefixtures("node_is_required")


def run_cli(capsys, *args):
    code = cli.main(["drift", *args])
    out = capsys.readouterr()
    return code, out.out, out.err


def run_json(capsys, ws):
    code, out, err = run_cli(capsys, "--config", str(ws.write_config()), "--json")
    return code, (json.loads(out) if out else None), err


# --- end to end ------------------------------------------------------------------


def test_end_to_end_text(drift_ws, capsys):
    code, out, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 0, err
    assert "Declared tools: 6 distinct, from 3 contract files" in out
    assert "calm -> wave" in out and "busy -> halt" in out
    assert "(undeclared) -> halt" in out
    assert "acme-shop/sweep_shelf" in out
    assert "Less strict than declared: 0" in out
    assert "toybox (1): wobble_box" in out
    assert "toybox: pinned 0.3.0 (0.3.0), released 0.4.1: MISMATCH" in out
    assert "acme: pinned v2.0.0 (2.0.0), released 2.0.0: match" in out
    assert out.rstrip().endswith("exit code 0")


def test_end_to_end_json(drift_ws, capsys):
    code, report, _ = run_json(capsys, drift_ws)
    assert code == 0
    assert report["tools"] == 6
    assert report["exit_code"] == 0
    assert report["undeclared"] == [{"server": "acme-shop", "name": "sweep_shelf"}]
    (consumer,) = report["consumers"]
    pairs = {(p["declared"], p["verdict"]): p["count"] for p in consumer["pairs"]}
    assert pairs == {
        ("calm", "wave"): 3,
        ("busy", "halt"): 1,
        ("(undeclared)", "halt"): 1,
        ("calm", "halt"): 1,
    }
    assert consumer["less_strict"] == []
    assert consumer["stricter"] == {"toybox": ["wobble_box"]}
    # Pin mismatches and stricter tools are reported but do not change the exit code.
    assert report["pin_mismatches"] == ["toybox"]


# --- alias de-duplication and undeclared tools -----------------------------------


def test_alias_counts_a_tool_once(drift_ws, capsys):
    _, report, _ = run_json(capsys, drift_ws)
    assert report["tools"] == 6  # 3 + 3 + 2 entries, peek_basket and restock_widget shared


def test_without_alias_the_servers_are_separate(drift_ws, capsys):
    del drift_ws.config["declared"]["server_aliases"]
    _, report, _ = run_json(capsys, drift_ws)
    assert report["tools"] == 8
    assert report["undeclared"] == [{"server": "acme-shop-admin", "name": "sweep_shelf"}]


def test_aliased_files_that_disagree_are_an_input_error(drift_ws, capsys):
    drift_ws.add_tool("acme-shop-admin.yaml", {"name": "count_widgets", "class": "busy"})
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    # Files are read in name order, so the admin file comes first.
    assert "tool acme-shop/count_widgets is declared 'busy' in" in err
    assert "and 'calm' in" in err


def test_undeclared_tool_is_destructive(drift_ws, capsys):
    # The classifier calls peek_lid read-only; with no class it is destructive (R2).
    drift_ws.add_tool("toybox.yaml", {"name": "peek_lid"})
    code, report, _ = run_json(capsys, drift_ws)
    assert code == 1
    assert {"server": "toybox", "name": "peek_lid"} in report["undeclared"]
    assert report["consumers"][0]["less_strict"] == [
        {"server": "toybox", "name": "peek_lid", "declared": None, "verdict": "wave"}
    ]


# --- exit codes --------------------------------------------------------------------


def test_less_strict_tool_exits_1(drift_ws, capsys):
    drift_ws.add_tool("acme-shop.yaml", {"name": "smash_till", "class": "wild"})
    code, out, _ = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 1
    assert "Less strict than declared: 1" in out
    assert "acme-shop/smash_till: declared wild, verdict wave" in out


def test_any_consumer_less_strict_exits_1(drift_ws, capsys):
    lenient = dict(drift_ws.config["consumers"][0])
    lenient.update(name="lenient-gate", function="judgeLater", verdict_map={"wave": ["read"], "halt": ["read"]})
    drift_ws.config["consumers"].append(lenient)
    code, report, _ = run_json(capsys, drift_ws)
    assert code == 1
    strict, loose = report["consumers"]
    assert strict["less_strict"] == []
    assert {t["name"] for t in loose["less_strict"]} == {"restock_widget", "sweep_shelf"}


def test_missing_config_exits_2(tmp_path, capsys):
    code, _, err = run_cli(capsys, "--config", str(tmp_path / "nope.yaml"))
    assert code == 2
    assert "cannot read config" in err


def test_invalid_config_exits_2(drift_ws, capsys):
    del drift_ws.config["class_map"]
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "'class_map' is a required property" in err


def test_unknown_shared_class_in_map_exits_2(drift_ws, capsys):
    drift_ws.config["class_map"]["calm"] = ["harmless"]
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "class_map.calm[0]" in err


def test_unknown_declared_word_exits_2(drift_ws, capsys):
    drift_ws.add_tool("toybox.yaml", {"name": "spin_box", "class": "dizzy"})
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "toybox/spin_box declares class 'dizzy', which class_map does not list" in err


def test_unknown_verdict_word_exits_2(drift_ws, capsys):
    del drift_ws.config["consumers"][0]["verdict_map"]["halt"]
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "verdict 'halt'" in err and "is not listed in verdict_map" in err


def test_missing_result_field_exits_2(drift_ws, capsys):
    drift_ws.config["consumers"][0]["result_field"] = "colour"
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "no string in field 'colour'" in err


def test_missing_module_exits_2(drift_ws, capsys):
    drift_ws.config["consumers"][0]["module"] = "gone.mjs"
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "gone.mjs is not a file" in err


def test_missing_function_exits_2(drift_ws, capsys):
    drift_ws.config["consumers"][0]["function"] = "guess"
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "has no exported function guess" in err


def test_template_without_tool_placeholder_exits_2(drift_ws, capsys):
    drift_ws.config["consumers"][0]["tool_name"] = "{server}"
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "tool_name must contain {tool}" in err


def test_pin_pattern_that_does_not_match_exits_2(drift_ws, capsys):
    drift_ws.config["pins"][1]["released"]["pattern"] = r'^VERSION = "(\d+)"'
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "pin 'toybox' (released)" in err and "does not match" in err


def test_node_missing_exits_2(drift_ws, capsys, monkeypatch):
    monkeypatch.setattr(drift.shutil, "which", lambda name: None)
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "node is not on PATH" in err


def test_bad_contract_exits_2(drift_ws, capsys):
    (drift_ws.root / "contracts" / "broken.yaml").write_text("tools: []\n", encoding="utf-8")
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "needs a string `server`" in err


# --- the classifier runs once per consumer ----------------------------------------


def test_node_runs_once_for_the_whole_tool_list(drift_ws, monkeypatch):
    calls = []
    real_run = subprocess.run

    def counting_run(cmd, *args, **kwargs):
        calls.append((cmd, kwargs.get("input")))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(drift.subprocess, "run", counting_run)
    report = drift.run(drift_ws.write_config())
    assert report["tools"] == 6
    assert len(calls) == 1
    names = json.loads(calls[0][1])
    assert names == [
        "acme_shop/count_widgets",
        "acme_shop/peek_basket",
        "acme_shop/restock_widget",
        "acme_shop/sweep_shelf",
        "toybox/peek_box",
        "toybox/wobble_box",
    ]


def test_tool_name_template():
    tool = drift.Tool(server="acme-shop", name="peek_basket", word="calm", classes=("read",))
    assert drift.tool_name("x__{server_underscore}__{tool}", tool) == "x__acme_shop__peek_basket"
    assert drift.tool_name("{server}:{tool}", tool) == "acme-shop:peek_basket"


# --- unexpected input never exits 1 ---------------------------------------------


def test_contract_that_is_not_utf8_exits_2(drift_ws, capsys):
    (drift_ws.root / "contracts" / "toybox.yaml").write_bytes(b"server: toybox\ntools: []\nnote: \xff\xfe\n")
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "is not UTF-8 text" in err


def test_released_file_that_is_not_utf8_exits_2(drift_ws, capsys):
    (drift_ws.root / "released" / "toybox_version.py").write_bytes(b'__version__ = "0.4.1"\n\xff\n')
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "pin 'toybox'" in err and "is not UTF-8 text" in err


def test_node_that_cannot_start_exits_2(drift_ws, capsys, monkeypatch, tmp_path):
    fake = tmp_path / "node"
    fake.write_text("not a program", encoding="utf-8")  # not executable
    monkeypatch.setattr(drift.shutil, "which", lambda name: str(fake))
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "cannot run" in err


def test_unexpected_error_exits_2_not_1(drift_ws, capsys, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("surprise")

    monkeypatch.setattr(drift, "check_pins", boom)
    code, _, err = run_cli(capsys, "--config", str(drift_ws.write_config()))
    assert code == 2
    assert "unexpected error: RuntimeError: surprise" in err

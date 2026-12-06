from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).parent.parent

BASE_CONFIG: dict[str, Any] = {
    "declared": {
        "adapter": "contract-yaml",
        "path": "contracts",
        "server_aliases": {"acme-shop-admin": "acme-shop"},
    },
    "class_map": {
        "calm": ["read"],
        "busy": ["write", "destructive"],
        "wild": ["destructive"],
    },
    "consumers": [
        {
            "name": "toy-gate",
            "adapter": "js-classifier",
            "module": "judge.mjs",
            "function": "judge",
            "tool_name": "{server_underscore}/{tool}",
            "result_field": "mood",
            "verdict_map": {"wave": ["read"], "halt": ["write", "destructive"]},
        }
    ],
    "pins": [
        {
            "name": "acme",
            "pinned": {"contract": "contracts/acme-shop.yaml", "pattern": r"^v?(\d+\.\d+\.\d+)"},
            "released": {"file": "released/acme-shop.txt", "pattern": r'^release = "v?(\d+\.\d+\.\d+)"'},
        },
        {
            "name": "toybox",
            "pinned": {"contract": "contracts/toybox.yaml", "pattern": r"^v?(\d+\.\d+\.\d+)"},
            "released": {"file": "released/toybox_version.py", "pattern": r'^__version__ = "v?(\d+\.\d+\.\d+)"'},
        },
    ],
}


class DriftWorkspace:
    """A copy of the drift fixtures in a temp directory, with a config next to them."""

    def __init__(self, root: Path):
        self.root = root
        shutil.copytree(FIXTURES / "drift", root, dirs_exist_ok=True)
        self.config: dict[str, Any] = copy.deepcopy(BASE_CONFIG)

    @property
    def config_path(self) -> Path:
        return self.root / "drift.config.yaml"

    def write_config(self) -> Path:
        self.config_path.write_text(yaml.safe_dump(self.config, sort_keys=False), encoding="utf-8")
        return self.config_path

    def add_tool(self, contract: str, entry: dict[str, Any]) -> None:
        path = self.root / "contracts" / contract
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data["tools"].append(entry)
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@pytest.fixture
def drift_ws(tmp_path: Path) -> DriftWorkspace:
    return DriftWorkspace(tmp_path / "ws")


@pytest.fixture(scope="session")
def node_is_required() -> None:
    # The end-to-end drift tests run a JavaScript classifier. Fail loudly rather than skip.
    if shutil.which("node") is None:
        pytest.fail("node is not on PATH; the drift tests need it", pytrace=False)


GATE_FIXTURES = FIXTURES / "drift_gate"

GATE_CONSUMER: dict[str, Any] = {
    "name": "cli-gate",
    "adapter": "js-gate",
    "module": "gate.mjs",
    "function": "decide",
    "accepts": ["command", "tool"],
    "tool_name": "mcp__{server_underscore}__{tool}",
    "result_field": "decision",
    "levels": {"read-only": "observe", "ask": "act-with-approval", "allow-all": "act-autonomously"},
    "most_permissive": "allow-all",
    "decision_map": {"allow": "allow", "ask": "ask", "deny": "deny", "hold": "deny", "redirect": "deny", "block": "deny"},
    "hard_deny": ["block"],
    "redirect_deny": ["redirect"],
}


class GateWorkspace(DriftWorkspace):
    """A temp directory with the fake gate and its probes, optionally with the classifier fixtures too."""

    def __init__(self, root: Path, mixed: bool = False):
        self.root = root
        shutil.copytree(GATE_FIXTURES, root, dirs_exist_ok=True)
        gate = copy.deepcopy(GATE_CONSUMER)
        if mixed:
            shutil.copytree(FIXTURES / "drift", root, dirs_exist_ok=True)
            self.config = {
                "declared": copy.deepcopy(BASE_CONFIG["declared"]),
                "class_map": copy.deepcopy(BASE_CONFIG["class_map"]),
                "probes": [{"path": "probes"}],
                "consumers": [copy.deepcopy(BASE_CONFIG["consumers"][0]), gate],
            }
        else:
            self.config = {"probes": [{"path": "probes"}], "consumers": [gate]}

    @property
    def gate(self) -> dict[str, Any]:
        return next(c for c in self.config["consumers"] if c["adapter"] == "js-gate")

    def behave(self, *rules: dict[str, Any]) -> None:
        (self.root / "behavior.json").write_text(json.dumps(list(rules)), encoding="utf-8")

    def edit_probes(self, mutate) -> None:
        path = self.root / "probes" / "gate-probes.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        mutate(data["probes"])
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@pytest.fixture
def gate_ws(tmp_path: Path) -> GateWorkspace:
    return GateWorkspace(tmp_path / "ws")


@pytest.fixture
def mixed_ws(tmp_path: Path) -> GateWorkspace:
    return GateWorkspace(tmp_path / "ws", mixed=True)

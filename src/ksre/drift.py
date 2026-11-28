"""`ksre drift`: compare declared tool classes with the verdicts consumers pass on them.

Everything specific to one project (where contracts live, which classifier to run,
which local words mean what) comes from a config file that lives outside this repo.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

# ksre:action-class `ordered`, least to most strict.
ORDER = ("read", "write", "destructive")
RANK = {name: i for i, name in enumerate(ORDER)}
UNDECLARED_CLASSES = ("destructive",)  # ksre:action-class/R2
UNDECLARED_RULE = "ksre:action-class/R2"
UNDECLARED_WORD = "(undeclared)"

AGREE, STRICTER, LESS_STRICT = "agree", "stricter", "less_strict"

NODE_TIMEOUT_SECONDS = 300


class DriftError(Exception):
    """A config or input error. The command exits 2."""


def compare(declared: tuple[str, ...] | list[str], verdict: tuple[str, ...] | list[str]) -> str:
    """With D the declared classes and C the consumer's verdict classes for one tool:
    less strict when max(C) < min(D), stricter when min(C) > max(D), otherwise agree."""
    d = [RANK[c] for c in declared]
    c = [RANK[v] for v in verdict]
    if max(c) < min(d):
        return LESS_STRICT
    if min(c) > max(d):
        return STRICTER
    return AGREE


# --- config ----------------------------------------------------------------------

_TEXT = {"type": "string", "minLength": 1}
_CLASSES = {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"enum": list(ORDER)}}
_WORD_MAP = {"type": "object", "minProperties": 1, "additionalProperties": _CLASSES}

CONFIG_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["declared", "class_map", "consumers"],
    "additionalProperties": False,
    "properties": {
        "declared": {
            "type": "object",
            "required": ["adapter", "path"],
            "additionalProperties": False,
            "properties": {
                "adapter": {"const": "contract-yaml"},
                "path": _TEXT,
                "server_aliases": {"type": "object", "additionalProperties": _TEXT},
            },
        },
        "class_map": _WORD_MAP,
        "consumers": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["name", "adapter", "module", "function", "tool_name", "result_field", "verdict_map"],
                "additionalProperties": False,
                "properties": {
                    "name": _TEXT,
                    "adapter": {"const": "js-classifier"},
                    "module": _TEXT,
                    "function": _TEXT,
                    "tool_name": _TEXT,
                    "result_field": _TEXT,
                    "verdict_map": _WORD_MAP,
                },
            },
        },
        "pins": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "pinned", "released"],
                "additionalProperties": False,
                "properties": {
                    "name": _TEXT,
                    "pinned": {
                        "type": "object",
                        "required": ["contract", "pattern"],
                        "additionalProperties": False,
                        "properties": {"contract": _TEXT, "pattern": _TEXT},
                    },
                    "released": {
                        "type": "object",
                        "required": ["file", "pattern"],
                        "additionalProperties": False,
                        "properties": {"file": _TEXT, "pattern": _TEXT},
                    },
                },
            },
        },
    },
}


def _where(parts: Any) -> str:
    out = ""
    for part in parts:
        out += f"[{part}]" if isinstance(part, int) else (f".{part}" if out else str(part))
    return out or "(top level)"


def load_config(path: Path) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as handle:
            config = yaml.safe_load(handle)
    except OSError as exc:
        raise DriftError(f"cannot read config {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise DriftError(f"config {path} is not UTF-8 text: {exc}") from exc
    except yaml.YAMLError as exc:
        raise DriftError(f"config {path} is not valid YAML: {' '.join(str(exc).split())}") from exc
    errors = sorted(Draft202012Validator(CONFIG_SCHEMA).iter_errors(config), key=lambda e: list(map(str, e.absolute_path)))
    if errors:
        lines = [f"{_where(e.absolute_path)}: {e.message}" for e in errors]
        raise DriftError(f"config {path} is invalid:\n  " + "\n  ".join(lines))
    names = [c["name"] for c in config["consumers"]]
    for name in names:
        if names.count(name) > 1:
            raise DriftError(f"config {path}: consumer name {name!r} is used twice")
    for consumer in config["consumers"]:
        if "{tool}" not in consumer["tool_name"]:
            raise DriftError(f"config {path}: consumer {consumer['name']!r}: tool_name must contain {{tool}}")
    return config


def resolve(base: Path, value: str) -> Path:
    """Relative paths in the config are relative to the config file's directory."""
    path = Path(value).expanduser()
    return path if path.is_absolute() else (base / path)


# --- declared classes: contract-yaml ---------------------------------------------


@dataclass
class Tool:
    server: str
    name: str
    word: str | None  # the local declared word, None when undeclared
    classes: tuple[str, ...]
    files: list[str] = field(default_factory=list)


@dataclass
class Contract:
    path: Path
    server: str
    version: Any


def _yaml_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.iterdir() if p.is_file() and p.suffix in (".yaml", ".yml"))


def read_contract(path: Path) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except OSError as exc:
        raise DriftError(f"cannot read contract {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise DriftError(f"contract {path} is not UTF-8 text: {exc}") from exc
    except yaml.YAMLError as exc:
        raise DriftError(f"contract {path} is not valid YAML: {' '.join(str(exc).split())}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("server"), str) or not data["server"]:
        raise DriftError(f"contract {path}: needs a string `server`")
    tools = data.get("tools")
    if not isinstance(tools, list):
        raise DriftError(f"contract {path}: needs a list `tools`")
    for i, tool in enumerate(tools):
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
            raise DriftError(f"contract {path}: tools[{i}] needs a string `name`")
        if tool.get("class") is not None and not isinstance(tool["class"], str):
            raise DriftError(f"contract {path}: tools[{i}] ({tool['name']}): `class` must be a string")
    return data


def load_declared(config: dict[str, Any], base: Path) -> tuple[dict[tuple[str, str], Tool], list[Contract]]:
    declared = config["declared"]
    directory = resolve(base, declared["path"])
    if not directory.is_dir():
        raise DriftError(f"declared.path {directory} is not a directory")
    aliases: dict[str, str] = declared.get("server_aliases") or {}
    class_map: dict[str, list[str]] = config["class_map"]

    paths = _yaml_files(directory)
    if not paths:
        raise DriftError(f"declared.path {directory} has no .yaml or .yml files")

    tools: dict[tuple[str, str], Tool] = {}
    contracts: list[Contract] = []
    for path in paths:
        data = read_contract(path)
        server = aliases.get(data["server"], data["server"])
        contracts.append(Contract(path=path, server=data["server"], version=data.get("version")))
        for entry in data["tools"]:
            word = entry.get("class")
            key = (server, entry["name"])
            if word is not None and word not in class_map:
                raise DriftError(
                    f"contract {path}: tool {server}/{entry['name']} declares class {word!r}, which class_map does not list"
                )
            if key in tools:
                known = tools[key]
                if known.word != word:
                    raise DriftError(
                        f"tool {server}/{entry['name']} is declared {_word(known.word)} in {known.files[0]}"
                        f" and {_word(word)} in {path}"
                    )
                known.files.append(str(path))
                continue
            classes = tuple(class_map[word]) if word is not None else UNDECLARED_CLASSES
            tools[key] = Tool(server=server, name=entry["name"], word=word, classes=classes, files=[str(path)])
    return dict(sorted(tools.items())), contracts


def _word(word: str | None) -> str:
    return repr(word) if word is not None else "with no class"


# --- consumers: js-classifier ----------------------------------------------------


def tool_name(template: str, tool: Tool) -> str:
    return (
        template.replace("{server_underscore}", tool.server.replace("-", "_"))
        .replace("{server}", tool.server)
        .replace("{tool}", tool.name)
    )


def run_js_classifier(module: Path, function: str, result_field: str, names: list[str]) -> list[Any]:
    """Call `function` from `module` once per name, all in one node process."""
    node = shutil.which("node")
    if node is None:
        raise DriftError("node is not on PATH; the js-classifier adapter needs it")
    runner = Path(__file__).with_name("js_runner.mjs")
    with tempfile.TemporaryDirectory(prefix="ksre-") as tmp:
        out = Path(tmp) / "verdicts.json"
        try:
            proc = subprocess.run(
                [node, str(runner), str(module), function, result_field, str(out)],
                input=json.dumps(names),
                capture_output=True,
                text=True,
                timeout=NODE_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DriftError(f"{module}: classifier did not finish in {NODE_TIMEOUT_SECONDS} s") from exc
        except OSError as exc:
            raise DriftError(f"cannot run {node}: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            tail = " ".join(proc.stderr.strip().splitlines()[-3:]) or f"exit code {proc.returncode}"
            raise DriftError(f"{module}: classifier failed: {tail}")
        try:
            verdicts = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise DriftError(f"{module}: classifier wrote no readable result") from exc
    if not isinstance(verdicts, list) or len(verdicts) != len(names):
        raise DriftError(f"{module}: classifier returned {len(verdicts) if isinstance(verdicts, list) else 'no'} results for {len(names)} tools")
    return verdicts


@dataclass
class ConsumerReport:
    name: str
    pairs: Counter = field(default_factory=Counter)
    less_strict: list[dict[str, Any]] = field(default_factory=list)
    stricter: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))


def judge(consumer: dict[str, Any], tools: list[Tool], base: Path) -> ConsumerReport:
    module = resolve(base, consumer["module"])
    if not module.is_file():
        raise DriftError(f"consumer {consumer['name']!r}: module {module} is not a file")
    names = [tool_name(consumer["tool_name"], t) for t in tools]
    verdicts = run_js_classifier(module.resolve(), consumer["function"], consumer["result_field"], names)
    verdict_map: dict[str, list[str]] = consumer["verdict_map"]

    report = ConsumerReport(name=consumer["name"])
    for tool, verdict in zip(tools, verdicts):
        if not isinstance(verdict, str):
            raise DriftError(
                f"consumer {consumer['name']!r}: no string in field {consumer['result_field']!r}"
                f" for tool {tool.server}/{tool.name} (got {json.dumps(verdict)})"
            )
        if verdict not in verdict_map:
            raise DriftError(
                f"consumer {consumer['name']!r}: verdict {verdict!r} for tool {tool.server}/{tool.name}"
                " is not listed in verdict_map"
            )
        report.pairs[(tool.word if tool.word is not None else UNDECLARED_WORD, verdict)] += 1
        outcome = compare(tool.classes, verdict_map[verdict])
        if outcome == LESS_STRICT:
            report.less_strict.append(
                {"server": tool.server, "name": tool.name, "declared": tool.word, "verdict": verdict}
            )
        elif outcome == STRICTER:
            report.stricter[tool.server].append(tool.name)
    return report


# --- pins ------------------------------------------------------------------------


def _capture(pattern: str, text: str, what: str) -> str:
    try:
        regex = re.compile(pattern, re.MULTILINE)
    except re.error as exc:
        raise DriftError(f"{what}: bad pattern {pattern!r}: {exc}") from exc
    if regex.groups < 1:
        raise DriftError(f"{what}: pattern {pattern!r} has no capture group")
    match = regex.search(text)
    if match is None or match.group(1) is None:
        raise DriftError(f"{what}: pattern {pattern!r} does not match")
    return match.group(1)


def check_pins(config: dict[str, Any], base: Path) -> list[dict[str, Any]]:
    results = []
    for pin in config.get("pins") or []:
        what = f"pin {pin['name']!r}"
        contract_path = resolve(base, pin["pinned"]["contract"])
        version = read_contract(contract_path).get("version")
        if not isinstance(version, (str, int, float)) or isinstance(version, bool):
            raise DriftError(f"{what}: contract {contract_path} has no `version`")
        pinned = str(version)
        pinned_captured = _capture(pin["pinned"]["pattern"], pinned, f"{what} (pinned)")

        released_path = resolve(base, pin["released"]["file"])
        try:
            released_text = released_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise DriftError(f"{what}: cannot read {released_path}: {exc.strerror or exc}") from exc
        except UnicodeDecodeError as exc:
            raise DriftError(f"{what}: {released_path} is not UTF-8 text: {exc}") from exc
        released_captured = _capture(pin["released"]["pattern"], released_text, f"{what} (released)")

        results.append(
            {
                "name": pin["name"],
                "pinned": pinned,
                "pinned_captured": pinned_captured,
                "released_file": str(released_path),
                "released_captured": released_captured,
                "match": pinned_captured == released_captured,
            }
        )
    return results


# --- report ----------------------------------------------------------------------


def run(config_path: Path) -> dict[str, Any]:
    config = load_config(config_path)
    base = config_path.resolve().parent
    tools_by_key, contracts = load_declared(config, base)
    tools = list(tools_by_key.values())
    consumers = [judge(c, tools, base) for c in config["consumers"]]
    pins = check_pins(config, base)

    less_strict = any(c.less_strict for c in consumers)
    return {
        "tools": len(tools),
        "contract_files": len(contracts),
        "undeclared": [{"server": t.server, "name": t.name} for t in tools if t.word is None],
        "consumers": [
            {
                "name": c.name,
                "pairs": [
                    {"declared": d, "verdict": v, "count": n}
                    for (d, v), n in sorted(c.pairs.items(), key=lambda kv: (-kv[1], kv[0]))
                ],
                "less_strict": c.less_strict,
                "stricter": {server: names for server, names in sorted(c.stricter.items())},
            }
            for c in consumers
        ],
        "pins": pins,
        "pin_mismatches": [p["name"] for p in pins if not p["match"]],
        "exit_code": 1 if less_strict else 0,
    }


def render_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    add = lines.append
    add(f"Declared tools: {report['tools']} distinct, from {report['contract_files']} contract files")
    undeclared = report["undeclared"]
    add(f"Undeclared tools (no class, treated as destructive by {UNDECLARED_RULE}): {len(undeclared)}")
    for tool in undeclared:
        add(f"  {tool['server']}/{tool['name']}")

    for consumer in report["consumers"]:
        add("")
        add(f"Consumer {consumer['name']}")
        add("  Declared word -> verdict word: tools")
        width = max((len(f"{p['declared']} -> {p['verdict']}") for p in consumer["pairs"]), default=0)
        for pair in consumer["pairs"]:
            label = f"{pair['declared']} -> {pair['verdict']}"
            add(f"    {label.ljust(width)}  {pair['count']}")
        less = consumer["less_strict"]
        add(f"  Less strict than declared: {len(less)}")
        for tool in less:
            add(f"    {tool['server']}/{tool['name']}: declared {tool['declared'] or UNDECLARED_WORD}, verdict {tool['verdict']}")
        stricter = consumer["stricter"]
        add(f"  Stricter than declared: {sum(len(v) for v in stricter.values())}")
        for server, names in stricter.items():
            add(f"    {server} ({len(names)}): {', '.join(names)}")

    add("")
    add(f"Pins: {len(report['pins'])}, mismatched: {len(report['pin_mismatches'])}")
    for pin in report["pins"]:
        status = "match" if pin["match"] else "MISMATCH"
        add(
            f"  {pin['name']}: pinned {pin['pinned']} ({pin['pinned_captured']}),"
            f" released {pin['released_captured']}: {status}"
        )

    add("")
    count = sum(len(c["less_strict"]) for c in report["consumers"])
    add(f"Result: {count} less-strict verdicts, exit code {report['exit_code']}")
    return "\n".join(lines)

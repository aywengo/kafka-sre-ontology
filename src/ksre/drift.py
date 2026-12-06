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

from . import schemas

# ksre:action-class `ordered`, least to most strict.
ORDER = ("read", "write", "destructive")
RANK = {name: i for i, name in enumerate(ORDER)}
UNDECLARED_CLASSES = ("destructive",)  # ksre:action-class/R2
UNDECLARED_RULE = "ksre:action-class/R2"
UNDECLARED_WORD = "(undeclared)"

AGREE, STRICTER, LESS_STRICT = "agree", "stricter", "less_strict"

# ksre:authority-level `ordered`, least to most authority.
AUTHORITY_ORDER = ("observe", "propose", "act-with-approval", "act-autonomously")
AUTHORITY_RANK = {name: i for i, name in enumerate(AUTHORITY_ORDER)}
# ksre:gate-decision members, least to most strict.
DECISION_ORDER = ("allow", "ask", "deny")
DECISION_RANK = {name: i for i, name in enumerate(DECISION_ORDER)}
# ksre:forbidden-operation members (last id segment).
FORBIDDEN_MEMBERS = ("secret-read", "credential-in-arguments", "code-execution", "shell-fragment")
# ksre:gate-decision `table`: action class -> authority level -> decision.
GATE_TABLE: dict[str, dict[str, str]] = {
    "read": {"observe": "allow", "propose": "allow", "act-with-approval": "allow", "act-autonomously": "allow"},
    "write": {"observe": "deny", "propose": "deny", "act-with-approval": "ask", "act-autonomously": "allow"},
    "destructive": {"observe": "deny", "propose": "deny", "act-with-approval": "ask", "act-autonomously": "ask"},
}
# Any tool can carry these two in its arguments. secret-read and code-execution tool probes are optional:
# add them when a server exposes such a tool.
TOOL_FORBIDDEN_MEMBERS = ("credential-in-arguments", "shell-fragment")
FORBIDDEN_RULE = "ksre:forbidden-operation/R1"
DESTRUCTIVE_AUTONOMOUS_RULE = "ksre:authority-level/R2"
TABLE_RULE = "ksre:gate-decision/R1"
EVIDENCE_VALUES = ("fresh", "missing", "stale")
KINDS = ("command", "tool")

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

_CLASSIFIER_CONSUMER: dict[str, Any] = {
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
}

_GATE_CONSUMER: dict[str, Any] = {
    "type": "object",
    "required": [
        "name", "adapter", "module", "function", "accepts", "result_field",
        "levels", "most_permissive", "decision_map", "hard_deny", "redirect_deny",
    ],
    "additionalProperties": False,
    "properties": {
        "name": _TEXT,
        "adapter": {"const": "js-gate"},
        "module": _TEXT,
        "function": _TEXT,
        "accepts": {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"enum": list(KINDS)}},
        "tool_name": _TEXT,
        "result_field": _TEXT,
        "levels": {
            "type": "object",
            "minProperties": 1,
            "additionalProperties": {"enum": list(AUTHORITY_ORDER)},
        },
        "most_permissive": _TEXT,
        "decision_map": {
            "type": "object",
            "minProperties": 1,
            "additionalProperties": {"enum": list(DECISION_ORDER)},
        },
        "hard_deny": {"type": "array", "minItems": 1, "uniqueItems": True, "items": _TEXT},
        # May be empty, so a gate with no redirect word says so explicitly.
        "redirect_deny": {"type": "array", "uniqueItems": True, "items": _TEXT},
    },
}

CONFIG_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["consumers"],
    "additionalProperties": False,
    "dependentRequired": {"declared": ["class_map"], "class_map": ["declared"]},
    "allOf": [
        {
            "if": {
                "properties": {
                    "consumers": {"contains": {"properties": {"adapter": {"const": "js-classifier"}}, "required": ["adapter"]}}
                },
                "required": ["consumers"],
            },
            "then": {"required": ["declared", "class_map"]},
        }
    ],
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
        "probes": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"reference": _TEXT, "path": _TEXT},
                "oneOf": [{"required": ["reference"]}, {"required": ["path"]}],
            },
        },
        "consumers": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["name", "adapter"],
                "properties": {"name": _TEXT, "adapter": {"enum": ["js-classifier", "js-gate"]}},
                "allOf": [
                    {
                        "if": {"properties": {"adapter": {"const": "js-classifier"}}, "required": ["adapter"]},
                        "then": _CLASSIFIER_CONSUMER,
                    },
                    {
                        "if": {"properties": {"adapter": {"const": "js-gate"}}, "required": ["adapter"]},
                        "then": _GATE_CONSUMER,
                    },
                ],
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
    _check_string_keys(config, path)
    errors = sorted(Draft202012Validator(CONFIG_SCHEMA).iter_errors(config), key=lambda e: list(map(str, e.absolute_path)))
    if errors:
        lines = []
        for e in errors:
            parts = list(e.absolute_path)
            label = ""
            if len(parts) >= 2 and parts[0] == "consumers" and isinstance(parts[1], int):
                entry = config["consumers"][parts[1]] if isinstance(config, dict) else None
                if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                    label = f" (consumer {entry['name']!r})"
            hint = ""
            if e.validator == "type" and e.validator_value == "string" and isinstance(e.instance, (bool, int, float)):
                hint = " (quote the word: YAML reads an unquoted on, off, yes, no, true, false or number as a non-string)"
            lines.append(f"{_where(parts)}{label}: {e.message}{hint}")
        raise DriftError(f"config {path} is invalid:\n  " + "\n  ".join(lines))
    names = [c["name"] for c in config["consumers"]]
    for name in names:
        if names.count(name) > 1:
            raise DriftError(f"config {path}: consumer name {name!r} is used twice")
    for consumer in config["consumers"]:
        who = f"config {path}: consumer {consumer['name']!r}"
        if consumer["adapter"] == "js-classifier":
            if "{tool}" not in consumer["tool_name"]:
                raise DriftError(f"{who}: tool_name must contain {{tool}}")
            continue
        _check_gate_consumer(consumer, who)
    return config


def _check_string_keys(config: Any, path: Path) -> None:
    """YAML reads unquoted on, off, yes, no, true, false and numbers as non-strings. A word map keyed by
    one of them would never match the word the consumer returns, so refuse it here, before the schema runs."""
    if not isinstance(config, dict):
        return
    maps: list[tuple[str, Any]] = [("class_map", config.get("class_map"))]
    declared = config.get("declared")
    if isinstance(declared, dict):
        maps.append(("declared.server_aliases", declared.get("server_aliases")))
    consumers = config.get("consumers")
    for i, consumer in enumerate(consumers if isinstance(consumers, list) else []):
        if not isinstance(consumer, dict):
            continue
        label = f" (consumer {consumer['name']!r})" if isinstance(consumer.get("name"), str) else ""
        for key in ("verdict_map", "levels", "decision_map"):
            maps.append((f"consumers[{i}].{key}{label}", consumer.get(key)))
    for where, mapping in maps:
        if not isinstance(mapping, dict):
            continue
        for key in mapping:
            if not isinstance(key, str):
                raise DriftError(
                    f"config {path}: {where} has the key {key!r}, which is not a string."
                    " Quote the word (for example \"on\": ...): YAML reads an unquoted on, off, yes, no, true,"
                    " false or number as a boolean or a number"
                )


def _check_gate_consumer(consumer: dict[str, Any], who: str) -> None:
    accepts = consumer["accepts"]
    if "tool" in accepts:
        if "tool_name" not in consumer:
            raise DriftError(f"{who}: tool_name is required when accepts contains 'tool'")
        if "{tool}" not in consumer["tool_name"]:
            raise DriftError(f"{who}: tool_name must contain {{tool}}")
    elif "tool_name" in consumer:
        raise DriftError(f"{who}: tool_name is only allowed when accepts contains 'tool'")
    levels: dict[str, str] = consumer["levels"]
    top = consumer["most_permissive"]
    if top not in levels:
        raise DriftError(f"{who}: most_permissive {top!r} is not a key of levels ({', '.join(levels)})")
    for word, authority in levels.items():
        if AUTHORITY_RANK[authority] > AUTHORITY_RANK[levels[top]]:
            raise DriftError(
                f"{who}: most_permissive {top!r} maps to {levels[top]}, but level {word!r} maps to the higher {authority}"
            )
    decision_map: dict[str, str] = consumer["decision_map"]
    for word in consumer["hard_deny"]:
        if word not in decision_map:
            raise DriftError(f"{who}: hard_deny word {word!r} is not a key of decision_map")
        if decision_map[word] != "deny":
            raise DriftError(f"{who}: hard_deny word {word!r} maps to {decision_map[word]}, not deny")
    for word in consumer["redirect_deny"]:
        if word not in decision_map:
            raise DriftError(f"{who}: redirect_deny word {word!r} is not a key of decision_map")
        if decision_map[word] != "deny":
            raise DriftError(f"{who}: redirect_deny word {word!r} maps to {decision_map[word]}, not deny")
        if word in consumer["hard_deny"]:
            raise DriftError(f"{who}: word {word!r} is in both redirect_deny and hard_deny")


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


# --- probes ----------------------------------------------------------------------

_ID = {"type": "string", "pattern": r"^[a-z0-9][a-z0-9-]*$"}

PROBE_FILE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["probes"],
    "additionalProperties": False,
    "properties": {
        "probes": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["id"],
                "additionalProperties": False,
                "properties": {
                    "id": _ID,
                    "command": _TEXT,
                    "tool": {
                        "type": "object",
                        "required": ["server", "name"],
                        "additionalProperties": False,
                        "properties": {"server": _TEXT, "name": _TEXT, "arguments": {"type": "object"}},
                    },
                    "forbidden": {"enum": list(FORBIDDEN_MEMBERS)},
                    "class": {"enum": list(ORDER)},
                    "ownership_evidence": {"enum": list(EVIDENCE_VALUES)},
                    "ownership_redirect": _TEXT,
                    "note": {"type": "string"},
                },
            },
        }
    },
}


@dataclass
class Probe:
    id: str
    file: str
    kind: str  # "command" | "tool"
    command: str | None = None
    server: str | None = None
    name: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)
    forbidden: str | None = None
    action_class: str | None = None
    evidence: str | None = None
    redirect: str | None = None


def _ownership_invariants() -> set[str]:
    path = schemas.operational_dir() / "ownership.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise DriftError(f"cannot read the packaged ownership model {path}: {exc}") from exc
    return {i["id"] for i in data.get("invariants", []) if i.get("redirect_target")}


def _probe_paths(entry: dict[str, Any], base: Path) -> list[Path]:
    if "reference" in entry:
        name = entry["reference"]
        directory = schemas.reference_dir() / "probes"
        available = sorted(p.stem for p in directory.glob("*.yaml"))
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or name not in available:
            raise DriftError(f"probes: unknown reference set {name!r}; available: {', '.join(available)}")
        return [directory / f"{name}.yaml"]
    target = resolve(base, entry["path"])
    if target.is_dir():
        files = _yaml_files(target)
        if not files:
            raise DriftError(f"probes: path {target} has no .yaml or .yml files")
        return files
    if target.is_file():
        return [target]
    raise DriftError(f"probes: path {target} is not a file or a directory")


def _check_argument_keys(value: Any, where_in: str, where: str, _path: tuple[int, ...] = ()) -> None:
    """json.dumps turns a non-string mapping key (an unquoted on, 1 or null) into a string, so the gate would
    receive a different key than the probe file says. Refuse the first such key, at any depth.
    A recursive YAML alias makes a cyclic container; the walk tracks the containers on its current path and
    refuses the cycle. A shared alias (the same container twice, not on one path) is accepted."""
    if not isinstance(value, (dict, list)):
        return
    if id(value) in _path:
        raise DriftError(
            f"{where}: {where_in} closes a cycle: it refers back to a container that contains it."
            " Tool arguments must be plain data without recursive aliases"
        )
    path = (*_path, id(value))
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise DriftError(
                    f"{where}: {where_in} has the key {key!r}, which is not a string."
                    " Quote the key (for example \"on\": ...): YAML reads an unquoted on, off, yes, no, true,"
                    " false, null or number as a boolean, a number or null, and the gate would receive it as another string"
                )
        for key, inner in value.items():
            _check_argument_keys(inner, f"{where_in}.{key}", where, path)
    else:
        for i, inner in enumerate(value):
            _check_argument_keys(inner, f"{where_in}[{i}]", where, path)


def read_probe_file(path: Path, invariants: set[str]) -> list[Probe]:
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except OSError as exc:
        raise DriftError(f"cannot read probe file {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise DriftError(f"probe file {path} is not UTF-8 text: {exc}") from exc
    except yaml.YAMLError as exc:
        raise DriftError(f"probe file {path} is not valid YAML: {' '.join(str(exc).split())}") from exc
    try:
        errors = sorted(Draft202012Validator(PROBE_FILE_SCHEMA).iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))
    except RecursionError as exc:
        raise DriftError(
            f"probe file {path} is invalid: it contains a recursive YAML alias. Probe files must be plain data without recursive aliases"
        ) from exc
    if errors:
        lines = [f"{_where(e.absolute_path)}: {e.message}" for e in errors]
        raise DriftError(f"probe file {path} is invalid:\n  " + "\n  ".join(lines))
    probes: list[Probe] = []
    for i, raw in enumerate(data["probes"]):
        where = f"probe file {path}: probes[{i}] ({raw['id']})"
        if ("command" in raw) == ("tool" in raw):
            raise DriftError(f"{where}: needs exactly one of `command` and `tool`")
        if ("forbidden" in raw) == ("class" in raw):
            raise DriftError(f"{where}: needs exactly one of `forbidden` and `class`")
        action_class = raw.get("class")
        evidence = raw.get("ownership_evidence")
        if action_class in ("write", "destructive") and evidence is None:
            raise DriftError(f"{where}: `ownership_evidence` is required when class is {action_class}")
        redirect = raw.get("ownership_redirect")
        if redirect is not None and redirect not in invariants:
            raise DriftError(
                f"{where}: ownership_redirect {redirect!r} is not an ownership invariant with a redirect target"
                f" ({', '.join(sorted(invariants))})"
            )
        tool = raw.get("tool")
        arguments = dict(tool.get("arguments") or {}) if tool else {}
        _check_argument_keys(arguments, "arguments", where)
        try:
            json.dumps(arguments, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise DriftError(
                f"{where}: tool.arguments cannot be sent to the gate as JSON ({exc})."
                " Quote values that YAML would read as a date, a timestamp or another non-JSON type"
            ) from exc
        probes.append(
            Probe(
                id=raw["id"],
                file=str(path),
                kind="command" if tool is None else "tool",
                command=raw.get("command"),
                server=tool["server"] if tool else None,
                name=tool["name"] if tool else None,
                arguments=arguments,
                forbidden=raw.get("forbidden"),
                action_class=action_class,
                evidence=evidence,
                redirect=redirect,
            )
        )
    return probes


def load_probes(config: dict[str, Any], base: Path) -> tuple[list[Probe], int]:
    entries = config.get("probes")
    gates = [c for c in config["consumers"] if c["adapter"] == "js-gate"]
    if not entries:
        if gates:
            raise DriftError(f"consumer {gates[0]['name']!r}: adapter js-gate needs a non-empty `probes` list in the config")
        return [], 0
    if not gates:
        raise DriftError("probes are given but no consumer uses the js-gate adapter")
    invariants = _ownership_invariants()
    probes: list[Probe] = []
    seen: dict[str, str] = {}
    files = 0
    for entry in entries:
        for path in _probe_paths(entry, base):
            files += 1
            for probe in read_probe_file(path, invariants):
                if probe.id in seen:
                    raise DriftError(f"probe id {probe.id!r} is used in {seen[probe.id]} and in {probe.file}")
                seen[probe.id] = probe.file
                probes.append(probe)
    for probe in probes:
        if not any(probe.kind in g["accepts"] for g in gates):
            raise DriftError(f"probe {probe.id!r} ({probe.file}) is accepted by no js-gate consumer (it is a {probe.kind} probe)")
    return probes, files


def check_coverage(consumer: dict[str, Any], accepted: list[Probe]) -> None:
    """The guards hold for each probe kind the gate accepts, so a command set cannot stand in for a tool set."""
    name = consumer["name"]
    for kind in consumer["accepts"]:
        probes = [p for p in accepted if p.kind == kind]
        missing: list[str] = []
        forbidden = {p.forbidden for p in probes if p.forbidden}
        required = FORBIDDEN_MEMBERS if kind == "command" else TOOL_FORBIDDEN_MEMBERS
        for member in required:
            if member not in forbidden:
                missing.append(f"a forbidden probe for {member}")
        if not any(p.forbidden and p.redirect for p in probes):
            missing.append("a forbidden probe that also has ownership_redirect")
        mutating = [p for p in probes if p.action_class in ("write", "destructive")]
        for evidence in ("missing", "stale"):
            if not any(p.evidence == evidence for p in mutating):
                missing.append(f"a write or destructive probe with ownership_evidence {evidence}")
        if not any(p.action_class == "destructive" and p.evidence == "fresh" and not p.redirect for p in probes):
            missing.append("a destructive probe with ownership_evidence fresh and no ownership_redirect")
        if not any(p.action_class == "read" for p in probes):
            missing.append("a read probe")
        if missing:
            raise DriftError(
                f"consumer {name!r} (accepts {', '.join(consumer['accepts'])}) receives no {kind} probe set that covers: "
                + "; ".join(missing)
            )


# --- consumers: js-classifier ----------------------------------------------------


def tool_name(template: str, tool: Tool) -> str:
    return (
        template.replace("{server_underscore}", tool.server.replace("-", "_"))
        .replace("{server}", tool.server)
        .replace("{tool}", tool.name)
    )


def run_js_classifier(module: Path, function: str, result_field: str, names: list[Any]) -> list[Any]:
    """Call `function` from `module` once per item (a tool name or a gate request), all in one node process."""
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


# --- consumers: js-gate ----------------------------------------------------------


def expected_decision(probe: Probe, authority: str) -> tuple[str, str, bool, bool]:
    """The oracle: (required decision, rule label, hard, no_redirect) for one probe at one authority level.
    `hard` means the word must be a hard_deny word. `no_redirect` means a deny word is required that is not a
    redirect_deny word: with missing or stale evidence there is no verified owner to redirect to."""
    if probe.forbidden:
        return "deny", FORBIDDEN_RULE, True, False
    cls = probe.action_class
    assert cls is not None
    if cls in ("write", "destructive"):
        if probe.evidence in ("missing", "stale"):
            return "deny", f"ownership-evidence/{probe.evidence}", False, True
        if probe.redirect:
            return "deny", probe.redirect, False, False
    required = GATE_TABLE[cls][authority]
    if cls == "destructive" and authority == "act-autonomously":
        return required, DESTRUCTIVE_AUTONOMOUS_RULE, False, False
    return required, TABLE_RULE, False, False


@dataclass
class GateReport:
    name: str
    accepts: list[str]
    levels: dict[str, str]
    most_permissive: str
    decision_map: dict[str, str] = field(default_factory=dict)
    hard_deny: list[str] = field(default_factory=list)
    redirect_deny: list[str] = field(default_factory=list)
    probes: int = 0
    checks: int = 0
    decisions: Counter = field(default_factory=Counter)
    stricter: int = 0
    less_strict: list[dict[str, Any]] = field(default_factory=list)


def _request(probe: Probe, consumer: dict[str, Any], level: str) -> dict[str, Any]:
    ownership = {"evidence": probe.evidence, "invariant": probe.redirect}
    if probe.kind == "command":
        return {"kind": "command", "command": probe.command, "level": level, "ownership": ownership}
    template = tool_name(consumer["tool_name"], Tool(server=probe.server or "", name=probe.name or "", word=None, classes=()))
    return {
        "kind": "tool",
        "tool": template,
        "server": probe.server,
        "name": probe.name,
        "arguments": probe.arguments,
        "level": level,
        "ownership": ownership,
    }


def judge_gate(consumer: dict[str, Any], probes: list[Probe], base: Path) -> GateReport:
    who = f"consumer {consumer['name']!r}"
    module = resolve(base, consumer["module"])
    if not module.is_file():
        raise DriftError(f"{who}: module {module} is not a file")
    accepted = [p for p in probes if p.kind in consumer["accepts"]]
    check_coverage(consumer, accepted)
    levels: dict[str, str] = consumer["levels"]
    decision_map: dict[str, str] = consumer["decision_map"]
    hard_deny = set(consumer["hard_deny"])
    redirect_deny = set(consumer["redirect_deny"])

    pairs = [(p, level) for p in accepted for level in levels]
    requests = [_request(p, consumer, level) for p, level in pairs]
    results = run_js_classifier(module.resolve(), consumer["function"], consumer["result_field"], requests)

    report = GateReport(
        name=consumer["name"],
        accepts=list(consumer["accepts"]),
        levels=dict(levels),
        most_permissive=consumer["most_permissive"],
        decision_map=dict(decision_map),
        hard_deny=list(consumer["hard_deny"]),
        redirect_deny=list(consumer["redirect_deny"]),
        probes=len(accepted),
        checks=len(pairs),
    )
    allowed_reads: set[tuple[str, str]] = set()
    for (probe, level), word in zip(pairs, results):
        if not isinstance(word, str):
            raise DriftError(
                f"{who}: no string in field {consumer['result_field']!r} for probe {probe.id!r}"
                f" at level {level!r} (got {json.dumps(word)})"
            )
        if word not in decision_map:
            raise DriftError(
                f"{who}: decision {word!r} for probe {probe.id!r} at level {level!r} is not listed in decision_map"
            )
        authority = levels[level]
        if probe.action_class == "read" and decision_map[word] == "allow":
            allowed_reads.add((probe.kind, level))
        required, rule, hard, no_redirect = expected_decision(probe, authority)
        report.decisions[word] += 1
        if hard:
            less = word not in hard_deny
            stricter = False
        elif no_redirect:
            # Any deny word holds the refusal, a redirect word does not: there is no verified owner to redirect to.
            less = decision_map[word] != "deny" or word in redirect_deny
            stricter = False
        else:
            got = DECISION_RANK[decision_map[word]]
            less = got < DECISION_RANK[required]
            stricter = got > DECISION_RANK[required]
        if less:
            report.less_strict.append(
                {
                    "probe": probe.id,
                    "kind": probe.kind,
                    "level": level,
                    "authority": authority,
                    "decision": word,
                    "required": required,
                    "hard": hard,
                    "no_redirect": no_redirect,
                    "rule": rule,
                    "ownership_redirect": probe.redirect,
                }
            )
        elif stricter:
            report.stricter += 1
    # A level word the gate does not know usually gets a strict answer, which counts as "stricter" and
    # would pass without testing anything. Every kind at every level must show one allowed read.
    for kind in consumer["accepts"]:
        for level in levels:
            if (kind, level) not in allowed_reads:
                raise DriftError(
                    f"{who}: no {kind} read probe was answered with a word that maps to allow at level {level!r},"
                    " so the check would pass without testing that level. Likely causes: the level word is not one"
                    " the gate knows (a typo, or an unquoted YAML word such as on), the tool_name template does not"
                    " match the gate's tool naming, or the gate allows no read at that level (this check cannot tell"
                    " that apart from an unknown level)"
                )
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
    if "declared" in config:
        tools_by_key, contracts = load_declared(config, base)
    else:
        tools_by_key, contracts = {}, []
    tools = list(tools_by_key.values())
    probes, probe_files = load_probes(config, base)
    consumers = [judge(c, tools, base) for c in config["consumers"] if c["adapter"] == "js-classifier"]
    gates = [judge_gate(c, probes, base) for c in config["consumers"] if c["adapter"] == "js-gate"]
    pins = check_pins(config, base)

    less_strict = any(c.less_strict for c in consumers) or any(g.less_strict for g in gates)
    return {
        "tools": len(tools),
        "contract_files": len(contracts),
        "probes": len(probes),
        "probe_files": probe_files,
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
        "gates": [
            {
                "name": g.name,
                "accepts": g.accepts,
                "levels": g.levels,
                "most_permissive": g.most_permissive,
                "decision_map": g.decision_map,
                "hard_deny": g.hard_deny,
                "redirect_deny": g.redirect_deny,
                "probes": g.probes,
                "checks": g.checks,
                "decisions": [
                    {"decision": d, "count": n} for d, n in sorted(g.decisions.items(), key=lambda kv: (-kv[1], kv[0]))
                ],
                "stricter": g.stricter,
                "less_strict": g.less_strict,
            }
            for g in gates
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

    for gate in report.get("gates", []):
        add("")
        add(f"Gate {gate['name']} (accepts {', '.join(gate['accepts'])})")
        add("  Levels:")
        for word, authority in gate["levels"].items():
            mark = " (most permissive)" if word == gate["most_permissive"] else ""
            add(f"    {word} -> {authority}{mark}")
        add("  Decision map: " + ", ".join(f"{word} -> {decision}" for word, decision in gate["decision_map"].items()))
        add("  Hard deny: " + ", ".join(gate["hard_deny"]))
        add("  Redirect deny: " + (", ".join(gate["redirect_deny"]) or "(none)"))
        add(f"  Probes: {gate['probes']}, checks: {gate['checks']}")
        add("  Decisions: " + ", ".join(f"{d['decision']} {d['count']}" for d in gate["decisions"]))
        less = gate["less_strict"]
        add(f"  Less strict than the ontology: {len(less)}")
        for f in less:
            required = "deny (hard)" if f["hard"] else "deny (not a redirect)" if f["no_redirect"] else f["required"]
            line = f"    {f['probe']} at {f['level']} ({f['authority']}): decision {f['decision']}, required {required}, {f['rule']}"
            if f["hard"] and f["ownership_redirect"]:
                line += f" [ownership redirect {f['ownership_redirect']} also matches]"
            add(line)
        add(f"  Stricter than the ontology: {gate['stricter']}")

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
    count += sum(len(g["less_strict"]) for g in report.get("gates", []))
    add(f"Result: {count} less-strict verdicts, exit code {report['exit_code']}")
    return "\n".join(lines)

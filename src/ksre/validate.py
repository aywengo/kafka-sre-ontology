"""`ksre validate`: schema checks plus the reference checks a schema cannot express."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from jsonschema import ValidationError

from . import schemas

MAX_MESSAGE = 200


@dataclass(frozen=True)
class Problem:
    path: str
    where: str
    message: str

    def __str__(self) -> str:
        if self.where:
            return f"{self.path}: {self.where}: {self.message}"
        return f"{self.path}: {self.message}"


@dataclass
class Term:
    id: str
    name: str
    label: str
    members: dict[str, str] = field(default_factory=dict)  # name -> label
    rules: set[str] = field(default_factory=set)
    fields: set[str] = field(default_factory=set)


@dataclass
class Result:
    problems: list[Problem]
    terms: dict[str, Term]
    definition_files: int = 0
    mapping_files: int = 0
    mapping_rows: int = 0


def short_name(identifier: str) -> str:
    """Last segment of an id: ksre:action-class -> action-class, ksre:action-class/R2 -> R2."""
    return identifier.rsplit("/", 1)[-1].split(":", 1)[-1]


def location(parts: Iterable[Any]) -> str:
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{part}" if out else str(part)
    return out


def yaml_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.iterdir() if p.is_file() and p.suffix in (".yaml", ".yml"))


def load_yaml(path: Path, problems: list[Problem]) -> Any:
    """Parse one YAML file. Returns None, with a problem recorded, when that fails."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        problems.append(Problem(str(path), "", f"cannot read YAML: {one_line(str(exc))}"))
        return None
    if data is None:
        problems.append(Problem(str(path), "", "file is empty"))
    return data


def one_line(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MAX_MESSAGE else text[: MAX_MESSAGE - 3] + "..."


def schema_message(error: ValidationError) -> str:
    if error.validator == "oneOf" and all(
        set(sub) == {"required"} for sub in error.validator_value
    ):
        names = ", ".join(sub["required"][0] for sub in error.validator_value)
        return f"needs exactly one of {names}"
    if error.validator == "oneOf":
        return f"{one_line(repr(error.instance))} is not a string, a list of strings or null"
    if error.validator == "pattern" and error.validator_value == schemas.load(schemas.DEFINITIONS)["$defs"]["id"]["pattern"]:
        return f"{one_line(repr(error.instance))} is not a full id (namespace:term, then optional /segment parts)"
    return one_line(error.message)


def schema_problems(path: Path, data: Any, schema_name: str) -> list[Problem]:
    validator = schemas.validator(schema_name)
    errors = sorted(validator.iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))
    return [Problem(str(path), location(e.absolute_path), schema_message(e)) for e in errors]


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


# --- definitions -----------------------------------------------------------------


def check_definitions(docs: list[tuple[Path, dict[str, Any]]]) -> tuple[list[Problem], dict[str, Term]]:
    problems: list[Problem] = []
    terms: dict[str, Term] = {}
    seen_ids: dict[str, str] = {}
    seen_questions: dict[str, str] = {}
    tables: list[tuple[Path, str, Term, dict[str, Any]]] = []
    # Full-id references to other terms, resolved once every file has been read:
    # (path, where, value, what it must name).
    full_refs: list[tuple[Path, str, str, str]] = []
    ids = FullIds()

    def claim(identifier: str, path: Path, where: str) -> None:
        here = f"{path}: {where}"
        if identifier in seen_ids:
            problems.append(Problem(str(path), where, f"id {identifier} is already used at {seen_ids[identifier]}"))
        else:
            seen_ids[identifier] = here

    for path, doc in docs:
        for ti, raw in enumerate(doc.get("terms", [])):
            at = f"terms[{ti}]"
            claim(raw["id"], path, f"{at}.id")
            term = Term(id=raw["id"], name=short_name(raw["id"]), label=raw["label"])
            ids.terms[term.id] = term
            if term.name in terms:
                problems.append(Problem(str(path), f"{at}.id", f"term name {term.name!r} is already used by {terms[term.name].id}"))
            else:
                terms[term.name] = term

            for kind in ("members", "stage_members"):
                for mi, member in enumerate(raw.get(kind, [])):
                    where = f"{at}.{kind}[{mi}].id"
                    claim(member["id"], path, where)
                    ids.members.add(member["id"])
                    if kind != "members":
                        continue
                    name = short_name(member["id"])
                    if name in term.members:
                        problems.append(Problem(str(path), where, f"member name {name!r} is used twice in term {term.name!r}"))
                    term.members[name] = member["label"]

            for ri, rule in enumerate(raw.get("rules", [])):
                where = f"{at}.rules[{ri}].id"
                claim(rule["id"], path, where)
                ids.rules.add(rule["id"])
                name = short_name(rule["id"])
                if name in term.rules:
                    problems.append(Problem(str(path), where, f"rule name {name!r} is used twice in term {term.name!r}"))
                term.rules.add(name)

            for fi, fld in enumerate(raw.get("fields", [])):
                if fld["name"] in term.fields:
                    problems.append(Problem(str(path), f"{at}.fields[{fi}].name", f"field {fld['name']!r} is used twice in term {term.name!r}"))
                term.fields.add(fld["name"])

            for oi, entry in enumerate(raw.get("ordered", [])):
                if entry not in term.members:
                    problems.append(Problem(str(path), f"{at}.ordered[{oi}]", not_a_member(entry, term)))

            for qi, req in enumerate(raw.get("requires", [])):
                if req["member"] not in term.members:
                    problems.append(Problem(str(path), f"{at}.requires[{qi}].member", not_a_member(req["member"], term)))
                if "max_action_class" in req:
                    full_refs.append((path, f"{at}.requires[{qi}].max_action_class", req["max_action_class"], "member"))

            if "table" in raw:
                tables.append((path, at, term, raw["table"]))

        for qi, question in enumerate(doc.get("open_questions", [])):
            where = f"open_questions[{qi}].id"
            if question["id"] in seen_questions:
                problems.append(Problem(str(path), where, f"question id {question['id']!r} is already used at {seen_questions[question['id']]}"))
            else:
                seen_questions[question["id"]] = f"{path}: {where}"
            if "about" in question:
                full_refs.append((path, f"open_questions[{qi}].about", question["about"], "term, member or rule"))

    for path, where, value, what in full_refs:
        known = ids.members if what == "member" else ids.all()
        if value not in known:
            problems.append(Problem(str(path), where, f"{value!r} is not the full id of an existing {what}{full_id_hint(value, known)}"))

    for path, at, term, table in tables:
        problems.extend(check_table(path, at, term, table, ids))

    return problems, terms


@dataclass
class FullIds:
    """Every full id in the definitions, by what it names."""

    terms: dict[str, Term] = field(default_factory=dict)
    members: set[str] = field(default_factory=set)  # members and stage members
    rules: set[str] = field(default_factory=set)

    def all(self) -> set[str]:
        return set(self.terms) | self.members | self.rules


def full_id_hint(value: str, known: Iterable[str]) -> str:
    """When a short name was written where a full id belongs, name the full id."""
    last = short_name(value)
    matches = sorted(k for k in known if short_name(k) == last and k != value)
    return f" (use the full id: {matches[0]!r})" if len(matches) == 1 else ""


def not_a_member(name: str, term: Term) -> str:
    return f"{name!r} is not a member of term {term.name!r}{hint(name, term.members)}"


def check_table(path: Path, at: str, term: Term, table: dict[str, Any], ids: FullIds) -> list[Problem]:
    """A table names its row and column terms by full id. Row keys are members of the
    rows term, column keys members of the columns term, cells members of the owning
    term, and every row member crossed with every column member has a cell."""
    problems: list[Problem] = []
    where = f"{at}.table"
    axes: dict[str, Term | None] = {}
    for axis in ("rows", "columns"):
        axes[axis] = ids.terms.get(table[axis])
        if axes[axis] is None:
            problems.append(
                Problem(str(path), f"{where}.{axis}", f"{table[axis]!r} is not the full id of an existing term{full_id_hint(table[axis], ids.terms)}")
            )
    rows_term, columns_term = axes["rows"], axes["columns"]
    cells: dict[str, dict[str, str]] = table["cells"]

    for row_key, row in cells.items():
        if rows_term is not None and row_key not in rows_term.members:
            problems.append(Problem(str(path), f"{where}.cells.{row_key}", f"row key {not_a_member(row_key, rows_term)}"))
        for col_key, cell in row.items():
            if columns_term is not None and col_key not in columns_term.members:
                problems.append(Problem(str(path), f"{where}.cells.{row_key}.{col_key}", f"column key {not_a_member(col_key, columns_term)}"))
            if cell not in term.members:
                problems.append(Problem(str(path), f"{where}.cells.{row_key}.{col_key}", f"cell {not_a_member(cell, term)}"))

    if rows_term is not None and columns_term is not None:
        for row_member in rows_term.members:
            if row_member not in cells:
                problems.append(Problem(str(path), f"{where}.cells", f"no row for member {row_member!r} of term {rows_term.name!r}"))
                continue
            for col_member in columns_term.members:
                if col_member not in cells[row_member]:
                    problems.append(
                        Problem(str(path), f"{where}.cells.{row_member}", f"no cell for member {col_member!r} of term {columns_term.name!r}")
                    )
    return problems


def hint(value: str, named: dict[str, str] | set[str]) -> str:
    """Explain the two usual mistakes: a label instead of an id, or a whole id."""
    if isinstance(named, dict):
        for name, label in named.items():
            if value.casefold() == label.casefold() and value != name:
                return f" (that is a label; use {name!r})"
    short = short_name(value)
    if short != value and short in named:
        return f" (use the last segment of the id: {short!r})"
    return ""


# --- mappings --------------------------------------------------------------------


def check_mapping(path: Path, doc: dict[str, Any], terms: dict[str, Term]) -> list[Problem]:
    problems: list[Problem] = []
    labels = {name: t.label for name, t in terms.items()}
    for ri, row in enumerate(doc.get("rows", [])):
        at = f"rows[{ri}]"
        term = terms.get(row["term"])
        if term is None:
            problems.append(Problem(str(path), f"{at}.term", f"unknown term {row['term']!r}{hint(row['term'], labels)}"))
            continue
        for kind, known in (("member", term.members), ("field", term.fields), ("rule", term.rules)):
            if kind not in row:
                continue
            for value in as_list(row[kind]):
                if value not in known:
                    problems.append(Problem(str(path), f"{at}.{kind}", f"unknown {kind} {value!r} of term {term.name!r}{hint(value, known)}"))
    return problems


# --- entry point -----------------------------------------------------------------


def run(definitions: Path, mappings: Path | None) -> Result:
    problems: list[Problem] = []

    if definitions.is_dir():
        def_paths = yaml_files(definitions)
        if not def_paths:
            problems.append(Problem(str(definitions), "", "no .yaml or .yml files found"))
    elif definitions.is_file():
        def_paths = [definitions]
    else:
        problems.append(Problem(str(definitions), "", "no such file or directory"))
        def_paths = []

    docs: list[tuple[Path, dict[str, Any]]] = []
    definitions_ok = bool(def_paths)
    for path in def_paths:
        data = load_yaml(path, problems)
        if data is None:
            definitions_ok = False
            continue
        found = schema_problems(path, data, schemas.DEFINITIONS)
        problems.extend(found)
        if found:
            definitions_ok = False
        else:
            docs.append((path, data))

    def_problems, terms = check_definitions(docs)
    problems.extend(def_problems)
    result = Result(problems=problems, terms=terms, definition_files=len(def_paths))

    if mappings is None:
        return result
    if not mappings.is_dir():
        problems.append(Problem(str(mappings), "", "not a directory"))
        return result

    map_paths = yaml_files(mappings)
    if not map_paths:
        problems.append(Problem(str(mappings), "", "no .yaml or .yml files found"))
    result.mapping_files = len(map_paths)
    for path in map_paths:
        data = load_yaml(path, problems)
        if data is None:
            continue
        found = schema_problems(path, data, schemas.MAPPING)
        problems.extend(found)
        if found:
            continue
        result.mapping_rows += len(data["rows"])
        if definitions_ok:
            problems.extend(check_mapping(path, data, terms))

    if map_paths and not definitions_ok:
        problems.append(Problem(str(mappings), "", "mapping references were not checked because the definitions have problems"))
    return result

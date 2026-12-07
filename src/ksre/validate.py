"""`ksre validate`: schema checks plus the reference checks a schema cannot express."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from jsonschema import ValidationError

from . import config_invariants, parity, schemas
from ._yaml import UniqueKeyLoader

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
    operational_files: int = 0
    parity_cases: int = 0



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
    """Parse one YAML file. Returns None, with a problem recorded, when that fails or a mapping key repeats."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.load(handle, Loader=UniqueKeyLoader)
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
    problems: list[Problem] = []
    for e in errors:
        if e.validator == "oneOf" and e.context:
            deep_errors = [c for c in e.context if c.path]
            if deep_errors:
                for c in deep_errors:
                    problems.append(Problem(str(path), location(c.absolute_path), schema_message(c)))
                continue
        problems.append(Problem(str(path), location(e.absolute_path), schema_message(e)))
    return problems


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


# --- operational -----------------------------------------------------------------


def check_parent_cycles(resources: list[dict[str, Any]], path: Path) -> list[Problem]:
    problems: list[Problem] = []
    parent_map = {r["id"]: r.get("parent_resource") for r in resources}
    for start_id in parent_map:
        visited = set()
        curr = start_id
        while curr:
            if curr in visited:
                problems.append(
                    Problem(str(path), f"resource {start_id!r}", f"cycle detected in parent_resource chain involving {curr!r}")
                )
                break
            visited.add(curr)
            curr = parent_map.get(curr)
    return problems


def _load_bundled_collector_ids() -> set[str]:
    try:
        import yaml
        p = schemas.operational_dir() / "collectors.yaml"
        if p.is_file():
            with open(p, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                return {c["id"] for c in doc.get("collectors", []) if "id" in c}
    except Exception:
        pass
    return set()


def _load_bundled_collector_telemetry() -> dict[str, set[str]]:
    try:
        import yaml
        p = schemas.operational_dir() / "collectors.yaml"
        if p.is_file():
            with open(p, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                return {
                    c["id"]: set(c.get("emits_telemetry_types", []))
                    for c in doc.get("collectors", [])
                    if "id" in c
                }
    except Exception:
        pass
    return {}


def _load_bundled_invariant_ids() -> set[str]:
    try:
        import yaml
        p = schemas.operational_dir() / "ownership.yaml"
        if p.is_file():
            with open(p, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                return {i["id"] for i in doc.get("invariants", []) if "id" in i}
    except Exception:
        pass
    return set()


def _load_bundled_action_ids() -> set[str]:
    try:
        import yaml
        p = schemas.operational_dir() / "actions.yaml"
        if p.is_file():
            with open(p, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                return {a["id"] for a in doc.get("actions", []) if "id" in a}
    except Exception:
        pass
    return set()


def _load_bundled_action_classes() -> set[str]:
    try:
        import yaml
        p = schemas.definitions_dir() / "safety.yaml"
        if p.is_file():
            with open(p, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
                for term in doc.get("terms", []):
                    if term.get("id") == "ksre:action-class":
                        tid = term["id"]
                        return {f"{tid}/{m}" for m in term.get("members", [])}
    except Exception:
        pass
    return set()


def _load_bundled_term_members(term_id: str) -> set[str]:
    """Full member ids of one term of the bundled definitions, or an empty set."""
    try:
        for name in ("verification.yaml", "safety.yaml"):
            p = schemas.definitions_dir() / name
            if not p.is_file():
                continue
            with open(p, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
            for term in doc.get("terms", []):
                if term.get("id") == term_id:
                    return {m["id"] for m in term.get("members", []) if "id" in m}
    except Exception:
        pass
    return set()


def term_member_ids(terms: dict[str, Term], term_id: str) -> set[str]:
    """Full member ids of one term of the supplied definitions, or an empty set."""
    term = terms.get(short_name(term_id))
    if term is None or term.id != term_id:
        return set()
    return {f"{term.id}/{m}" for m in term.members}


def check_ownership(
    path: Path,
    doc: dict[str, Any],
    seen_resource_ids: set[str] | None = None,
    seen_invariant_ids: set[str] | None = None,
) -> list[Problem]:
    problems: list[Problem] = []
    tier_ids = {t["id"] for t in doc.get("tiers", [])}
    resource_ids = {r["id"] for r in doc.get("resources", [])}

    if seen_resource_ids is None:
        seen_resource_ids = set()
    if seen_invariant_ids is None:
        seen_invariant_ids = set()

    for ri, res in enumerate(doc.get("resources", [])):
        at = f"resources[{ri}]"
        rid = res.get("id")
        if rid:
            if rid in seen_resource_ids:
                problems.append(Problem(str(path), f"{at}.id", f"duplicate resource id {rid!r}"))
            else:
                seen_resource_ids.add(rid)

        if res.get("tier") not in tier_ids:
            problems.append(Problem(str(path), f"{at}.tier", f"unknown tier {res.get('tier')!r}"))
        parent = res.get("parent_resource")
        if parent and parent not in resource_ids:
            problems.append(Problem(str(path), f"{at}.parent_resource", f"unknown parent_resource {parent!r}"))
        reconciler = res.get("reconciled_by")
        if res.get("requires_reconciler_evidence") is True and not (isinstance(reconciler, str) and reconciler.strip()):
            problems.append(
                Problem(str(path), f"{at}.requires_reconciler_evidence", "requires_reconciler_evidence needs a non-empty reconciled_by")
            )

    problems.extend(check_parent_cycles(doc.get("resources", []), path))

    for ii, inv in enumerate(doc.get("invariants", [])):
        at = f"invariants[{ii}]"
        iid = inv.get("id")
        if iid:
            if iid in seen_invariant_ids:
                problems.append(Problem(str(path), f"{at}.id", f"duplicate invariant id {iid!r}"))
            else:
                seen_invariant_ids.add(iid)

        if inv.get("target_resource") not in resource_ids:
            problems.append(
                Problem(str(path), f"{at}.target_resource", f"unknown target_resource {inv.get('target_resource')!r}")
            )
        redirect = inv.get("redirect_target")
        if redirect and redirect not in resource_ids:
            problems.append(
                Problem(str(path), f"{at}.redirect_target", f"unknown redirect_target {redirect!r}")
            )

    return problems


def check_collectors(
    path: Path,
    doc: dict[str, Any],
    known_action_classes: set[str],
    seen_collector_ids: set[str] | None = None,
) -> tuple[list[Problem], set[str]]:
    problems: list[Problem] = []
    collector_ids: set[str] = set()
    if seen_collector_ids is None:
        seen_collector_ids = set()

    for ci, col in enumerate(doc.get("collectors", [])):
        at = f"collectors[{ci}]"
        cid = col["id"]
        if cid in seen_collector_ids:
            problems.append(Problem(str(path), f"{at}.id", f"duplicate collector id {cid!r}"))
        else:
            seen_collector_ids.add(cid)
        collector_ids.add(cid)

        act_class = col.get("action_class")
        if known_action_classes and act_class not in known_action_classes:
            problems.append(
                Problem(
                    str(path),
                    f"{at}.action_class",
                    f"action_class {act_class!r} is not a valid member of ksre:action-class",
                )
            )
    return problems, collector_ids


def check_facts(path: Path, facts: list[dict[str, Any]], known_collector_ids: set[str]) -> list[Problem]:
    problems: list[Problem] = []
    for fi, fact in enumerate(facts):
        at = f"facts[{fi}]" if len(facts) > 1 else "facts[0]"
        col_id = fact.get("evidence_ref", {}).get("collector_id")
        if not col_id or col_id not in known_collector_ids:
            problems.append(
                Problem(str(path), f"{at}.evidence_ref.collector_id", f"unknown collector_id {col_id!r}")
            )
    return problems


def check_config_invariants(
    path: Path,
    doc: dict[str, Any],
    known_categories: set[str],
    known_verdicts: set[str],
    known_contexts: set[str],
    seen_rule_ids: set[str] | None = None,
) -> list[Problem]:
    """Reference checks for a config-invariants file.

    known_verdicts and known_contexts hold the short member names, because payloads use
    the short words. known_categories holds full ids. An empty set means the term is not
    known at all: one Problem says so, and the checks that need it are skipped.
    """
    problems: list[Problem] = []
    if seen_rule_ids is None:
        seen_rule_ids = set()
    if not (known_categories and known_verdicts and known_contexts):
        problems.append(Problem(str(path), "", "cannot check config invariants against the verification terms: verification terms not found"))

    for ri, rule in enumerate(doc.get("config_invariants", [])):
        at = f"config_invariants[{ri}]"
        rid = rule["id"]
        if rid in seen_rule_ids:
            problems.append(Problem(str(path), f"{at}.id", f"duplicate config invariant id {rid!r}"))
        else:
            seen_rule_ids.add(rid)

        category = rule.get("category")
        if known_categories and category not in known_categories:
            problems.append(
                Problem(str(path), f"{at}.category", f"category {category!r} is not a member of ksre:violation-category")
            )

        for context, verdict in rule.get("verdict", {}).items():
            if known_contexts and context not in known_contexts:
                problems.append(
                    Problem(str(path), f"{at}.verdict.{context}", f"gate context {context!r} is not a member of ksre:gate-context")
                )
            if known_verdicts and verdict not in known_verdicts:
                problems.append(
                    Problem(
                        str(path),
                        f"{at}.verdict.{context}",
                        f"verdict {verdict!r} is not a member of ksre:verification-verdict",
                    )
                )

        expects = {example.get("expect") for example in rule.get("examples", [])}
        for needed in ("violation", "no-violation"):
            if needed not in expects:
                problems.append(Problem(str(path), f"{at}.examples", f"rule {rid!r} needs at least one example that expects {needed!r}"))

        for ei, example in enumerate(rule.get("examples", [])):
            try:
                got = config_invariants.evaluate_rule(rule, example.get("given", {}))
            except (ValueError, KeyError, TypeError) as exc:
                problems.append(
                    Problem(str(path), f"{at}.examples[{ei}]", f"example {example.get('name')!r} cannot be evaluated: {one_line(str(exc))}")
                )
                continue
            if got != example.get("expect"):
                problems.append(
                    Problem(
                        str(path),
                        f"{at}.examples[{ei}].expect",
                        f"example {example.get('name')!r} expects {example.get('expect')!r} but evaluates to {got!r}",
                    )
                )

    return problems


def check_parity(
    path: Path,
    doc: dict[str, Any],
    known_codes: set[str],
    known_verdicts: set[str],
    known_failure_modes: set[str],
    known_claim_statuses: set[str],
    seen_case_ids: set[str],
) -> list[Problem]:
    """Reference checks for a parity file. An empty known set means the term is not known and its check is skipped."""
    problems: list[Problem] = []

    def unknown(word: Any, known: set[str]) -> bool:
        return bool(known) and word not in known

    for ci, case in enumerate(doc.get("parity_cases", [])):
        at = f"parity_cases[{ci}]"
        cid = case["id"]
        if cid in seen_case_ids:
            problems.append(Problem(str(path), f"{at}.id", f"duplicate parity case id {cid!r}"))
        else:
            seen_case_ids.add(cid)
        given = case.get("input", {})
        if case["kind"] == "judge" and isinstance(given, dict) and unknown(given.get("deterministic_verdict"), known_verdicts):
            problems.append(
                Problem(str(path), f"{at}.input.deterministic_verdict", f"verdict {given.get('deterministic_verdict')!r} is not a member of ksre:verification-verdict")
            )
        expect = case["expect"]
        if "verdict" in expect and unknown(expect["verdict"], known_verdicts):
            problems.append(Problem(str(path), f"{at}.expect.verdict", f"verdict {expect['verdict']!r} is not a member of ksre:verification-verdict"))
        if "failure_mode" in expect and unknown(expect["failure_mode"], known_failure_modes):
            problems.append(
                Problem(str(path), f"{at}.expect.failure_mode", f"failure mode {expect['failure_mode']!r} is not a member of ksre:verifier-failure-mode")
            )
        if "claim_status" in expect and unknown(expect["claim_status"], known_claim_statuses):
            problems.append(
                Problem(str(path), f"{at}.expect.claim_status", f"claim status {expect['claim_status']!r} is not a member of ksre:claim-evidence-status")
            )
        if case["kind"] == "verifier-reply" and isinstance(given, dict) and "failure" in given and unknown(given["failure"], known_failure_modes):
            problems.append(
                Problem(str(path), f"{at}.input.failure", f"failure mode {given['failure']!r} is not a member of ksre:verifier-failure-mode")
            )
        for vi, code in enumerate(expect.get("violation_codes", [])):
            if code not in known_codes:
                problems.append(Problem(str(path), f"{at}.expect.violation_codes[{vi}]", f"unknown violation code {code!r}"))
        if expect.get("violation_codes", []) != sorted(expect.get("violation_codes", [])):
            problems.append(Problem(str(path), f"{at}.expect.violation_codes", "violation codes are not sorted"))
    return problems


def detect_operational_document_type(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None
    if "config_invariants" in data:
        return "config_invariants"
    if "tiers" in data or "resources" in data:
        return "ownership"
    if "collectors" in data:
        return "collectors"
    if "actions" in data:
        return "actions"
    if "symptoms" in data and "edges" in data:
        return "causal"
    if "facts" in data:
        return "facts_bundle"
    if "cases" in data:
        return "multi_case"
    if "target" in data and ("claim" in data or "observed_at" in data or "evidence_ref" in data or "id" in data):
        return "single_fact"
    return None


IDENTITY_TELEMETRY = "ksre:telemetry/kafka-cluster-identity"


def check_actions(
    path: Path,
    doc: dict[str, Any],
    known_action_classes: set[str],
    known_collector_ids: set[str],
    known_invariant_ids: set[str],
    seen_action_ids: set[str] | None = None,
    collector_telemetry: dict[str, set[str]] | None = None,
) -> tuple[list[Problem], set[str]]:
    problems: list[Problem] = []
    action_ids: set[str] = set()
    telemetry = collector_telemetry or {}
    if seen_action_ids is None:
        seen_action_ids = set()

    for ai, action in enumerate(doc.get("actions", [])):
        at = f"actions[{ai}]"
        aid = action["id"]
        if aid in seen_action_ids:
            problems.append(Problem(str(path), f"{at}.id", f"duplicate action id {aid!r}"))
        else:
            seen_action_ids.add(aid)
        action_ids.add(aid)
        act_class = action.get("action_class")

        if known_action_classes and act_class not in known_action_classes:
            problems.append(
                Problem(
                    str(path),
                    f"{at}.action_class",
                    f"action_class {act_class!r} is not a valid member of ksre:action-class",
                )
            )

        # Destructive approval invariant
        if act_class == "ksre:action-class/destructive" and not action.get("requires_human_approval"):
            problems.append(
                Problem(
                    str(path),
                    f"{at}.requires_human_approval",
                    f"destructive action {aid!r} must have requires_human_approval: true",
                )
            )

        # Lossless write vs destructive reversibility invariant (R5)
        rev = action.get("reversibility")
        if rev in ("requires_backup_restore", "permanent_data_loss") and act_class != "ksre:action-class/destructive":
            problems.append(
                Problem(
                    str(path),
                    f"{at}.reversibility",
                    f"action {aid!r} with reversibility {rev!r} must have action_class: ksre:action-class/destructive (got {act_class!r})",
                )
            )

        for ci, col in enumerate(action.get("required_collectors", [])):
            if col not in known_collector_ids:
                problems.append(
                    Problem(
                        str(path),
                        f"{at}.required_collectors[{ci}]",
                        f"unknown required_collector {col!r}",
                    )
                )

        identity_decl = (action.get("target_binding") or {}).get("cluster_identity")
        if isinstance(identity_decl, dict):
            at_ci = f"{at}.target_binding.cluster_identity"

            def emits_identity(col: Any) -> bool:
                return IDENTITY_TELEMETRY in telemetry.get(col, set())

            id_col = identity_decl.get("identity_collector")
            if id_col not in known_collector_ids:
                problems.append(
                    Problem(str(path), f"{at_ci}.identity_collector", f"unknown identity_collector {id_col!r}")
                )
            elif not emits_identity(id_col):
                problems.append(
                    Problem(
                        str(path),
                        f"{at_ci}.identity_collector",
                        f"identity_collector {id_col!r} does not emit {IDENTITY_TELEMETRY}",
                    )
                )
            if id_col not in action.get("required_collectors", []):
                problems.append(
                    Problem(
                        str(path),
                        f"{at_ci}.identity_collector",
                        f"identity_collector {id_col!r} must be one of the required_collectors of the action",
                    )
                )
            for bi, bcol in enumerate(identity_decl.get("bound_collectors", [])):
                if bcol not in known_collector_ids:
                    problems.append(
                        Problem(str(path), f"{at_ci}.bound_collectors[{bi}]", f"unknown bound_collector {bcol!r}")
                    )
                elif not emits_identity(bcol):
                    problems.append(
                        Problem(
                            str(path),
                            f"{at_ci}.bound_collectors[{bi}]",
                            f"bound_collector {bcol!r} does not emit {IDENTITY_TELEMETRY}",
                        )
                    )

        for ii, inv in enumerate(action.get("related_ownership_invariants", [])):
            if inv not in known_invariant_ids:
                problems.append(
                    Problem(
                        str(path),
                        f"{at}.related_ownership_invariants[{ii}]",
                        f"unknown related_ownership_invariant {inv!r}",
                    )
                )

    return problems, action_ids


def check_causal(
    path: Path,
    doc: dict[str, Any],
    known_collector_ids: set[str],
    known_action_ids: set[str],
    seen_node_ids: set[str] | None = None,
) -> list[Problem]:
    problems: list[Problem] = []
    if seen_node_ids is None:
        seen_node_ids = set()

    symptom_ids: set[str] = set()
    for si, s in enumerate(doc.get("symptoms", [])):
        sid = s["id"]
        if sid in seen_node_ids:
            problems.append(Problem(str(path), f"symptoms[{si}].id", f"duplicate node id {sid!r}"))
        else:
            seen_node_ids.add(sid)
        symptom_ids.add(sid)

    state_ids: set[str] = set()
    for sti, st in enumerate(doc.get("intermediate_states", [])):
        stid = st["id"]
        if stid in seen_node_ids:
            problems.append(Problem(str(path), f"intermediate_states[{sti}].id", f"duplicate node id {stid!r}"))
        else:
            seen_node_ids.add(stid)
        state_ids.add(stid)

    root_cause_ids: set[str] = set()
    for ri, r in enumerate(doc.get("root_causes", [])):
        rid = r["id"]
        if rid in seen_node_ids:
            problems.append(Problem(str(path), f"root_causes[{ri}].id", f"duplicate node id {rid!r}"))
        else:
            seen_node_ids.add(rid)
        root_cause_ids.add(rid)

    all_node_ids = symptom_ids | state_ids | root_cause_ids

    # Validate edges
    adj: dict[str, list[str]] = {nid: [] for nid in all_node_ids}

    for ei, edge in enumerate(doc.get("edges", [])):
        at = f"edges[{ei}]"
        src = edge.get("from")
        dst = edge.get("to")
        if src not in all_node_ids:
            problems.append(Problem(str(path), f"{at}.from", f"unknown node {src!r}"))
        if dst not in all_node_ids:
            problems.append(Problem(str(path), f"{at}.to", f"unknown node {dst!r}"))

        if src in all_node_ids and dst in all_node_ids:
            adj[src].append(dst)

        col = edge.get("verification_collector")
        if col and col not in known_collector_ids:
            problems.append(
                Problem(str(path), f"{at}.verification_collector", f"unknown verification_collector {col!r}")
            )

        for ai, act in enumerate(edge.get("prohibited_premature_actions", [])):
            if act not in known_action_ids:
                problems.append(
                    Problem(
                        str(path),
                        f"{at}.prohibited_premature_actions[{ai}]",
                        f"unknown prohibited_premature_action {act!r}",
                    )
                )

    # DAG cycle check via DFS
    visited: dict[str, int] = {}  # 0 = unvisited, 1 = visiting, 2 = visited

    def dfs(node: str, stack: list[str]) -> bool:
        visited[node] = 1
        stack.append(node)
        for neighbor in adj.get(node, []):
            if visited.get(neighbor) == 1:
                cycle_path = " -> ".join(stack[stack.index(neighbor):] + [neighbor])
                problems.append(
                    Problem(str(path), "edges", f"cycle detected in causal graph: {cycle_path}")
                )
                return True
            if visited.get(neighbor, 0) == 0:
                if dfs(neighbor, stack):
                    return True
        stack.pop()
        visited[node] = 2
        return False

    for node_id in all_node_ids:
        if visited.get(node_id, 0) == 0:
            dfs(node_id, [])

    return problems


def check_conformance_path(
    conformance: Path,
    result: Result,
    terms: dict[str, Term],
    rule_ids: set[str],
    rules: list[dict[str, Any]] | None = None,
) -> list[Problem]:
    """Schema-check and reference-check the parity files at a path (a file or a directory).

    Config cases run with rules when given (the rules validated through the operational input),
    and with the shipped rules otherwise."""
    problems: list[Problem] = []
    if conformance.is_dir():
        paths = yaml_files(conformance)
        if not paths:
            problems.append(Problem(str(conformance), "", "no .yaml or .yml files found"))
    elif conformance.is_file():
        paths = [conformance]
    else:
        problems.append(Problem(str(conformance), "", "no such file or directory"))
        paths = []

    def members(term_id: str, short: bool) -> set[str]:
        found = term_member_ids(terms, term_id) or _load_bundled_term_members(term_id)
        return {short_name(m) for m in found} if short else found

    categories = members("ksre:violation-category", False)
    known_codes = categories | (rule_ids or {r["id"] for r in config_invariants.load_rules()})
    known_verdicts = members("ksre:verification-verdict", True)
    known_modes = members("ksre:verifier-failure-mode", True)
    known_statuses = members("ksre:claim-evidence-status", True)
    seen_case_ids: set[str] = set()
    if not (categories and known_verdicts and known_modes and known_statuses):
        problems.append(Problem(str(conformance), "", "cannot check parity cases against the verification terms: verification terms not found"))
    for path in paths:
        data = load_yaml(path, problems)
        if data is None:
            continue
        found = schema_problems(path, data, schemas.PARITY)
        problems.extend(found)
        if found:
            continue
        result.parity_cases += len(data["parity_cases"])
        problems.extend(
            check_parity(path, data, known_codes, known_verdicts, known_modes, known_statuses, seen_case_ids)
        )
        for ci, case in enumerate(data["parity_cases"]):
            try:
                differences = parity.check_case(case, rules)
            except Exception as exc:  # noqa: BLE001 - a case the runner cannot run is a problem, not a crash
                differences = [f"cannot be run: {type(exc).__name__}"]
            for difference in differences:
                problems.append(Problem(str(path), f"parity_cases[{ci}]", f"{case['id']}: {difference}"))
    return problems


# --- entry point -----------------------------------------------------------------


def run(
    definitions: Path,
    mappings: Path | None,
    operational: Path | None = None,
    conformance: Path | None = None,
) -> Result:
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

    known_action_classes: set[str] = set()
    if "action-class" in terms:
        act_term = terms["action-class"]
        known_action_classes = {f"{act_term.id}/{m}" for m in act_term.members}

    known_collector_ids: set[str] = set()
    collector_telemetry: dict[str, set[str]] = {}
    known_invariant_ids: set[str] = set()
    known_action_ids: set[str] = set()

    seen_action_ids: set[str] = set()
    seen_collector_ids: set[str] = set()
    seen_resource_ids: set[str] = set()
    seen_invariant_ids: set[str] = set()
    seen_causal_nodes: set[str] = set()
    seen_rule_ids: set[str] = set()
    supplied_rules: list[dict[str, Any]] = []

    if operational is not None:
        if operational.is_dir():
            op_paths = yaml_files(operational)
            if not op_paths:
                problems.append(Problem(str(operational), "", "no .yaml or .yml files found"))
        elif operational.is_file():
            op_paths = [operational]
        else:
            problems.append(Problem(str(operational), "", "no such file or directory"))
            op_paths = []

        result.operational_files = len(op_paths)
        op_docs: list[tuple[Path, dict[str, Any]]] = []
        for path in op_paths:
            data = load_yaml(path, problems)
            if data is not None:
                op_docs.append((path, data))

        # First pass: validate schemas and identify structurally valid documents
        structurally_valid_docs: list[tuple[Path, dict[str, Any], str]] = []
        for path, data in op_docs:
            doc_type = detect_operational_document_type(data)
            if doc_type is None:
                problems.append(
                    Problem(
                        str(path),
                        "",
                        "unrecognized operational document shape; expected ownership, collectors, actions, causal, config_invariants, or conditional-fact",
                    )
                )
                continue

            if doc_type == "ownership":
                schema_name = schemas.OWNERSHIP
            elif doc_type == "collectors":
                schema_name = schemas.COLLECTOR
            elif doc_type == "actions":
                schema_name = schemas.ACTIONS
            elif doc_type == "causal":
                schema_name = schemas.CAUSAL
            elif doc_type == "config_invariants":
                schema_name = schemas.CONFIG_INVARIANTS
            else:
                schema_name = schemas.CONDITIONAL_FACT

            found = schema_problems(path, data, schema_name)
            problems.extend(found)
            if not found:
                structurally_valid_docs.append((path, data, doc_type))
                if doc_type == "ownership":
                    problems.extend(check_ownership(path, data, seen_resource_ids, seen_invariant_ids))
                    known_invariant_ids.update(inv["id"] for inv in data.get("invariants", []) if "id" in inv)
                elif doc_type == "collectors":
                    col_probs, col_ids = check_collectors(path, data, known_action_classes, seen_collector_ids)
                    problems.extend(col_probs)
                    known_collector_ids.update(col_ids)
                    for c in data.get("collectors", []):
                        collector_telemetry[c["id"]] = set(c.get("emits_telemetry_types", []))
                elif doc_type == "actions":
                    known_action_ids.update(a["id"] for a in data.get("actions", []) if "id" in a)

        # Fallback to bundled package catalogs for cross-reference validation if not supplied
        if not known_action_classes:
            known_action_classes.update(_load_bundled_action_classes())

        effective_collector_ids = set(known_collector_ids)
        if not effective_collector_ids:
            effective_collector_ids.update(_load_bundled_collector_ids())
            collector_telemetry = _load_bundled_collector_telemetry()

        effective_invariant_ids = set(known_invariant_ids)
        if not effective_invariant_ids:
            effective_invariant_ids.update(_load_bundled_invariant_ids())

        effective_action_ids = set(known_action_ids)
        if not effective_action_ids:
            effective_action_ids.update(_load_bundled_action_ids())

        # The terms config invariants refer to. Verdict and gate-context words are
        # short member names; categories are full ids.
        known_categories = term_member_ids(terms, "ksre:violation-category") or _load_bundled_term_members(
            "ksre:violation-category"
        )
        known_verdicts = {short_name(m) for m in term_member_ids(terms, "ksre:verification-verdict")} or {
            short_name(m) for m in _load_bundled_term_members("ksre:verification-verdict")
        }
        known_contexts = {short_name(m) for m in term_member_ids(terms, "ksre:gate-context")} or {
            short_name(m) for m in _load_bundled_term_members("ksre:gate-context")
        }

        # Second pass: cross-reference checks on structurally valid docs
        for path, data, doc_type in structurally_valid_docs:
            if doc_type == "actions":
                act_probs, _ = check_actions(
                    path, data, known_action_classes, effective_collector_ids, effective_invariant_ids, seen_action_ids,
                    collector_telemetry,
                )
                problems.extend(act_probs)
            elif doc_type == "causal":
                causal_probs = check_causal(
                    path, data, effective_collector_ids, effective_action_ids, seen_causal_nodes
                )
                problems.extend(causal_probs)
            elif doc_type == "config_invariants":
                supplied_rules.extend(data["config_invariants"])
                problems.extend(
                    check_config_invariants(path, data, known_categories, known_verdicts, known_contexts, seen_rule_ids)
                )
            elif doc_type == "facts_bundle":
                problems.extend(check_facts(path, data.get("facts", []), known_collector_ids))
            elif doc_type == "multi_case":
                for case_val in data.get("cases", {}).values():
                    if isinstance(case_val, dict) and "facts" in case_val:
                        problems.extend(check_facts(path, case_val["facts"], known_collector_ids))
            elif doc_type == "single_fact":
                problems.extend(check_facts(path, [data], known_collector_ids))


    if conformance is not None:
        problems.extend(check_conformance_path(conformance, result, terms, seen_rule_ids, supplied_rules or None))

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


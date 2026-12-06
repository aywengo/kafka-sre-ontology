from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from ksre import cli, schemas, validate

from .conftest import FIXTURES, REPO

DEFS = yaml.safe_load((FIXTURES / "validate" / "definitions.yaml").read_text(encoding="utf-8"))
MAPPING = yaml.safe_load((FIXTURES / "validate" / "mappings" / "toy-factory.yaml").read_text(encoding="utf-8"))


def term(defs, name):
    return next(t for t in defs["terms"] if t["id"] == f"demo:{name}")


def check(tmp_path: Path, defs=None, mapping=None) -> list[str]:
    """Write (possibly edited) fixtures to tmp_path, validate them, return problem lines."""
    defs_path = tmp_path / "definitions.yaml"
    defs_path.write_text(yaml.safe_dump(defs if defs is not None else DEFS, sort_keys=False), encoding="utf-8")
    maps = tmp_path / "mappings"
    maps.mkdir()
    (maps / "toy-factory.yaml").write_text(
        yaml.safe_dump(mapping if mapping is not None else MAPPING, sort_keys=False), encoding="utf-8"
    )
    return [str(p) for p in validate.run(defs_path, maps).problems]


def edited(source):
    return copy.deepcopy(source)


# --- clean inputs ----------------------------------------------------------------


def test_schemas_are_valid_2020_12():
    for name in (schemas.DEFINITIONS, schemas.MAPPING):
        Draft202012Validator.check_schema(schemas.load(name))


def test_fixtures_are_clean(capsys):
    code = cli.main(
        ["validate", "--definitions", str(FIXTURES / "validate" / "definitions.yaml"), "--mappings", str(FIXTURES / "validate" / "mappings")]
    )
    out = capsys.readouterr().out
    assert code == 0, out
    assert out.startswith("ok: 4 terms in 1 definitions file(s); 7 rows in 1 mapping file(s)")


def test_shipped_definitions_are_clean(capsys):
    code = cli.main(["validate", "--definitions", str(REPO / "definitions")])
    out = capsys.readouterr().out
    assert code == 0, out


def test_definitions_directory_is_accepted(tmp_path, capsys):
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(DEFS), encoding="utf-8")
    assert cli.main(["validate", "--definitions", str(tmp_path)]) == 0


def test_missing_definitions_exits_2(tmp_path, capsys):
    code = cli.main(["validate", "--definitions", str(tmp_path / "nope")])
    assert code == 2
    assert "no such file or directory" in capsys.readouterr().out


def test_problems_exit_2_one_line_each(tmp_path, capsys):
    defs = edited(DEFS)
    term(defs, "pace")["ordered"] = ["slow", "walk", "run"]
    path = tmp_path / "d.yaml"
    path.write_text(yaml.safe_dump(defs), encoding="utf-8")
    code = cli.main(["validate", "--definitions", str(path)])
    lines = capsys.readouterr().out.splitlines()
    assert code == 2
    assert len(lines) == 2
    assert all(line.startswith(f"{path}: terms[0].ordered[") for line in lines)


# --- schema failures -------------------------------------------------------------


def test_schema_failure_in_definitions(tmp_path):
    defs = edited(DEFS)
    del term(defs, "pace")["members"][0]["label"]
    problems = check(tmp_path, defs=defs)
    assert any("terms[0].members[0]: 'label' is a required property" in p for p in problems)
    # Reference checks are skipped while the definitions do not match the schema.
    assert any("mapping references were not checked" in p for p in problems)


def test_schema_failure_bad_relation(tmp_path):
    mapping = edited(MAPPING)
    mapping["rows"][0]["relation"] = "same"
    problems = check(tmp_path, mapping=mapping)
    assert len(problems) == 1
    assert "rows[0].relation: 'same' is not one of" in problems[0]


def test_schema_failure_two_targets_in_one_row(tmp_path):
    mapping = edited(MAPPING)
    mapping["rows"][0]["field"] = "serial"
    problems = check(tmp_path, mapping=mapping)
    assert problems == [f"{tmp_path / 'mappings' / 'toy-factory.yaml'}: rows[0]: needs exactly one of member, field, rule"]


def test_schema_failure_no_target(tmp_path):
    mapping = edited(MAPPING)
    del mapping["rows"][0]["member"]
    problems = check(tmp_path, mapping=mapping)
    assert any("rows[0]: needs exactly one of member, field, rule" in p for p in problems)


def test_schema_failure_unknown_row_key(tmp_path):
    mapping = edited(MAPPING)
    mapping["rows"][0]["wehre"] = "typo"
    problems = check(tmp_path, mapping=mapping)
    assert any("rows[0]: Additional properties are not allowed ('wehre' was unexpected)" in p for p in problems)


def test_unreadable_yaml(tmp_path):
    path = tmp_path / "d.yaml"
    path.write_text("terms: [\n", encoding="utf-8")
    problems = [str(p) for p in validate.run(path, None).problems]
    assert len(problems) == 1 and "cannot read YAML" in problems[0]


# --- reference checks: definitions ------------------------------------------------


def test_duplicate_term_id(tmp_path):
    defs = edited(DEFS)
    term(defs, "crew")["id"] = "demo:pace"
    problems = check(tmp_path, defs=defs)
    assert any("terms[1].id: id demo:pace is already used at" in p for p in problems)


def test_duplicate_member_id(tmp_path):
    defs = edited(DEFS)
    term(defs, "pace")["members"][2]["id"] = "demo:pace/slow"
    problems = check(tmp_path, defs=defs)
    assert any("terms[0].members[2].id: id demo:pace/slow is already used" in p for p in problems)


def test_duplicate_member_name_within_term(tmp_path):
    defs = edited(DEFS)
    term(defs, "pace")["members"][2]["id"] = "demo:pace/other/slow"
    problems = check(tmp_path, defs=defs)
    assert any("member name 'slow' is used twice in term 'pace'" in p for p in problems)


def test_ordered_entry_must_be_a_member(tmp_path):
    defs = edited(DEFS)
    term(defs, "pace")["ordered"] = ["slow", "brisk walk", "fast"]
    problems = check(tmp_path, defs=defs)
    assert problems == [
        f"{tmp_path / 'definitions.yaml'}: terms[0].ordered[1]: 'brisk walk' is not a member of term 'pace' (that is a label; use 'brisk')"
    ]


def test_requires_member_must_be_a_member(tmp_path):
    defs = edited(DEFS)
    term(defs, "crew")["requires"][0]["member"] = "everyone"
    problems = check(tmp_path, defs=defs)
    assert any("terms[1].requires[0].member: 'everyone' is not a member of term 'crew'" in p for p in problems)


def table_problems(tmp_path, edit):
    defs = edited(DEFS)
    edit(term(defs, "light")["table"])
    return check(tmp_path, defs=defs)


def at_defs(tmp_path, where, message):
    return f"{tmp_path / 'definitions.yaml'}: {where}: {message}"


def test_table_rows_and_columns_must_name_existing_terms(tmp_path):
    def edit(table):
        table["rows"] = "demo:speed"
        table["columns"] = "demo:crew/someone"

    assert table_problems(tmp_path, edit) == [
        at_defs(tmp_path, "terms[2].table.rows", "'demo:speed' is not the full id of an existing term"),
        at_defs(tmp_path, "terms[2].table.columns", "'demo:crew/someone' is not the full id of an existing term"),
    ]


def test_table_axis_hint_names_the_full_id(tmp_path):
    def edit(table):
        table["rows"] = "other:pace"

    assert table_problems(tmp_path, edit) == [
        at_defs(tmp_path, "terms[2].table.rows", "'other:pace' is not the full id of an existing term (use the full id: 'demo:pace')"),
    ]


def test_table_axis_must_be_a_full_id(tmp_path):
    def edit(table):
        table["rows"] = "pace"

    problems = table_problems(tmp_path, edit)
    assert any("terms[2].table.rows: 'pace' is not a full id (namespace:term, then optional /segment parts)" in p for p in problems)


def test_table_row_key_must_be_a_member_of_the_rows_term(tmp_path):
    def edit(table):
        table["cells"]["sprint"] = table["cells"].pop("fast")

    assert table_problems(tmp_path, edit) == [
        at_defs(tmp_path, "terms[2].table.cells.sprint", "row key 'sprint' is not a member of term 'pace'"),
        at_defs(tmp_path, "terms[2].table.cells", "no row for member 'fast' of term 'pace'"),
    ]


def test_table_column_key_must_be_a_member_of_the_columns_term(tmp_path):
    def edit(table):
        table["cells"]["slow"]["crowd"] = table["cells"]["slow"].pop("someone")

    assert table_problems(tmp_path, edit) == [
        at_defs(tmp_path, "terms[2].table.cells.slow.crowd", "column key 'crowd' is not a member of term 'crew'"),
        at_defs(tmp_path, "terms[2].table.cells.slow", "no cell for member 'someone' of term 'crew'"),
    ]


def test_table_cell_must_be_a_member_of_the_owning_term(tmp_path):
    def edit(table):
        table["cells"]["fast"]["someone"] = "purple"

    assert table_problems(tmp_path, edit) == [
        at_defs(tmp_path, "terms[2].table.cells.fast.someone", "cell 'purple' is not a member of term 'light'"),
    ]


def test_table_must_be_complete(tmp_path):
    def edit(table):
        del table["cells"]["brisk"]
        del table["cells"]["fast"]["nobody"]

    assert table_problems(tmp_path, edit) == [
        at_defs(tmp_path, "terms[2].table.cells", "no row for member 'brisk' of term 'pace'"),
        at_defs(tmp_path, "terms[2].table.cells.fast", "no cell for member 'nobody' of term 'crew'"),
    ]


@pytest.mark.parametrize("missing", ["rows", "columns", "cells"])
def test_table_needs_rows_columns_and_cells(tmp_path, missing):
    def edit(table):
        del table[missing]

    problems = table_problems(tmp_path, edit)
    assert any(f"terms[2].table: '{missing}' is a required property" in p for p in problems)


def test_table_without_axes_is_rejected(tmp_path):
    def edit(table):
        cells = table.pop("cells")
        del table["rows"], table["columns"]
        table.update(cells)

    problems = table_problems(tmp_path, edit)
    assert any("terms[2].table: Additional properties are not allowed" in p for p in problems)


# --- reference checks: full ids to other terms ---------------------------------------


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("demo:pace/zoom", "'demo:pace/zoom' is not the full id of an existing member"),
        ("demo:pace", "'demo:pace' is not the full id of an existing member"),
        ("other:pace/brisk", "'other:pace/brisk' is not the full id of an existing member (use the full id: 'demo:pace/brisk')"),
    ],
)
def test_requires_max_action_class_must_be_an_existing_member(tmp_path, value, message):
    defs = edited(DEFS)
    term(defs, "crew")["requires"][0]["max_action_class"] = value
    assert check(tmp_path, defs=defs) == [at_defs(tmp_path, "terms[1].requires[0].max_action_class", message)]


def test_requires_max_action_class_must_be_a_full_id(tmp_path):
    defs = edited(DEFS)
    term(defs, "crew")["requires"][0]["max_action_class"] = "brisk"
    problems = check(tmp_path, defs=defs)
    assert any("terms[1].requires[0].max_action_class: 'brisk' is not a full id (namespace:term, then optional /segment parts)" in p for p in problems)


def test_requires_rejects_unknown_keys(tmp_path):
    defs = edited(DEFS)
    term(defs, "crew")["requires"][0]["max_pace"] = "demo:pace/brisk"
    problems = check(tmp_path, defs=defs)
    assert any("terms[1].requires[0]: Additional properties are not allowed ('max_pace' was unexpected)" in p for p in problems)


def test_open_questions_are_optional(tmp_path):
    defs = edited(DEFS)
    del defs["open_questions"]
    assert check(tmp_path, defs=defs) == []


@pytest.mark.parametrize("about", ["demo:crew", "demo:crew/nobody", "demo:pace/R1", "demo:robot/stage/prototype"])
def test_question_about_may_name_a_term_member_or_rule(tmp_path, about):
    defs = edited(DEFS)
    defs["open_questions"][0]["about"] = about
    assert check(tmp_path, defs=defs) == []


@pytest.mark.parametrize(
    ("about", "message"),
    [
        ("demo:weather", "'demo:weather' is not the full id of an existing term, member or rule"),
        ("demo:pace/R9", "'demo:pace/R9' is not the full id of an existing term, member or rule"),
        ("other:crew", "'other:crew' is not the full id of an existing term, member or rule (use the full id: 'demo:crew')"),
    ],
)
def test_question_about_must_resolve(tmp_path, about, message):
    defs = edited(DEFS)
    defs["open_questions"][0]["about"] = about
    assert check(tmp_path, defs=defs) == [at_defs(tmp_path, "open_questions[0].about", message)]


def test_part_of_is_not_a_field(tmp_path):
    defs = edited(DEFS)
    term(defs, "robot")["part_of"] = "demo:crew"
    problems = check(tmp_path, defs=defs)
    assert any("terms[3]: Additional properties are not allowed ('part_of' was unexpected)" in p for p in problems)


# --- reference checks: mappings ---------------------------------------------------


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"term": "speed", "member": "slow"}, "rows[0].term: unknown term 'speed'"),
        ({"term": "Pace", "member": "slow"}, "rows[0].term: unknown term 'Pace' (that is a label; use 'pace')"),
        ({"term": "demo:pace", "member": "slow"}, "rows[0].term: unknown term 'demo:pace' (use the last segment of the id: 'pace')"),
        ({"term": "pace", "member": "crawl"}, "rows[0].member: unknown member 'crawl' of term 'pace'"),
        ({"term": "pace", "member": ["slow", "brisk walk"]}, "rows[0].member: unknown member 'brisk walk' of term 'pace' (that is a label; use 'brisk')"),
        ({"term": "pace", "member": "demo:pace/slow"}, "rows[0].member: unknown member 'demo:pace/slow' of term 'pace' (use the last segment of the id: 'slow')"),
        ({"term": "robot", "field": "colour"}, "rows[0].field: unknown field 'colour' of term 'robot'"),
        ({"term": "pace", "rule": "R9"}, "rows[0].rule: unknown rule 'R9' of term 'pace'"),
        ({"term": "pace", "rule": "demo:pace/R1"}, "rows[0].rule: unknown rule 'demo:pace/R1' of term 'pace' (use the last segment of the id: 'R1')"),
        ({"term": "crew", "rule": "R1"}, "rows[0].rule: unknown rule 'R1' of term 'crew'"),
    ],
)
def test_mapping_references(tmp_path, row, expected):
    mapping = edited(MAPPING)
    mapping["rows"] = [{**row, "local": "x", "relation": "exact"}]
    problems = check(tmp_path, mapping=mapping)
    assert problems == [f"{tmp_path / 'mappings' / 'toy-factory.yaml'}: {expected}"]


def test_mapping_that_is_not_utf8(tmp_path, capsys):
    maps = tmp_path / "mappings"
    maps.mkdir()
    (maps / "bad.yaml").write_bytes(b"repo: x\n\xff\xfe\n")
    code = cli.main(["validate", "--definitions", str(FIXTURES / "validate" / "definitions.yaml"), "--mappings", str(maps)])
    out = capsys.readouterr().out
    assert code == 2
    assert "bad.yaml: cannot read YAML" in out


# --- duplicate mapping keys are a problem in every input ----------------------------------------------------------------


def test_a_duplicate_key_in_a_definitions_file_is_a_problem(tmp_path):
    shipped = Path(__file__).parent.parent / "definitions" / "verification.yaml"
    (tmp_path / "terms.yaml").write_text(shipped.read_text(encoding="utf-8").replace("namespace: ksre\n", "namespace: ksre\nnamespace: ksre\n", 1), encoding="utf-8")
    problems = [str(p) for p in validate.run(tmp_path, None).problems]
    assert any("terms.yaml" in p and "duplicate key 'namespace'" in p for p in problems), problems


def test_a_duplicate_key_in_an_operational_file_is_a_problem(tmp_path):
    root = Path(__file__).parent.parent
    ops = tmp_path / "operational"
    ops.mkdir()
    text = (root / "operational" / "config_invariants.yaml").read_text(encoding="utf-8")
    (ops / "config_invariants.yaml").write_text(text.replace('namespace: ksre\n', 'namespace: ksre\nnamespace: ksre\n', 1), encoding="utf-8")
    problems = [str(p) for p in validate.run(root / "definitions", None, ops).problems]
    assert any("config_invariants.yaml" in p and "duplicate key 'namespace'" in p for p in problems), problems


def test_a_duplicate_key_in_a_mappings_file_is_a_problem(tmp_path):
    (tmp_path / "m.yaml").write_text("version: '0.1.0'\nversion: '0.1.0'\nrows: []\n", encoding="utf-8")
    problems = [str(p) for p in validate.run(Path(__file__).parent.parent / "definitions", tmp_path).problems]
    assert any("m.yaml" in p and "duplicate key 'version'" in p for p in problems), problems

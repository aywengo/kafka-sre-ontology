"""The contract bundle digest and its committed manifest (src/ksre/bundle.py)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

import ksre
from ksre import bundle, cli, schemas

ROOT = Path(__file__).parent.parent
MANIFEST = ROOT / "contract-manifest.json"
DIRECTORIES = ("definitions", "operational", "schema", "conformance")


@pytest.fixture
def copy_of_bundle(tmp_path: Path) -> Path:
    target = tmp_path / "bundle"
    for name in DIRECTORIES:
        shutil.copytree(ROOT / name, target / name)
    shutil.copy(MANIFEST, target / "contract-manifest.json")
    return target


def test_bundle_root_is_the_repository_root_in_a_checkout():
    assert bundle.bundle_root() == schemas.schema_dir().parent == ROOT


def test_committed_manifest_is_fresh():
    committed = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert committed == bundle.compute(ROOT), "contract-manifest.json is stale: run `uv run ksre bundle --write`"
    assert bundle.check(ROOT) == []


def test_manifest_versions_agree():
    committed = json.loads(MANIFEST.read_text(encoding="utf-8"))
    verification = yaml.safe_load((ROOT / "definitions" / "verification.yaml").read_text(encoding="utf-8"))
    assert committed["contract_version"] == ksre.__version__ == verification["version"] == "0.3.0"
    assert committed["algorithm"] == "sha256"
    assert list(committed) == ["contract_version", "algorithm", "digest", "files"]


def test_digest_format():
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", bundle.compute(ROOT)["digest"])
    for entry in bundle.compute(ROOT)["files"]:
        assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])


def test_file_list_has_the_four_directories_and_no_manifest_or_readme():
    paths = [e["path"] for e in bundle.compute(ROOT)["files"]]
    assert paths == sorted(paths)
    assert "contract-manifest.json" not in paths
    assert "README.md" not in paths
    assert {p.split("/")[0] for p in paths} == set(DIRECTORIES)
    assert "definitions/verification.yaml" in paths
    assert "definitions/safety.yaml" in paths
    assert "operational/config_invariants.yaml" in paths
    assert "schema/verdict.schema.json" in paths
    assert "conformance/parity.yaml" in paths
    assert all("\\" not in p for p in paths)


def test_the_digest_is_the_hash_of_the_sorted_lines():
    import hashlib

    manifest = bundle.compute(ROOT)
    text = "".join(f"{e['sha256']}  {e['path']}\n" for e in manifest["files"])
    assert manifest["digest"] == "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_changing_one_byte_changes_the_digest(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    target = copy_of_bundle / "operational" / "config_invariants.yaml"
    target.write_bytes(target.read_bytes() + b" ")
    assert bundle.compute(copy_of_bundle)["digest"] != before


def test_crlf_and_lf_copies_give_the_same_digest(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    for path in copy_of_bundle.rglob("*"):
        if path.is_file() and path.suffix in (".yaml", ".json"):
            path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert bundle.compute(copy_of_bundle)["digest"] == before
    assert bundle.check(copy_of_bundle) == []


def test_file_order_does_not_matter():
    files = bundle.entries(ROOT)
    assert bundle.digest_of(list(reversed(files))) == bundle.digest_of(files) == bundle.compute(ROOT)["digest"]


def test_a_new_file_changes_the_digest_and_fails_the_check(copy_of_bundle):
    (copy_of_bundle / "definitions" / "extra.yaml").write_text("version: x\n", encoding="utf-8")
    assert bundle.compute(copy_of_bundle)["digest"] != json.loads(MANIFEST.read_text(encoding="utf-8"))["digest"]
    assert any("not in the manifest" in p for p in bundle.check(copy_of_bundle))


def test_other_files_are_not_in_the_bundle(copy_of_bundle):
    before = bundle.compute(copy_of_bundle)["digest"]
    (copy_of_bundle / "README.md").write_text("x\n", encoding="utf-8")
    (copy_of_bundle / "definitions" / "notes.txt").write_text("x\n", encoding="utf-8")
    assert bundle.compute(copy_of_bundle)["digest"] == before


def test_check_exits_2_on_a_tampered_copy(copy_of_bundle, capsys):
    assert cli.main(["bundle", "--check", "--root", str(copy_of_bundle)]) == 0
    target = copy_of_bundle / "schema" / "verdict.schema.json"
    target.write_bytes(target.read_bytes() + b"\n")
    assert cli.main(["bundle", "--check", "--root", str(copy_of_bundle)]) == 2
    assert "schema/verdict.schema.json: changed since the manifest was written" in capsys.readouterr().out


def test_check_reports_a_missing_file(copy_of_bundle):
    (copy_of_bundle / "conformance" / "parity.yaml").unlink()
    assert any("listed in the manifest but missing" in p for p in bundle.check(copy_of_bundle))


def test_check_exits_2_on_a_version_mismatch(copy_of_bundle, monkeypatch, capsys):
    monkeypatch.setattr(ksre, "__version__", "9.9.9")
    assert cli.main(["bundle", "--check", "--root", str(copy_of_bundle)]) == 2
    assert "differs from the package version '9.9.9'" in capsys.readouterr().out


def test_check_fails_when_the_manifest_and_definitions_versions_differ(copy_of_bundle):
    manifest = json.loads((copy_of_bundle / "contract-manifest.json").read_text(encoding="utf-8"))
    path = copy_of_bundle / "definitions" / "verification.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace('version: "0.3.0"', 'version: "0.3.1"', 1), encoding="utf-8")
    problems = bundle.check(copy_of_bundle)
    assert any("verification.yaml" in p and "differs from the version" in p for p in problems)
    assert manifest["contract_version"] == "0.3.0"


def test_check_fails_without_a_manifest(copy_of_bundle):
    (copy_of_bundle / "contract-manifest.json").unlink()
    assert any("cannot read the manifest" in p for p in bundle.check(copy_of_bundle))


def test_write_refuses_when_versions_differ(copy_of_bundle):
    with pytest.raises(ValueError):
        bundle.write(copy_of_bundle, version="0.3.1")


def test_write_regenerates_the_manifest(copy_of_bundle):
    target = copy_of_bundle / "operational" / "config_invariants.yaml"
    target.write_bytes(target.read_bytes() + b"# note\n")
    assert bundle.check(copy_of_bundle)
    manifest = bundle.write(copy_of_bundle)
    assert bundle.check(copy_of_bundle) == []
    assert json.loads((copy_of_bundle / "contract-manifest.json").read_text(encoding="utf-8")) == manifest


def test_cli_prints_the_digest(capsys):
    assert cli.main(["bundle"]) == 0
    assert capsys.readouterr().out.strip() == json.loads(MANIFEST.read_text(encoding="utf-8"))["digest"]


def test_cli_check_prints_ok(capsys):
    assert cli.main(["bundle", "--check"]) == 0
    assert capsys.readouterr().out.startswith("ok: sha256:")


def test_check_and_write_cannot_be_combined():
    with pytest.raises(SystemExit):
        cli.main(["bundle", "--check", "--write"])


# --- a manifest that is not well formed ------------------------------------------------------------------------------


def _tamper(root: Path, change) -> None:
    path = root / "contract-manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    change(manifest)
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def test_check_rejects_a_manifest_that_lists_a_path_twice(copy_of_bundle):
    _tamper(copy_of_bundle, lambda m: m["files"].append(dict(m["files"][0])))
    problems = bundle.check(copy_of_bundle)
    assert len(problems) == 1
    assert "cannot read the manifest" in problems[0]
    assert "is listed twice" in problems[0]


@pytest.mark.parametrize(
    "entry",
    ["definitions/verification.yaml", 5, None, ["path", "sha256"], {"path": "x"}, {"sha256": "x"}, {"path": 1, "sha256": "x"}, {"path": "x", "sha256": 1}],
)
def test_check_rejects_a_files_entry_that_is_not_an_object_with_two_strings(copy_of_bundle, entry):
    _tamper(copy_of_bundle, lambda m: m["files"].append(entry))
    problems = bundle.check(copy_of_bundle)
    assert len(problems) == 1
    assert "a files entry is not an object with a path and a sha256 string" in problems[0]


def test_check_rejects_a_files_list_that_is_not_a_list(copy_of_bundle):
    _tamper(copy_of_bundle, lambda m: m.update(files={"a": "b"}))
    assert "files is not a list" in bundle.check(copy_of_bundle)[0]


def test_the_cli_check_exits_2_for_a_manifest_that_lists_a_path_twice(copy_of_bundle, capsys):
    _tamper(copy_of_bundle, lambda m: m["files"].append(dict(m["files"][0])))
    assert cli.main(["bundle", "--check", "--root", str(copy_of_bundle)]) == 2

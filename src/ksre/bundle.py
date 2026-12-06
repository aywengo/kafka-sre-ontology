"""The contract bundle: which files make it up, and its SHA-256 digest.

The bundle is every definitions, operational and conformance .yaml or .yml file and every
schema/*.json file under the bundle root, at any depth. A path with a part that starts with a dot is ignored. The
root is the parent of the schema directory, so a source checkout and an installed wheel hash the same logical paths. The
manifest and the README are not part of the bundle.
"""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

import yaml

import ksre

from . import schemas

MANIFEST_NAME = "contract-manifest.json"
ALGORITHM = "sha256"
PATTERNS = (
    ("definitions", ("*.yaml", "*.yml")),
    ("operational", ("*.yaml", "*.yml")),
    ("schema", ("*.json",)),
    ("conformance", ("*.yaml", "*.yml")),
)
# Files whose own `version` must equal the manifest version.
VERSIONED = ("definitions/verification.yaml", "operational/config_invariants.yaml", "conformance/parity.yaml")


def bundle_root() -> Path:
    """The directory that holds definitions/, operational/, schema/ and conformance/."""
    return schemas.schema_dir().parent


def manifest_path(root: Path | None = None) -> Path:
    return (root if root is not None else bundle_root()) / MANIFEST_NAME


def bundle_files(root: Path | None = None) -> list[str]:
    """Logical (posix) paths of the bundle files, sorted."""
    base = root if root is not None else bundle_root()
    found = [
        p.relative_to(base).as_posix()
        for directory, patterns in PATTERNS
        if (base / directory).is_dir()
        for pattern in patterns
        for p in (base / directory).rglob(pattern)
        if p.is_file() and not any(part.startswith(".") for part in p.relative_to(base).parts)
    ]
    return sorted(found)


@cache
def published_digest() -> str:
    """The digest of the bundle this package ships with.

    Read once from the committed manifest. When the manifest cannot be read, it is computed from the files.
    """
    try:
        digest = json.loads(manifest_path().read_text(encoding="utf-8"))["digest"]
        if isinstance(digest, str) and digest:
            return digest
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return str(compute()["digest"])


def file_sha256(path: Path) -> str:
    """SHA-256 of the file bytes after replacing CRLF with LF."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def digest_of(entries: list[dict[str, str]]) -> str:
    """The digest of a list of {path, sha256} entries, whatever their order."""
    text = "".join(f"{e['sha256']}  {e['path']}\n" for e in sorted(entries, key=lambda e: e["path"]))
    return f"{ALGORITHM}:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def entries(root: Path | None = None) -> list[dict[str, str]]:
    base = root if root is not None else bundle_root()
    return [{"path": rel, "sha256": file_sha256(base / rel)} for rel in bundle_files(base)]


def compute(root: Path | None = None, version: str | None = None) -> dict[str, Any]:
    """The manifest for the files under root."""
    files = entries(root)
    return {
        "contract_version": version if version is not None else ksre.__version__,
        "algorithm": ALGORITHM,
        "digest": digest_of(files),
        "files": files,
    }


def file_version(root: Path | None, rel: str) -> str | None:
    """The `version` field of one bundle file, or None when it cannot be read."""
    base = root if root is not None else bundle_root()
    try:
        doc = yaml.safe_load((base / rel).read_text(encoding="utf-8"))
        return str(doc["version"])
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        return None


def definitions_version(root: Path | None = None) -> str | None:
    return file_version(root, VERSIONED[0])


def render(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, indent=2) + "\n"


def write(root: Path | None = None, version: str | None = None) -> dict[str, Any]:
    """Regenerate the manifest. Refuses when the versions disagree."""
    wanted = version if version is not None else ksre.__version__
    for rel in VERSIONED:
        found = file_version(root, rel)
        if found != wanted:
            raise ValueError(f"version {wanted!r} differs from the version of {rel} ({found!r})")
    manifest = compute(root, wanted)
    manifest_path(root).write_text(render(manifest), encoding="utf-8")
    return manifest


def check(root: Path | None = None, version: str | None = None) -> list[str]:
    """Differences between the committed manifest and the files. Empty when they agree."""
    wanted = version if version is not None else ksre.__version__
    problems: list[str] = []
    path = manifest_path(root)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        listed = manifest["files"]
        if not isinstance(listed, list):
            raise ValueError("files is not a list")
        committed: dict[str, str] = {}
        for entry in listed:
            if not (isinstance(entry, dict) and isinstance(entry.get("path"), str) and isinstance(entry.get("sha256"), str)):
                raise ValueError("a files entry is not an object with a path and a sha256 string")
            if entry["path"] in committed:
                raise ValueError(f"the path {entry['path']!r} is listed twice")
            committed[entry["path"]] = entry["sha256"]
        if manifest.get("algorithm") != ALGORITHM or not isinstance(manifest.get("digest"), str):
            raise ValueError("bad algorithm or digest")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"{path}: cannot read the manifest: {exc}"]
    if manifest.get("contract_version") != wanted:
        problems.append(f"manifest contract_version {manifest.get('contract_version')!r} differs from the package version {wanted!r}")
    for rel in VERSIONED:
        found = file_version(root, rel)
        if manifest.get("contract_version") != found:
            problems.append(f"manifest contract_version {manifest.get('contract_version')!r} differs from the version of {rel} ({found!r})")
    actual = {e["path"]: e["sha256"] for e in entries(root)}
    for rel in sorted(set(committed) - set(actual)):
        problems.append(f"{rel}: listed in the manifest but missing")
    for rel in sorted(set(actual) - set(committed)):
        problems.append(f"{rel}: in the bundle but not in the manifest")
    for rel in sorted(set(actual) & set(committed)):
        if actual[rel] != committed[rel]:
            problems.append(f"{rel}: changed since the manifest was written")
    recomputed = digest_of([{"path": p, "sha256": h} for p, h in actual.items()])
    if manifest["digest"] != recomputed:
        problems.append(f"manifest digest {manifest['digest']} differs from the digest of the files {recomputed}")
    return problems

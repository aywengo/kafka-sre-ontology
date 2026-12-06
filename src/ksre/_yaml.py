"""Load YAML that must not repeat a mapping key.

PyYAML keeps the last of two equal keys without a warning, so a repeated key silently changes what a
file says. The loaders for the shipped files and for parity files use this one instead.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class UniqueKeyLoader(yaml.SafeLoader):
    """A safe loader that fails on a duplicate mapping key instead of keeping the last one."""

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                hash(key)
            except TypeError:
                continue
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_file(path: str | Path) -> Any:
    """Parse one YAML file. A duplicate key, or any other YAML error, raises ValueError."""
    with open(path, encoding="utf-8") as handle:
        try:
            return yaml.load(handle, Loader=UniqueKeyLoader)
        except yaml.YAMLError as exc:
            raise ValueError(f"{path}: {' '.join(str(exc).split())}") from exc

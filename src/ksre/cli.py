"""Command line: `ksre validate` and `ksre drift`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, bundle, drift, validate


def cmd_validate(args: argparse.Namespace) -> int:
    mappings = Path(args.mappings) if args.mappings else None
    operational = Path(args.operational) if getattr(args, "operational", None) else None
    conformance = Path(args.conformance) if getattr(args, "conformance", None) else None
    result = validate.run(Path(args.definitions), mappings, operational, conformance)
    if result.problems:
        for problem in result.problems:
            print(problem)
        return 2
    summary = f"ok: {len(result.terms)} terms in {result.definition_files} definitions file(s)"
    if result.operational_files:
        summary += f"; {result.operational_files} operational file(s)"
    if result.parity_cases:
        summary += f"; {result.parity_cases} parity case(s)"
    if mappings is not None:
        summary += f"; {result.mapping_rows} rows in {result.mapping_files} mapping file(s)"
    print(summary)
    return 0



def cmd_bundle(args: argparse.Namespace) -> int:
    root = Path(args.root) if args.root else None
    if args.write:
        try:
            manifest = bundle.write(root)
        except ValueError as exc:
            print(f"ksre bundle: error: {exc}", file=sys.stderr)
            return 2
        print(manifest["digest"])
        return 0
    if args.check:
        problems = bundle.check(root)
        for problem in problems:
            print(problem)
        if problems:
            return 2
        print(f"ok: {bundle.compute(root)['digest']}")
        return 0
    print(bundle.compute(root)["digest"])
    return 0


def cmd_drift(args: argparse.Namespace) -> int:
    try:
        report = drift.run(Path(args.config))
    except drift.DriftError as exc:
        print(f"ksre drift: error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(drift.render_text(report))
    return report["exit_code"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ksre",
        description="Check the shared safety terms and report where repositories disagree with them.",
    )
    parser.add_argument("--version", action="version", version=f"ksre {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser(
        "validate",
        help="schema-check definitions and mapping files, and check their references",
        description="Exit 0 when clean, 2 with one line per problem otherwise.",
    )
    v.add_argument(
        "--definitions",
        default="definitions",
        metavar="PATH",
        help="a definitions file, or a directory of them (default: definitions)",
    )
    v.add_argument(
        "--operational",
        metavar="PATH",
        help="an operational file, or a directory of them (ownership, collectors)",
    )
    v.add_argument(
        "--conformance",
        metavar="PATH",
        help="a parity fixture file, or a directory of them (conformance/parity.yaml)",
    )
    v.add_argument("--mappings", metavar="DIR", help="a directory of mapping files to check against the definitions")
    v.set_defaults(func=cmd_validate)


    b = sub.add_parser(
        "bundle",
        help="print or check the SHA-256 digest of the contract bundle",
        description="Print the digest. With --check, exit 0 when contract-manifest.json matches the files, 2 otherwise.",
    )
    mode = b.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare contract-manifest.json with the files")
    mode.add_argument("--write", action="store_true", help="regenerate contract-manifest.json")
    b.add_argument("--root", metavar="PATH", help="the bundle root (default: next to the schema directory)")
    b.set_defaults(func=cmd_bundle)

    d = sub.add_parser(
        "drift",
        help="compare declared tool classes and gate decisions with consumers' verdicts",
        description=(
            "Compare declared tool classes with a classifier's verdicts, and a gate's decisions on probe"
            " commands and tool calls with the ontology. Exit 0 when no tool or gate decision is less strict,"
            " 1 when at least one is, 2 on a config or input error."
        ),
    )
    d.add_argument("--config", required=True, metavar="PATH", help="drift config file (YAML)")
    d.add_argument("--json", action="store_true", help="print the report as JSON")
    d.set_defaults(func=cmd_drift)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001 - exit 1 means "less strict" for drift, so never crash with it
        print(f"ksre {args.command}: unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

# kafka-sre-ontology

Shared vocabulary of safety terms for Kafka SRE tooling.

Several tools in this project use the same safety words (read-only, mutating, destructive,
trust level, view-only) with different meanings. This repo defines each term once. Every other
repo keeps a mapping file that says how its own words relate to these terms. A small tool,
`ksre`, checks the files and reports where repositories disagree with the definitions ("drift").

This repo only defines terms and measures disagreement. It enforces nothing.

## The terms

The definitions live in [`definitions/safety.yaml`](definitions/safety.yaml). They were accepted
on 2026-11-28 as version `0.1.0`.

| Id | Meaning |
| --- | --- |
| `ksre:action-class` | What one tool call or command can do to a system's state: `read`, `write` or `destructive`. |
| `ksre:forbidden-operation` | What no caller may do at any authority level, because it exposes credentials or runs arbitrary code. |
| `ksre:authority-level` | How far a caller may go without a person deciding: `observe`, `propose`, `act-with-approval`, `act-autonomously`. |
| `ksre:server-capability` | What a tool server or connection will do whoever calls it: `read-only` or `read-write`. |
| `ksre:gate-decision` | A gate's answer to one requested call before it runs: `allow`, `ask` or `deny`. |
| `ksre:tool` | One callable operation on one tool server, identified by the pair of server id and tool name. |
| `ksre:target` | What a call acts on, named precisely enough that an approval for one target cannot be used on another. |

Each term has members, numbered rules (`R1`, `R2`, ...) and explicit relations between terms.
Inside a term, a reference to one of its own members or rules uses the last segment of the id
(`act-with-approval`, `R2`), never the label. A reference to another term, or to a member of
another term, uses the full id (`ksre:action-class`, `ksre:action-class/write`).

## Install

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/). `ksre drift` also needs
`node` on your `PATH` if a consumer uses the `js-classifier` adapter.

```sh
uv sync
uv run ksre --help
```

## Validate

```sh
uv run ksre validate --definitions definitions/
uv run ksre validate --definitions definitions/ --operational operational/
uv run ksre validate --definitions definitions/ --mappings path/to/mappings/
```

`--definitions` takes a file or a directory of `.yaml` files. `--operational` takes an operational
model file or directory (`operational/ownership.yaml`, `operational/collectors.yaml`, `operational/actions.yaml`, `operational/causal.yaml`). `--mappings`
takes a directory of mapping files. The command checks the files against the JSON Schemas in
[`schema/`](schema/), then checks what a schema cannot:

- every term, member and rule id is unique;
- every entry of a term's `ordered` list and every `member` in `requires` is a member of that term;
- a `table` names its `rows` and `columns` terms by full id; every row key is a member of the rows
  term, every column key a member of the columns term, every cell a member of the term that owns
  the table, and every row member crossed with every column member has a cell;
- every full id that points at another term (`requires[].max_action_class`,
  `open_questions[].about`) names an existing term, member or rule;
- every mapping row names an existing term, and an existing member, field or rule of it;
- every operational resource tier and parent resource resolves, with no cycles in parent chains;
- every invariant targets a valid resource and names a valid redirect target;
- every diagnostic collector specifies `ksre:action-class/read` and excludes credential access;
- every action satisfies safety invariants (reversibility vs action class, destructive actions require human approval, required collectors and invariants resolve);
- every causal DAG edge points to valid nodes, edge collectors resolve, and the fault propagation graph contains no cycles;
- every conditional fact's evidence reference resolves to a known collector.

It exits 0 when everything is clean, and 2 with one line per problem otherwise.

## Operational models

The `operational/` directory contains machine-checkable models of control loops and diagnostic intent:

- [`operational/ownership.yaml`](operational/ownership.yaml): Maps resource ownership tiers (Git desired
  state -> GitOps controller -> Strimzi CR -> operator-managed resource) and mutation invariants (e.g.
  operator-managed CA secrets must never be patched live; Argo CD-synced CRs redirect live mutations to Git).
- [`operational/collectors.yaml`](operational/collectors.yaml): Capability-scoped read-only diagnostic
  collector contracts that forbid credential access and cross-namespace reads by construction.
- [`operational/actions.yaml`](operational/actions.yaml): High-risk operational action taxonomy specifying
  action classes, blast radius (`pod`, `broker`, `topic`, `cluster`), reversibility, human approval
  requirements, and required diagnostic collectors.
- [`operational/causal.yaml`](operational/causal.yaml): Directed acyclic fault-propagation graph linking visible
  symptoms through intermediate states to root causes, paired with verification collectors and prohibited premature
  remediation actions.

Programmatic evaluation helpers:
- `ksre.ownership.resolve_ownership`: Evaluates proposed live actions against conditional fact records and ownership invariants.
- `ksre.actions.evaluate_action_preconditions`: Pure deterministic gate evaluating precondition freshness, ownership invariants, and approval requirements.
- `ksre.causal.plan_diagnostic_investigation`: Pure deterministic diagnostic planner mapping an observed symptom to root-cause investigation paths, ordered collectors, and premature actions to avoid.


## Write a mapping for your repo

The mapping file lives in your repo, next to the code it describes, not here. One row maps one
of your words to one term, and to a member, a field or a rule of it:

```yaml
repo: my-repo
commit: 1a2b3c4          # the commit you checked the rows against
definitions: 0.1.0       # the version of definitions/safety.yaml you mapped to
rows:
  - {term: action-class, member: read, local: "tool kind `safe`", relation: exact,
     enforced: code, where: "src/kinds.py:10", checked: source}
  - {term: action-class, member: [write, destructive], local: "tool kind `careful`", relation: broader}
  - {term: action-class, rule: R2, local: "a tool without a kind is `careful`", relation: exact}
  - {term: authority-level, member: null, local: null, relation: none, note: "No such concept here."}
  - {term: tool, field: [server, name], local: "`<server>.<tool>`", relation: exact}
```

Each row has `term`, exactly one of `member`, `field` or `rule` (a string, a list, or `null`),
`local` (your word, or `null`) and `relation`. `enforced`, `where`, `checked` and `note` are
optional. A row names its term, and that term's members and rules, by the last segment of the id
(`term: action-class`, `member: read`, `rule: R2`), and fields by their `name`. The relation kinds
are:

| Relation | Meaning |
| --- | --- |
| `exact` | Your word means this member and nothing else. |
| `broader` | Your word covers this member and at least one other. |
| `narrower` | Your word covers only part of this member. |
| `related` | Your word touches this member but is a different concept. |
| `none` | Your word has no counterpart here. Recorded so nobody maps it by guess. |

Check it with `ksre validate --definitions <this repo>/definitions --mappings <dir with your file>`.

## Report drift

`ksre drift` compares the action class each tool server declares for its tools with the verdict
each consumer passes on the same tools. Everything specific to your setup goes in a config file
that you keep outside this repo:

```yaml
declared:
  adapter: contract-yaml
  path: ./contracts                 # YAML files with `server`, `version` and `tools[]`
  server_aliases:                   # optional: two files that describe one server
    shop-admin: shop
class_map:                          # your declared words -> shared action classes
  safe: [read]
  careful: [write, destructive]
consumers:
  - name: my-gate
    adapter: js-classifier
    module: ./gate.mjs              # a JavaScript module
    function: verdictFor            # the exported function to call with each tool name
    tool_name: "{server_underscore}.{tool}"
    result_field: verdict           # the field of the returned object that holds the verdict
    verdict_map:                    # the consumer's verdict words -> shared action classes
      pass: [read]
      stop: [write, destructive]
pins:                               # optional
  - name: shop
    pinned: {contract: ./contracts/shop.yaml, pattern: '^v?(\d+\.\d+\.\d+)'}
    released: {file: ./shop/VERSION, pattern: '^v?(\d+\.\d+\.\d+)'}
```

Relative paths are relative to the config file. In `tool_name`, `{server}` is the server id,
`{server_underscore}` is the server id with hyphens turned into underscores, and `{tool}` is the
tool name. The classifier runs once, in one `node` process, for the whole tool list.

A tool with no `class` is treated as `destructive` and listed as undeclared
(rule `ksre:action-class/R2`). A tool is identified by the pair of server id and tool name.

```sh
uv run ksre drift --config path/to/drift.config.yaml          # plain text
uv run ksre drift --config path/to/drift.config.yaml --json   # the same, as JSON
```

With D the declared classes and C the consumer's verdict classes for one tool, and strictness
`read` < `write` < `destructive`, the consumer is **less strict** when max(C) < min(D),
**stricter** when min(C) > max(D), and otherwise they **agree**. The report shows a count for each
pair of declared word and verdict word, the less-strict tools, the stricter tools by server, the
undeclared tools and the pins whose versions differ.

`ksre drift` exits 0 when no tool is less strict, 1 when at least one is, and 2 on a config or
input error. Stricter tools and pin mismatches are reported but do not change the exit code.

## Develop

```sh
uv run pytest
```

The tests use made-up servers, tools and a tiny fake classifier only.

## Licence

This repo is licensed under the Apache License 2.0. The full text is in [`LICENSE`](LICENSE).

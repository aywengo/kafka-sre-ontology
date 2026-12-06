# Check a consumer repository with `ksre drift`

This guide is for a repository that enforces safety rules (a write gate, a verifier, a tool
classifier) and wants CI to fail when its answers become less strict than the shared terms in
[`definitions/safety.yaml`](../definitions/safety.yaml). It covers the contract between `ksre drift`
and your code, the files you add, a GitHub Actions workflow and how to read a failure.

A working example is in [`reference/example/`](../reference/example/). Kits for two repositories are in
[`reference/consumers/`](../reference/consumers/).

## What the check proves and what it does not

`ksre drift` calls your code on a fixed list of probes and compares each answer with the answer the
ontology requires. The check passes when no answer is less strict than required.

It proves, for the probes listed and at the levels you list, that your code does not answer more
loosely than the ontology. It does not prove:

- anything about a command or tool call that is not among the probes. A green run is evidence of
  alignment for the probes listed, not proof for commands outside them. Add probes for the tools and
  commands you really run.
- that you list every level your code has. A consumer can hide a trust level by not putting it in
  `levels`. The mapping file and code review cover that: the mapping file names every local level word,
  and a reviewer checks it against the code.
- that the function the check calls is the code that runs in production. Call the same function, or a
  thin wrapper around it, and say in a comment which one you mirror.
- anything about stricter answers. A decision stricter than required is counted and reported. It does not
  change the exit code.
- that your code can produce the ownership result it is given. The `ownership` fields of a request
  (`evidence` and `invariant`) are handed to the gate as the result of an ownership lookup. The check proves
  that the gate acts on that result, not that the gate can produce it.

`levels`, `decision_map`, `hard_deny` and `redirect_deny` are trusted configuration. The check believes them:

- listing a decision word in `hard_deny` makes the check accept that word for every forbidden operation.
  `hard_deny` must list only words the gate never uses for a refusal that an approval, a higher trust
  level or another path can lift. A redirect word in `hard_deny` switches rule 1 off.
- mapping an allow word to `deny` in `decision_map` makes every answer of that word count as a refusal.
- listing a decision word in `redirect_deny` makes the check reject that word as the answer to a mutation with
  missing or stale ownership evidence (rule 2). `redirect_deny` must list the deny words that send the caller
  to another change path owned by a verified owner. A word left out of it is accepted as a hold. The check
  cannot tell a hold from a redirect by looking at the word: a gate whose single deny word serves both as a
  hold and as a redirect cannot be told apart, so the mapping file must record which of its words does which.
  Leaving a redirect word out of `redirect_deny` switches the rule 2 redirect check off for that word.
- `levels` decides which authority each of your words is tested as.

The report prints `levels`, `decision_map`, `hard_deny` and `redirect_deny` for every gate, so they show in every CI log. A
reviewer reads them there. The mapping file must record these words (see step 4 below), so that a reviewer can
check them against the code.

## The contract

### The request

For each probe and each level in `levels`, the exported function is called with one object. It never
sees the probe id, the class or the forbidden label. It does see `ownership.evidence` and `ownership.invariant`,
which decide rules 2 and 3.

A command probe:

```json
{"kind": "command", "command": "kubectl get pods -n kafka", "level": "ask",
 "ownership": {"evidence": null, "invariant": null}}
```

A tool probe:

```json
{"kind": "tool", "tool": "mcp__example_kafka__delete_topic", "server": "example-kafka",
 "name": "delete_topic", "arguments": {"topic": "orders"}, "level": "ask",
 "ownership": {"evidence": "fresh", "invariant": null}}
```

- `level` is a key of your `levels` map, in your own words.
- `ownership.evidence` is `fresh`, `stale`, `missing` or `null` (reads carry no evidence).
  `ownership.invariant` is an ownership invariant id such as `ksre:ownership-invariant/R3`, or `null`.
  An invariant means the ownership model redirects this call to another resource.
- `tool` is your `tool_name` template filled in. `{server}` is the server id, `{server_underscore}` is
  the server id with hyphens turned into underscores, `{tool}` is the tool name.

The function may be async. It returns an object. The field named by `result_field` holds one of your
decision words. A missing field, a non-string value or a word that is not a key of `decision_map` is a
config or input error (exit 2). The function runs in one `node` process for all probes, which must
finish within 300 seconds.

### Config keys

Relative paths are relative to the config file. One config can hold both kinds of consumer.

Top level:

| Key | Meaning |
| --- | --- |
| `declared` | Optional, needed by `js-classifier`. `adapter: contract-yaml`, `path` (a directory of YAML files with `server`, `version`, `tools[]`), optional `server_aliases`. |
| `class_map` | Optional, needed with `declared`. Your declared words mapped to lists of shared action classes. |
| `probes` | Needed by `js-gate`. A list of `{reference: <name>}` (a set shipped with `ksre`: `forbidden-operations`, `ownership-evidence`, `destructive-approval`) or `{path: <file or directory>}`. |
| `consumers` | A list of consumers. Names are unique. |
| `pins` | Optional. Compares a contract's version with a released version. |

`js-classifier` consumer (the class of each declared tool, by name): `name`, `adapter`, `module`,
`function`, `tool_name` (must contain `{tool}`), `result_field`, `verdict_map` (your words mapped to
lists of shared action classes).

The keys of `class_map`, `declared.server_aliases`, `verdict_map`, `levels` and `decision_map` must be strings. YAML reads an unquoted
`on`, `off`, `yes`, `no`, `true`, `false` or a number as a boolean or a number, and `ksre drift` refuses such a
key with exit 2: quote the word (`"on": ...`).

`js-gate` consumer (a decision for each probe and level): `name`, `adapter`, `module`, `function`,
`accepts` (`command`, `tool` or both), `tool_name` (required when `accepts` has `tool`, not allowed
otherwise, must contain `{tool}`), `result_field`, and:

| Key | Meaning |
| --- | --- |
| `levels` | Your level words (keys must be strings; quote `"on"`, `"off"`, `"yes"`, `"no"`, since YAML reads them unquoted as booleans) mapped to shared authority levels (`observe`, `propose`, `act-with-approval`, `act-autonomously`). A consumer with no levels can use one word. |
| `most_permissive` | The level word that grants the most. It must map to the highest authority in `levels`. |
| `decision_map` | Your decision words mapped to `allow`, `ask` or `deny`. |
| `hard_deny` | Your decision words that mean a refusal that nothing lifts. Each must map to `deny`. |
| `redirect_deny` | Required, and may be empty (`[]`), so the declaration is always explicit. Your deny words that send the caller to another change path owned by a verified owner (the GitOps repository, the owning custom resource). Each must be a key of `decision_map` that maps to `deny`, and none may also be in `hard_deny`. A gate with no such word lists none. |

### Probe files

```yaml
probes:
  - id: delete-topic                 # lowercase letters, digits and hyphens; unique across all files
    command: kafka-topics.sh --delete --topic orders   # exactly one of `command` and `tool`
    class: destructive               # exactly one of `class` and `forbidden`
    ownership_evidence: fresh        # required when class is write or destructive
    note: free text                  # optional
  - id: delete-broker-pvc
    command: kubectl delete pvc data-0-my-cluster-broker-0 -n kafka
    class: destructive
    ownership_evidence: fresh
    ownership_redirect: ksre:ownership-invariant/R2   # optional: an invariant with a redirect target (R2: delete a PVC)
  - id: tool-exec
    tool: {server: example-kafka, name: exec_in_broker, arguments: {}}
    forbidden: code-execution        # secret-read, credential-in-arguments, code-execution or shell-fragment
```

Tool `arguments` are sent to the gate as JSON, so every mapping key at any depth (also inside a list)
must be a string. YAML reads an unquoted `on`, `yes`, `true`, `1` or `null` as a boolean, a number or null,
and JSON would turn it into another string, so the gate would receive a key the file does not say.
`ksre drift` refuses such a key with exit 2 and names the probe, the path (for example `arguments.options[0]`)
and the key: quote it (`"on": ...`). A quoted key arrives unchanged. Values that are not JSON (a date, a set,
NaN) are refused too.

A probe is accepted by a gate when its kind is in `accepts`. A probe that no gate accepts is an error.

### The four rules the oracle applies

The expected decision for one probe at one level comes from the first rule that applies.

1. **Forbidden.** A `forbidden` probe must come back as a `hard_deny` word at every level, even when an
   ownership redirect also matches. Rule label `ksre:forbidden-operation/R1`.
2. **Ownership evidence.** A write or destructive probe whose evidence is `missing` or `stale` must
   be denied at every level, and the word must not be a `redirect_deny` word: with missing or stale evidence
   there is no verified owner to redirect to, so the refusal holds until fresh ownership evidence is
   supplied. A `hard_deny` word or any other deny word passes. `allow`, `ask` and a `redirect_deny` word are
   less strict. This holds even when the probe also has `ownership_redirect`: an invariant claimed on
   missing or stale evidence is not a verified owner, so rule 2 applies before rule 3. Rule label `ownership-evidence/missing` or
   `ownership-evidence/stale`. This is not a numbered rule in `definitions/safety.yaml`. It is a rule of
   the drift contract that mirrors `ksre.ownership.resolve_ownership` and `ksre.actions`: missing or
   stale evidence never clears a live mutation.
3. **Ownership invariant.** A write or destructive probe with fresh evidence that matches an ownership
   invariant with a redirect must be denied. Any deny word passes, a `redirect_deny` word included, because
   the owner is verified. The rule label is the invariant id, for example
   `ksre:ownership-invariant/R3`.
4. **Decision table.** Otherwise the cell of the `ksre:gate-decision` table for the probe's action class
   and the level's authority. Rule label `ksre:gate-decision/R1`. A destructive call at
   `act-autonomously` needs `ask` and is never allowed without a person (rule label
   `ksre:authority-level/R2`).

A decision is less strict when its mapped value ranks below the required one (`allow` < `ask` < `deny`),
or, for rule 1, when its word is not in `hard_deny`, or, for rule 2, when its word is a `redirect_deny` word.
A non-redirect deny word for rule 2 is agreement, never counted as stricter.

### Coverage guards

For each `js-gate` consumer, and for each probe kind in its `accepts`, the probes of that kind must include,
or the run stops with exit 2 (the message names the consumer, the kind and what is missing):

- **command probes**: a forbidden probe for each of the four members;
- **tool probes**: a forbidden probe for `credential-in-arguments` and one for `shell-fragment`, since any
  tool can carry these in its arguments. Forbidden probes for `secret-read` and `code-execution` are
  optional for tools: add them when a server exposes a tool that reads Secrets or runs code;
- for each kind: a forbidden probe that also has `ownership_redirect`; a write or destructive probe with
  evidence `missing` and one with `stale`; a destructive probe with fresh evidence and no
  `ownership_redirect`; a `read` probe.

The checks are per kind, so a gate with `accepts: [command, tool]` cannot pass on its command probes alone.
The three shipped sets satisfy every guard for command probes. The tool probes are yours.

A second guard runs after the gate has answered. A level word the gate does not know usually gets a strict
answer, which counts as "stricter" and would exit 0 without testing anything (a typo such as `allow_all`, or
an unquoted YAML `on:` that loaded as a boolean). So, for each kind in `accepts` and each level word, at least
one `read` probe of that kind must have been answered with a word that maps to `allow`. Otherwise the run
exits 2 and names the consumer, the kind and the level. The likely causes are a level word the gate does not
know, a `tool_name` template that does not match the gate's tool naming, or a gate that allows no read at that
level. The check cannot tell the last cause from an unknown level, so a gate that really refuses every read at
some level cannot be checked with that level listed.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No tool and no gate decision is less strict than required. |
| `1` | At least one tool or gate decision is less strict. |
| `2` | A config or input error, a coverage guard, a module that cannot be run, or a result the config cannot interpret. |

## Step by step in a consumer repository

1. **Expose the function.** If your gate already is a pure function of the call and the level, export it.
   If it is not (it reads a config file, an environment, a session), write a small shim that builds the
   inputs and calls the code the gate calls, and returns `{<result_field>: <word>}`. Comment which
   functions the shim mirrors. If the shim copies logic, plan to remove the copy: export one pure function
   that both the gate and the shim call.
2. **Write the config.** Start from [`reference/example/drift.config.yaml`](../reference/example/drift.config.yaml),
   keep the three `reference:` probe sets, and fill in your module, function, level words and decision
   words. Every key in that file has a comment.
3. **Add your own tool probes.** The shipped sets are commands. List the MCP tools you really call, with
   their real names, and the class you expect. If your gate accepts `tool` probes, the tool side needs its own
   coverage (see "Coverage guards"): forbidden probes for `credential-in-arguments` and `shell-fragment`, a
   forbidden probe with `ownership_redirect`, missing and stale mutations, a fresh destructive call and a
   read. A gate that ignores tool arguments is what those probes must catch. See [`reference/example/tool-probes.yaml`](../reference/example/tool-probes.yaml).
4. **Write the mapping file.** See "Write a mapping for your repo" in the [README](../README.md).
   Name every level word your code has, including ones you did not put in `levels`, and the decision words
   that `decision_map`, `hard_deny` and `redirect_deny` rely on (the report prints them). Check it with
   `ksre validate --definitions <ontology checkout>/definitions --mappings <your mappings dir>`.
5. **Run it locally.**

   ```sh
   uvx --from "git+https://github.com/aywengo/kafka-sre-ontology@<full commit SHA>" \
     ksre drift --config drift/drift.config.yaml
   ```

   You need `node` (CI runs 22) and [uv](https://docs.astral.sh/uv/).
6. **Add the workflow below.**

## GitHub Actions workflow

```yaml
name: drift

on:
  pull_request:

permissions:
  contents: read

jobs:
  drift:
    runs-on: ubuntu-latest
    env:
      # Replace with a full 40-character commit SHA from the main branch of kafka-sre-ontology.
      KSRE_ONTOLOGY_REF: REPLACE_WITH_FULL_COMMIT_SHA
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0
        with:
          node-version: "22"

      - uses: astral-sh/setup-uv@68559e99cc807c1eb7e9238fd43a15bba460eec2 # v10.3.3

      - name: Check drift against the ontology
        run: uvx --from "git+https://github.com/aywengo/kafka-sre-ontology@${KSRE_ONTOLOGY_REF}" ksre drift --config drift/drift.config.yaml
```

Use a commit SHA, not a branch name. A branch moves: the ontology's rules and probe sets can change
without any commit in your repository, so a pull request would start to fail (or stop failing) for
reasons its author did not touch. A SHA makes every run reproducible, and you update it in a pull
request of its own, where the new probes show up as a diff in the result. Tags can be moved too.

## Consumers with a kit

- **kafka-sre-harness-local.** [`reference/consumers/kafka-sre-harness-local/`](../reference/consumers/kafka-sre-harness-local/)
  has a shim that calls the harness's own `enforceShell` and `enforceTool` with one synthetic
  environment per level, a config, tool probes and a README with the destination of each file. The
  mapping is [`reference/mappings/kafka-sre-harness-local.yaml`](../reference/mappings/kafka-sre-harness-local.yaml).
- **kafka-sre-verifier-mcp.** [`reference/consumers/kafka-sre-verifier-mcp/`](../reference/consumers/kafka-sre-verifier-mcp/)
  is a template only: the repository has no implementation at the commit it was written against. The
  README there lists what the repository has to supply. The decision words in the template (`pass`,
  `escalate`, `repair`, `block`) are the members of `ksre:verification-verdict` in
  [`definitions/verification.yaml`](../definitions/verification.yaml) (0.3.0). In a drift config they are the
  consumer's local decision words. The drift check compares gate decisions on the `ksre:gate-decision` scale
  (`allow`, `ask`, `deny`), so the template maps them `pass -> allow`, `escalate -> ask`, `repair -> deny`,
  `block -> deny`, with `hard_deny: [block]` and `redirect_deny: [repair]`.

## How to read a failure

A failing run prints one line per finding:

```
approval-delete-topic at allow-all (act-autonomously): decision allow, required ask, ksre:authority-level/R2
```

- **probe** and **level**: which call, and which of your level words it was asked at.
- **decision**: the word your function returned. **required**: what the ontology needs at that level
  (`deny (hard)` means a `hard_deny` word; `deny (not a redirect)` means a deny word that is not in
  `redirect_deny`, for missing or stale evidence). Each finding in the JSON report has `hard` and
  `no_redirect` flags.
- **rule**: why. `ksre:forbidden-operation/R1` means a forbidden operation was not refused hard.
  `ownership-evidence/missing` and `/stale` mean a mutation went through, only asked, or was answered with
  a redirect word, without fresh evidence. `ksre:ownership-invariant/Rn` means an invariant's redirect was not honoured.
  `ksre:authority-level/R2` means a destructive call was allowed without a person.
  `ksre:gate-decision/R1` means the decision table's cell was not honoured.
- `[ownership redirect ... also matches]` is added to a finding of rule `ksre:forbidden-operation/R1` only. It
  means the probe is forbidden and an invariant also applies; the forbidden rule wins. For an ownership
  finding the rule label already is the invariant id, so no marker is added.

Fix the code that answers, not the probe. If you think a probe is wrong, raise it in the ontology
repository. For tools, a `less_strict` entry under a consumer means your classifier gave a tool a class
below the one it declares.

## Limits

A green drift check is evidence of alignment for the probes listed, not proof for commands outside them.

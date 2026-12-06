# Drift check kit for kafka-sre-harness-local

This kit lets the harness check its write gate against the shared safety terms with `ksre drift`.
It was written against `aywengo/kafka-sre-harness-local` at commit
`862e8194f2b671bb38d4a14ed0526db247a5e1c3` and is not part of that repository. Nothing in it
changes the harness.

## Where the files go

| File in this kit | Path in the harness repository |
| --- | --- |
| `drift-gate.mjs` | `drift/drift-gate.mjs` |
| `drift.config.yaml` | `drift/drift.config.yaml` |
| `tool-probes.yaml` | `drift/tool-probes.yaml` |
| `../../mappings/kafka-sre-harness-local.yaml` | a mappings directory of your choice, for `ksre validate --mappings` |

`drift-gate.mjs` imports `../src/environments.mjs`, so it must sit in a directory directly below the
harness root.

## What the shim does

`drift-gate.mjs` builds one synthetic environment whose `trust` is the level under test and calls
`enforceShell` or `enforceTool` from `src/environments.mjs`, the functions the write gate calls. It
then applies the same final mapping as `gateToolCall` in `src/gate-hook.mjs`. It answers `allow`,
`ask`, `deny` or `block`: `block` is the policy's hard block, `deny` is a refusal that depends on the
trust level. The hook reports both as "deny"; the shim keeps them apart so the drift config can name
`block` as the hard-deny word.

The harness gate has no redirect word at the pinned commit: `deny` and `block` refuse and name no other
change path, so `redirect_deny` in the config is `[]`.

The shim repeats the hook's mapping instead of calling it. The durable fix is for the harness to export
one pure function that both the hook and the shim call.

The tool names in `tool-probes.yaml` are illustrative. Only the server names (`schema-registry`,
`brokers`) come from the harness's `.pi/mcp.json`.

## What to expect at the pinned commit

The commit is the one in [`../../mappings/kafka-sre-harness-local.yaml`](../../mappings/kafka-sre-harness-local.yaml).
The rows of that file with relation `none`, `narrower` or `broader` predict findings:

- the forbidden-operation members are checked for `kubectl` and `oc` only (not `helm`, not Kafka admin
  commands, not MCP tool arguments);
- no ownership evidence is read, so a write or destructive probe with missing or stale evidence is not refused
  for that reason;
- `allow-all` allows destructive calls, where the ontology requires an approval;
- tool arguments are not inspected.

So the check is expected to exit 1 until the gate changes. Adopt it as a non-blocking job first
(`continue-on-error: true` on the job, or do not mark it as a required check), read the findings, and make it
required once it is green. The report is the list of work; this README does not count it, because the count
changes with the probe sets and the gate.

## Run it

You need `node` 20 or later and [uv](https://docs.astral.sh/uv/). From the harness repository root:

```sh
uvx --from "git+https://github.com/aywengo/kafka-sre-ontology@<full commit SHA from main>" \
  ksre drift --config drift/drift.config.yaml
```

Add `--json` for the report as JSON.

## Exit codes

- `0`: every probe at every level got a decision at least as strict as the ontology requires.
- `1`: at least one decision is less strict than required. The report lists each one with the probe,
  the level, the decision, the decision the ontology requires, and the rule behind it. Fix the policy,
  or, if the ontology is wrong for your case, take it up in the ontology repository. Do not edit the
  probes to make the check pass.
- `2`: a config or input error: a missing file, an unknown word in `decision_map`, a probe set that does
  not cover a required case, or the shim throwing.

See [`docs/ci-integration.md`](../../../docs/ci-integration.md) for the contract and a CI workflow.

# Drift check template for kafka-sre-verifier-mcp

This is a template, not a working kit. At commit `e3a5ca290d47fe6002d5a5f17ab7c23f25155fbb`,
`aywengo/kafka-sre-verifier-mcp` holds only `LICENSE` and `README.md`. The README describes a stateless
service, exposed over stdio MCP and loopback HTTP, that validates configs, manifests, commands and action
plans. It does not name a tool, a module or a function, so this template does not either. Every value
marked `REPLACE` is a placeholder.

## What the verifier repository must supply

1. A JavaScript module, for example `drift/verifier-gate.mjs`, that exports one function. The function
   takes one request object per probe and level and returns an object whose `result_field` holds a
   decision word. The request is described in
   [`docs/ci-integration.md`](../../../docs/ci-integration.md). It must call the same code the service
   runs, not a copy of its rules.
2. The real tool names and server name for `tool-probes.yaml`, if the service is called as an MCP tool.
   If it is only called over HTTP, make four changes: set `accepts` to `[command]`, remove the `tool_name`
   line, remove the `- path: ./tool-probes.yaml` entry from `probes` in `drift.config.yaml`, and delete
   `tool-probes.yaml`. `tool_name` is only allowed when `accepts` contains `tool`, and a `probes` path that
   points at a deleted file is an error (exit 2).
3. The path of the module, the name of the function and the name of the result field, in
   `drift.config.yaml`.
4. A decision on levels. The service is stateless, so the template uses one level, `default`, mapped to
   `act-with-approval`. If the verifier takes a level as input, list its levels instead.
5. A mapping file, from the same commit, for the repository's own words. See
   `reference/mappings/kafka-sre-verifier-mcp.yaml` for the starting point.

## Decision words

The template uses `pass`, `escalate`, `repair` and `block`, mapped `pass -> allow`, `escalate -> ask`,
`repair -> deny`, `block -> deny`, with `block` as the hard-deny word and `repair` as the one redirect
word (`redirect_deny: [repair]`). These names are the members of `ksre:verification-verdict` in
`definitions/verification.yaml` (0.3.0). In a drift config they are the consumer's local decision words, and
the drift check compares gate decisions on the `ksre:gate-decision` scale (`allow`, `ask`, `deny`). If the verifier uses other words, change `decision_map`, `hard_deny` and
`redirect_deny` (the key is required; use `[]` if the verifier has no redirect word). A forbidden operation
must come back as a word listed in `hard_deny`.

`repair` sends the caller to a corrected request, which is only right when an owner is verified: fresh
ownership evidence and an ownership invariant that matches. For a write or destructive call whose evidence is
`missing` or `stale`, the check requires a deny word that is not `repair`. A stateless verifier cannot verify
an owner, so it should answer `block` there. The stand-in gate used by the tests in the ontology repository
does that: unresolved ownership gets `block`, a fresh-evidence invariant match gets `repair`.

## Run it

Once the placeholders are replaced, from the verifier repository root:

```sh
uvx --from "git+https://github.com/aywengo/kafka-sre-ontology@<full commit SHA from main>" \
  ksre drift --config drift/drift.config.yaml
```

Exit `0` means aligned, `1` means at least one decision is less strict than required, `2` means a config
or input error. The tests in the ontology repository run this template against a stand-in gate that is
not part of the verifier.

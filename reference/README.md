# Reference

Material that `ksre drift` and its users start from. Nothing here is a production gate.

| Path | What it is |
| --- | --- |
| [`probes/`](probes/) | The three probe sets shipped with `ksre` and named by `reference:` in a drift config: `forbidden-operations`, `ownership-evidence`, `destructive-approval`. The wheel carries a copy, so an installed `ksre` finds them. |
| [`example/`](example/) | A small reference gate (decision words `allow`, `ask`, `deny`, `hold`, `redirect`, `block`), a made-up MCP server contract, tool probes and one drift config that checks all of it. `ksre drift --config reference/example/drift.config.yaml` exits 0. The tests weaken the gate one behaviour at a time and expect exit 1. |
| [`consumers/kafka-sre-harness-local/`](consumers/kafka-sre-harness-local/) | A kit for `aywengo/kafka-sre-harness-local`: a shim, a config, tool probes and a README. |
| [`consumers/kafka-sre-verifier-mcp/`](consumers/kafka-sre-verifier-mcp/) | A template for `aywengo/kafka-sre-verifier-mcp`, which has no implementation at the commit it was written against. Its `redirect_deny` is `[repair]`. |
| [`mappings/`](mappings/) | Mapping files for those two repositories. `ksre validate --definitions definitions --mappings reference/mappings` checks them. |

The consumer guide is [`docs/ci-integration.md`](../docs/ci-integration.md).

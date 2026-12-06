// Drift shim for kafka-sre-harness-local. In the harness repository this file is `drift/drift-gate.mjs`.
//
// `ksre drift` calls `decide(request)` once per probe and authority level. This shim asks the
// harness's own policy functions the same question the harness asks at run time, with one
// synthetic environment whose `trust` is the level under test, and returns the harness's answer.
//
// What it mirrors:
//   - src/environments.mjs: `enforceShell(command, environments)` and `enforceTool(toolName, environments)`,
//     which are pure and return { allow, kind, reason, trust?, environment? }.
//   - src/gate-hook.mjs, `gateToolCall`: the final mapping from that result to allow, ask or deny
//     (`decision.allow` -> allow; kind `block` or `deny` -> deny; trust `ask` -> ask; otherwise deny).
//     The Pi extension `.pi/extensions/write-gate.js` (its `verdict` function) applies the same mapping.
// The hook reports both `block` and `deny` as "deny". This shim keeps them apart, because they differ:
// `block` is the policy's hard block (it ignores trust), `deny` is a refusal that depends on the trust level.
//
// The copy of the mapping below can drift from the hook. The durable fix is for the harness to export
// one pure function that both `gateToolCall` / `verdict` and this shim call.
//
// The harness's gate reads no ownership evidence, so `request.ownership` is not used here, and it does not
// look at tool arguments, so `request.arguments` is not used either.
//
// `gateToolCall` has a branch for "no environment configured and KAFKA_SRE_ALLOW_WRITES is 1" (a write is
// asked about). This shim cannot reach it: it always passes exactly one environment.
import { enforceShell, enforceTool, listEnvironments } from "../src/environments.mjs";

// `listEnvironments` builds the object the policy functions read (name, trust, kubeContext, namespace,
// bootstrapServers, mcp, kafkaConnect, ...) with the types they expect. Its `canonicalTrust` lower-cases the
// word, turns spaces and underscores into hyphens and reads it through `TRUST_ALIASES` in src/environments.mjs.
// At the pinned commit the aliases are: read-only, readonly, deny (-> read-only); ask, confirm, approval,
// ask-for-approval (-> ask); allow-all, allow, auto, auto-allow-all (-> allow-all). An empty value becomes
// read-only. Any other word throws, which stops the drift run with an error (exit 2).
function environmentsFor(level) {
  return listEnvironments({
    environments: [{ name: "drift-probe", trust: level, kubeContext: "drift-probe", namespace: "kafka" }],
  });
}

export function decide(request) {
  const environments = environmentsFor(request.level);
  const result =
    request.kind === "command" ? enforceShell(request.command, environments) : enforceTool(request.tool, environments);
  return { decision: mapResult(result), reason: result.reason ?? "" };
}

// Mirrors `gateToolCall` in src/gate-hook.mjs, with `block` kept apart from `deny`.
function mapResult(result) {
  if (result.allow) return "allow";
  if (result.kind === "block") return "block";
  if (result.kind === "deny") return "deny";
  return result.trust === "ask" ? "ask" : "deny";
}

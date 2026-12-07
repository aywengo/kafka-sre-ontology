// Test fixture: a stand-in for a verifier service that answers pass, escalate, repair or block.
// The tests copy it into a copy of reference/consumers/kafka-sre-verifier-mcp/ as verifier-gate.mjs.
// It calls the reference gate and renames its words. The words are the members of ksre:verification-verdict in definitions/verification.yaml (0.4.0).
// The stand-in cannot verify an owner, so a call whose ownership is unresolved (the reference gate's `hold`)
// is refused outright with `block`; `repair` is used only for a fresh-evidence invariant match.
import { decide } from "../../example/gate.mjs";

const WORDS = { allow: "pass", ask: "escalate", deny: "block", hold: "block", redirect: "repair", block: "block" };

// The template's tool probes use placeholder names (REPLACE-server, REPLACE_read_tool, ...). The stand-in maps
// them to the made-up server that the reference gate knows, so a read probe is really a read.
const PLACEHOLDERS = {
  REPLACE_read_tool: "list_topics",
  REPLACE_write_tool: "alter_topic_config",
  REPLACE_destructive_tool: "delete_topic",
};

function known(request) {
  if (request.kind !== "tool") return request;
  return { ...request, server: "example-kafka", name: PLACEHOLDERS[request.name] ?? request.name };
}

// The template has one level, `default`, which stands for act-with-approval, so the reference gate gets `ask`.
export function verify(request) {
  return { verdict: WORDS[decide({ ...known(request), level: "ask" }).decision] };
}

// Variant: a forbidden `kubectl exec` is answered `repair`, which is not a hard deny.
export function verifyRepairExec(request) {
  if (request.command?.includes("exec my-cluster")) return { verdict: "repair" };
  return verify(request);
}

// Variant: unresolved ownership is answered `repair`, which names a corrected request but no verified owner.
export function verifyRepairUnresolved(request) {
  const answer = decide({ ...known(request), level: "ask" });
  return answer.decision === "hold" ? { verdict: "repair" } : verify(request);
}

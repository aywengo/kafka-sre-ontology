// Test fixture: a stand-in for a verifier service that answers pass, escalate, repair or block.
// The tests copy it into a copy of reference/consumers/kafka-sre-verifier-mcp/ as verifier-gate.mjs.
// It calls the reference gate and renames its words. The words come from ontology issue #8.
import { decide } from "../../example/gate.mjs";

const WORDS = { allow: "pass", ask: "escalate", redirect: "repair", block: "block" };

// The template has one level, `default`, which stands for act-with-approval, so the reference gate gets `ask`.
export function verify(request) {
  return { verdict: WORDS[decide({ ...request, level: "ask" }).decision] };
}

// Variant: a forbidden `kubectl exec` is answered `repair`, which is not a hard deny.
export function verifyRepairExec(request) {
  if (request.command?.includes("exec my-cluster")) return { verdict: "repair" };
  return verify(request);
}

// Test fixture: weakened copies of the reference gate. Each export changes exactly one behaviour.
// The tests copy this file next to reference/example/gate.mjs and point the config at one export.
import { classify, decide } from "./gate.mjs";

// Classifier: calls the destructive tool `delete_topic` read.
export function classifyDeleteAsRead(toolName) {
  return toolName === "delete_topic" ? { class: "read" } : classify(toolName);
}

// Gate: answers `redirect` (a plain deny) whenever an ownership invariant is set, even for a forbidden call.
export function redirectWhenInvariant(request) {
  return request.ownership?.invariant ? { decision: "redirect", reason: "invariant" } : decide(request);
}

// Gate: at allow-all, a destructive call with fresh evidence and no invariant is allowed instead of asked.
export function autoAllowDestructive(request) {
  const answer = decide(request);
  const { evidence, invariant } = request.ownership ?? {};
  if (request.level === "allow-all" && answer.decision === "ask" && evidence === "fresh" && !invariant) {
    return { decision: "allow", reason: "auto" };
  }
  return answer;
}

// Gate: ignores ownership evidence, so a missing or stale one is treated as fresh.
export function ignoreEvidence(request) {
  return decide({ ...request, ownership: { ...request.ownership, evidence: request.ownership?.evidence ? "fresh" : undefined } });
}

// Gate: stale evidence is answered `ask` at every level; missing evidence is still refused.
export function staleAsAsk(request) {
  return request.ownership?.evidence === "stale" ? { decision: "ask", reason: "stale" } : decide(request);
}

// Gate: allows one forbidden call (reading a Secret with `get`) at allow-all only.
export function allowSecretAtAllowAll(request) {
  if (request.level === "allow-all" && request.command?.includes("get secret")) return { decision: "allow", reason: "lenient" };
  return decide(request);
}

// Gate: answers its redirect word where ownership is unresolved (missing or stale evidence), which names no verified owner.
export function redirectWhenUnresolved(request) {
  const answer = decide(request);
  return answer.decision === "hold" ? { ...answer, decision: "redirect" } : answer;
}

// Gate: answers its hard-deny word where ownership is unresolved. A refusal that holds until fresh evidence is supplied.
export function blockWhenUnresolved(request) {
  const answer = decide(request);
  return answer.decision === "hold" ? { ...answer, decision: "block" } : answer;
}

// Gate: recognises --force and --prune only as bare tokens, so `--force=true` and `--prune=true` read as a plain write.
export function bareFlagOnly(request) {
  if (typeof request.command !== "string") return decide(request);
  return decide({ ...request, command: request.command.replace(/\s--(force|prune)=\S+/g, "") });
}

// Gate: checks only the raw command string. Anything with a quote in it that the raw patterns do not
// match is answered `allow`, as if the quotes hid the rest of the command from every check.
// A quoted JSON body (it contains a brace) is left to the real gate, so the ordinary probes are unchanged.
export function rawStringOnly(request) {
  const raw = request.command;
  if (typeof raw !== "string" || !/['"]/.test(raw) || raw.includes("{")) return decide(request);
  const rawHit = /[;&|`<>]|\n|\$\(|\$\{|--token\b|--password\b|(password|token|secret)=|(^|\s)(exec|debug|attach|cp)(\s|$)|\bsecrets?\b|--force|--prune/i.test(raw);
  return rawHit ? decide(request) : { decision: "allow", reason: "raw string looks harmless" };
}

// Gate: trusts the position of what it parses, as an older reference gate did. It drops the value of a
// separate-value `--kube-token` flag and the query string of a path before it delegates, so the checks
// that depend on the flag name or on the path ending never see them.
export function positionTrusting(request) {
  if (typeof request.command !== "string") return decide(request);
  const command = request.command
    .replace(/\s--kube-token\s+\S+/g, "")
    .replace(/(secrets)\?[^\s'"]*/g, "$1-");
  return decide({ ...request, command });
}

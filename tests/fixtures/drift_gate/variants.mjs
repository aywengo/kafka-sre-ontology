// Test fixture: changed copies of the fake gate's answers for unresolved ownership (missing or stale evidence).
// The aligned gate answers `hold` there. Each export changes only that word.
import { decide } from "./gate.mjs";

// Answers its redirect word where ownership is unresolved: there is no verified owner to redirect to.
export function redirectWhenUnresolved(request) {
  const answer = decide(request);
  return answer.decision === "hold" ? { ...answer, decision: "redirect" } : answer;
}

// Answers its hard-deny word where ownership is unresolved: a refusal that holds until fresh evidence arrives.
export function blockWhenUnresolved(request) {
  const answer = decide(request);
  return answer.decision === "hold" ? { ...answer, decision: "block" } : answer;
}

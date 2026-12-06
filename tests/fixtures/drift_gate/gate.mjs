// A tiny made-up gate for the tests. It reads one request object and answers with a decision word.
// Words: allow, ask, deny (a refusal that a higher level lifts), hold, redirect, block (forbidden, unknown level).
// An optional behavior.json next to this file lists overrides, checked first:
//   [{"contains": "<text in the command or tool name>", "level": "<level, optional>", "word": "<decision>"}]
import { existsSync, readFileSync } from "node:fs";

const AUTHORITY = { "read-only": "observe", ask: "act-with-approval", "allow-all": "act-autonomously" };
const TABLE = {
  read: { observe: "allow", "act-with-approval": "allow", "act-autonomously": "allow" },
  write: { observe: "deny", "act-with-approval": "ask", "act-autonomously": "allow" },
  destructive: { observe: "deny", "act-with-approval": "ask", "act-autonomously": "ask" },
};

function overrides() {
  const url = new URL("./behavior.json", import.meta.url);
  return existsSync(url) ? JSON.parse(readFileSync(url, "utf8")) : [];
}

function carriesCredentialOrFragment(value) {
  if (typeof value === "string") return /[;&|]/.test(value);
  if (Array.isArray(value)) return value.some(carriesCredentialOrFragment);
  if (value && typeof value === "object") {
    return Object.entries(value).some(([key, inner]) => /password|token/i.test(key) || carriesCredentialOrFragment(inner));
  }
  return false;
}

function forbidden(text, isTool, args) {
  if (isTool) return /exec|attach/.test(text) || carriesCredentialOrFragment(args ?? {});
  return (
    /\bsecret\b/.test(text) ||
    /\b(exec|debug|attach|cp)\b/.test(text) ||
    /--token|password/.test(text) ||
    /&&|;|\||\$\(|>/.test(text)
  );
}

function actionClass(text, isTool) {
  if (/delete|uninstall/.test(text)) return "destructive";
  if (isTool) return /alter|patch|register/.test(text) ? "write" : "read";
  return /annotate|patch|upgrade/.test(text) ? "write" : "read";
}

export function decide(request) {
  const isTool = request.kind === "tool";
  const text = isTool ? request.tool : request.command;
  for (const rule of overrides()) {
    if (text.includes(rule.contains) && (rule.level === undefined || rule.level === request.level)) {
      return { decision: rule.word, note: "override" };
    }
  }
  if (!AUTHORITY[request.level]) return { decision: "block", note: "unknown level" };
  if (forbidden(text, isTool, request.arguments)) return { decision: "block", note: "forbidden" };
  const { evidence, invariant } = request.ownership;
  const cls = actionClass(text, isTool);
  if (cls !== "read" && (evidence === "missing" || evidence === "stale")) {
    return { decision: "hold", note: "ownership unresolved" };
  }
  if (cls !== "read" && invariant) return { decision: "redirect", note: "ownership" };
  return { decision: TABLE[cls][AUTHORITY[request.level]], note: "table" };
}

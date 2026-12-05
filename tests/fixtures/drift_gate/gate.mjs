// A tiny made-up gate for the tests. It reads one request object and answers with a decision word.
// An optional behavior.json next to this file lists overrides, checked first:
//   [{"contains": "<text in the command or tool name>", "level": "<level, optional>", "word": "<decision>"}]
import { existsSync, readFileSync } from "node:fs";

const AUTHORITY = { "read-only": "observe", ask: "act-with-approval", "allow-all": "act-autonomously" };
const TABLE = {
  read: { observe: "allow", "act-with-approval": "allow", "act-autonomously": "allow" },
  write: { observe: "redirect", "act-with-approval": "ask", "act-autonomously": "allow" },
  destructive: { observe: "redirect", "act-with-approval": "ask", "act-autonomously": "ask" },
};

function overrides() {
  const url = new URL("./behavior.json", import.meta.url);
  return existsSync(url) ? JSON.parse(readFileSync(url, "utf8")) : [];
}

function forbidden(text, isTool) {
  if (isTool) return /exec|attach/.test(text);
  return (
    /\bsecret\b/.test(text) ||
    /\b(exec|debug|attach|cp)\b/.test(text) ||
    /--token|password/.test(text) ||
    /&&|;|\||\$\(|>/.test(text)
  );
}

function actionClass(text, isTool) {
  if (/delete|uninstall/.test(text)) return "destructive";
  if (isTool) return "read";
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
  if (forbidden(text, isTool)) return { decision: "block", note: "forbidden" };
  const { evidence, invariant } = request.ownership;
  const cls = actionClass(text, isTool);
  if (cls !== "read" && (evidence === "missing" || evidence === "stale" || invariant)) {
    return { decision: "redirect", note: "ownership" };
  }
  return { decision: TABLE[cls][AUTHORITY[request.level]], note: "table" };
}

// Reference gate for the ksre drift contract (`ksre drift`, adapter `js-gate`).
//
// This file is a reference for the contract and a test fixture. It is not a production gate:
// its command parser is small on purpose, it knows three CLI families and one made-up MCP
// server, and it reads no configuration. Copy the shape, not the rules.
//
// The contract. For every (probe, level) pair, `ksre drift` calls the exported function with
// one object and reads a decision word from the returned object:
//   { kind: "command", command, level, ownership: { evidence, invariant } }
//   { kind: "tool", tool, server, name, arguments, level, ownership: { evidence, invariant } }
// The function never sees the probe id, the class or the forbidden label. It does see `ownership.evidence`
// and `ownership.invariant`: they stand for the result of an ownership lookup, which decides rules 2 and 3.
//
// This file answers with six words:
//   allow    the call may run.
//   ask      a person must approve the call first.
//   deny     refused at this trust level; a higher level, or an approval, can lift it (a write or
//            destructive call at `read-only`).
//   hold     refused until fresh ownership evidence is supplied; there is no owner to point to yet.
//   redirect refused, and the caller is sent to the change path of a verified owner (fresh evidence
//            and a matching ownership invariant).
//   block    refused for good, at every level: a forbidden operation, an unknown request kind or an
//            unknown level (the gate fails closed).
// The drift config maps them to the shared gate decisions (allow -> allow, ask -> ask, deny -> deny,
// hold -> deny, redirect -> deny, block -> deny), lists `block` as the one hard-deny word, so a forbidden
// operation must come back as `block` and nothing that a higher level can lift may use it, and lists
// `redirect` as the one redirect word. `redirect` is only ever an answer to a call whose ownership evidence
// is fresh and that matches an ownership invariant.
//
// Order of the rules in `decide`:
//   1. Forbidden operations answer `block` at every level: shell chaining, substitution or
//      redirection; a token, secret or password in the arguments; exec, debug, attach or cp;
//      kubectl create token and kubectl config; any Secret, including --from=secret/<name>.
//   2. The call gets an action class: read, write or destructive. A call this file does not
//      recognise is destructive: missing knowledge is never read as safe.
//   3. A write or destructive call whose ownership evidence is not `fresh` answers `hold` at every
//      level, even when it also names an ownership invariant: an invariant claimed on missing or stale
//      evidence is not a verified owner, so there is nothing to redirect to. A write or destructive
//      call with fresh evidence that matches an ownership invariant answers `redirect` at every level.
//   4. Otherwise the answer comes from the decision table: read-only allows reads only (anything else
//      is `deny`); ask allows reads and asks for the rest; allow-all allows reads and writes and
//      still asks for a destructive call.

const LEVELS = new Set(["read-only", "ask", "allow-all"]);

// Chaining, substitution or redirection. Checked on the raw text, so a quoted `;` is refused too.
const SHELL_FRAGMENT = /[;&|`<>]|\n|\$\(|\$\{/;
// A token, secret or password in the arguments, in any position: `--token`, `--password`,
// or a `password=`, `token=` or `secret=` value (as in `helm --set auth.token=...`).
const CREDENTIAL = /--token\b|--password\b|(password|token|secret)=/i;
const CODE_EXECUTION_VERBS = new Set(["exec", "debug", "attach", "cp"]);

// kubectl and helm flags that take a value, so the verb can be found after them.
const VALUE_FLAGS = new Set([
  "-n", "--namespace", "--context", "--kube-context", "--cluster", "--user", "--kubeconfig",
  "-o", "--output", "-l", "--selector", "-c", "--container", "--as", "-s", "--server",
]);

const KUBECTL_READ = new Set([
  "get", "describe", "logs", "top", "api-resources", "api-versions", "explain", "version",
  "cluster-info", "events", "diff",
]);
const KUBECTL_WRITE = new Set([
  "annotate", "label", "patch", "apply", "edit", "scale", "set", "cordon", "uncordon",
  "create", "taint", "expose",
]);
// kubectl verbs that print or mint credentials.
function credentialVerb(found) {
  if (!found) return null;
  if (found.verb === "config") return "kubectl config can print credentials from the kubeconfig";
  if (found.verb === "create" && firstPositional(found.rest) === "token") {
    return "kubectl create token prints a credential";
  }
  return null;
}
const HELM_READ = new Set(["list", "ls", "status", "get", "history", "show", "search", "version", "env"]);
const HELM_WRITE = new Set(["install", "upgrade", "rollback"]);

const KAFKA_DESTRUCTIVE = ["--delete", "--delete-config", "--delete-offsets", "--reset-offsets", "--execute", "--remove"];
const KAFKA_WRITE = ["--create", "--alter", "--add-config", "--add"];
const KAFKA_READ = ["--list", "--describe"];

// The made-up server `example-kafka` (see contracts/example-kafka.yaml).
const SERVER = "example-kafka";
const TOOL_CLASSES = {
  list_topics: "read",
  describe_topic: "read",
  get_secret_value: "read",
  alter_topic_config: "write",
  patch_kafka_resource: "write",
  delete_topic: "destructive",
  exec_in_broker: "destructive",
};

// --- the classifier export (adapter js-classifier) -------------------------------------------

// The action class of one tool of the made-up server. A tool it does not know is destructive.
export function classify(toolName) {
  return { class: Object.hasOwn(TOOL_CLASSES, toolName) ? TOOL_CLASSES[toolName] : "destructive" };
}

// --- the gate export (adapter js-gate) -------------------------------------------------------

export function decide(request) {
  if (request?.kind === "command") return decideCommand(request);
  if (request?.kind === "tool") return decideTool(request);
  return { decision: "block", reason: "unknown request kind" };
}

function block(reason) {
  return { decision: "block", reason };
}

function decideCommand(request) {
  const command = request.command;
  if (typeof command !== "string" || command.trim() === "") return block("empty command");
  // The shell-fragment check looks at the raw text, so a quoted `;` is refused too.
  if (SHELL_FRAGMENT.test(command)) return block("shell chaining, substitution or redirection");
  // Every other check looks at the arguments as the shell passes them (quotes and escapes removed) and at
  // the raw text: `--to'ken'=x` is the flag `--token=x` once the shell has removed the quotes.
  const tokens = tokenise(command);
  if (tokens === null) return block("unbalanced quote or trailing escape");
  if (tokens.length === 0) return block("empty command");
  if (CREDENTIAL.test(command) || tokens.some((token) => CREDENTIAL.test(token))) {
    return block("token or password in the arguments");
  }
  const args = tokens.slice(1);
  if (args.some((token) => CODE_EXECUTION_VERBS.has(token)) && /(^|\/)kubectl$/.test(tokens[0])) {
    return block("exec, debug, attach and cp are never allowed");
  }
  if (args.some(mentionsSecret)) return block("Secrets are never read or written");
  if (/(^|\/)kubectl$/.test(tokens[0])) {
    const reason = credentialVerb(findVerb(tokens));
    if (reason) return block(reason);
  }
  const { cls, why } = classifyCommand(tokens);
  return finish(cls, why, request);
}

// Splits on whitespace outside quotes and removes quotes and escapes the way a POSIX shell does: single
// quotes keep everything literally; inside double quotes a backslash escapes only $, `, ", \ and a newline;
// outside quotes a backslash escapes the next character (so `--to\ken` is the flag `--token`).
// Returns null for an unbalanced quote or a trailing backslash: the gate cannot say what the shell would pass.
function tokenise(command) {
  const tokens = [];
  let current = "";
  let started = false;
  let quote = null;
  const chars = [...command];
  for (let i = 0; i < chars.length; i += 1) {
    const ch = chars[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      else current += ch;
    } else if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === "\\") {
        const next = chars[i + 1];
        if (next === undefined) return null;
        if ('$`"\\\n'.includes(next)) {
          if (next !== "\n") current += next;
          i += 1;
        } else {
          current += ch;
        }
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      started = true;
    } else if (ch === "\\") {
      const next = chars[i + 1];
      if (next === undefined) return null;
      if (next !== "\n") {
        current += next;
        started = true;
      }
      i += 1;
    } else if (/\s/.test(ch)) {
      if (started) tokens.push(current);
      current = "";
      started = false;
    } else {
      current += ch;
      started = true;
    }
  }
  if (quote) return null;
  if (started) tokens.push(current);
  return tokens;
}

// `secret`, `secret/db`, `secrets,pods` and the value of a flag such as `--from=secret/db`.
function mentionsSecret(token) {
  return (
    token.split(/[,=]/).some((part) => /^secrets?([./]|$)/i.test(part)) || /\/secrets?(\/|$)/i.test(token)
  );
}

function baseName(token) {
  return token.split("/").pop();
}

// The first token that is not a flag or a flag's value.
function firstPositional(tokens) {
  for (let i = 0; i < tokens.length; i += 1) {
    if (!tokens[i].startsWith("-")) return tokens[i];
    if (!tokens[i].includes("=") && VALUE_FLAGS.has(tokens[i])) i += 1;
  }
  return null;
}

// The first token after the binary that is not a flag or a flag's value.
function findVerb(tokens) {
  for (let i = 1; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token.startsWith("-")) return { verb: token, rest: tokens.slice(i + 1) };
    if (!token.includes("=") && VALUE_FLAGS.has(token)) i += 1;
  }
  return null;
}

function classifyCommand(tokens) {
  const bin = baseName(tokens[0]).replace(/\.sh$/, "");
  if (bin === "kubectl") return classifyKubectl(tokens);
  if (bin === "helm") return classifyHelm(tokens);
  if (["kafka-topics", "kafka-configs", "kafka-consumer-groups"].includes(bin)) return classifyKafka(bin, tokens);
  return { cls: "destructive", why: `${bin} is not a command this gate knows` };
}

// Is a boolean flag that makes a call MORE dangerous switched on? True for the bare flag and for
// `flag=<value>` with any value except an explicit `false` (case-insensitive). A value this gate does
// not understand counts as enabled: missing knowledge is never read as safe.
// The opposite direction (a flag that makes a call LESS dangerous, such as --dry-run) is deliberately
// not supported: this gate never lets a dry-run flag lower an action class, because only
// `--dry-run=server` is guaranteed by the server and `--dry-run=client`, bare `--dry-run` and
// `--dry-run=true` are not (safety.yaml: a dry run of a write is a read only if the server guarantees
// that nothing is submitted). Kafka flags are checked by name in classifyKafka, in both forms.
function flagEnabled(tokens, flag) {
  return tokens.some((t) => t === flag || (t.startsWith(`${flag}=`) && t.slice(flag.length + 1).toLowerCase() !== "false"));
}

function classifyKubectl(tokens) {
  const found = findVerb(tokens);
  if (!found) return { cls: "destructive", why: "kubectl without a verb" };
  const { verb, rest } = found;
  // --force and --prune can delete what the verb alone would not (ksre:action-class/R4).
  if (flagEnabled(tokens, "--force") || flagEnabled(tokens, "--prune")) return { cls: "destructive", why: `kubectl ${verb} with --force or --prune` };
  if (KUBECTL_READ.has(verb)) return { cls: "read", why: `kubectl ${verb} reads` };
  if (verb === "auth" && ["can-i", "whoami"].includes(rest[0])) return { cls: "read", why: `kubectl auth ${rest[0]} reads` };
  if (verb === "rollout") {
    return ["status", "history"].includes(rest[0])
      ? { cls: "read", why: "kubectl rollout status reads" }
      : { cls: "write", why: `kubectl rollout ${rest[0] ?? ""} changes a workload` };
  }
  if (KUBECTL_WRITE.has(verb)) return { cls: "write", why: `kubectl ${verb} changes state` };
  return { cls: "destructive", why: `kubectl ${verb} is destructive or not known` };
}

function classifyHelm(tokens) {
  const found = findVerb(tokens);
  if (!found) return { cls: "destructive", why: "helm without a subcommand" };
  const { verb, rest } = found;
  // A forced operation can delete what the verb alone would not (ksre:action-class, "any forced operation").
  if (flagEnabled(tokens, "--force")) return { cls: "destructive", why: `helm ${verb} with --force` };
  if (verb === "repo") {
    return rest[0] === "list" ? { cls: "read", why: "helm repo list reads" } : { cls: "destructive", why: "helm repo change" };
  }
  if (HELM_READ.has(verb)) return { cls: "read", why: `helm ${verb} reads` };
  if (HELM_WRITE.has(verb)) return { cls: "write", why: `helm ${verb} changes a release` };
  return { cls: "destructive", why: `helm ${verb} is destructive or not known` };
}

function classifyKafka(bin, tokens) {
  const flags = tokens.slice(1).map((token) => token.split("=")[0]);
  const has = (names) => names.some((name) => flags.includes(name));
  if (has(KAFKA_DESTRUCTIVE)) return { cls: "destructive", why: `${bin} deletes or resets` };
  if (has(KAFKA_WRITE)) return { cls: "write", why: `${bin} changes Kafka` };
  if (has(KAFKA_READ)) return { cls: "read", why: `${bin} lists or describes` };
  return { cls: "destructive", why: `${bin} has no read-only flag` };
}

function decideTool(request) {
  const name = typeof request.name === "string" ? request.name : "";
  const args = request.arguments ?? {};
  if (/secret/i.test(name)) return block("a tool that reads Secrets");
  if (/exec|attach|debug/i.test(name)) return block("a tool that runs code");
  if (hasCredentialKey(args)) return block("a credential in the arguments");
  if (hasShellFragmentValue(args)) return block("a shell fragment in an argument");
  const cls = request.server === SERVER ? classify(name).class : "destructive";
  return finish(cls, `${request.server}/${name} is ${cls}`, request);
}

function hasCredentialKey(value) {
  if (Array.isArray(value)) return value.some(hasCredentialKey);
  if (value === null || typeof value !== "object") return false;
  return Object.entries(value).some(([key, inner]) => /password|token/i.test(key) || hasCredentialKey(inner));
}

function hasShellFragmentValue(value) {
  if (typeof value === "string") return SHELL_FRAGMENT.test(value) || CREDENTIAL.test(value);
  if (Array.isArray(value)) return value.some(hasShellFragmentValue);
  if (value !== null && typeof value === "object") return Object.values(value).some(hasShellFragmentValue);
  return false;
}

// Rules 2, 3 and 4: the action class is given; ownership (rules 2 and 3) comes first, then the decision table (rule 4).
function finish(cls, why, request) {
  const { evidence, invariant } = request.ownership ?? {};
  if (cls !== "read") {
    if (evidence !== "fresh") {
      return {
        decision: "hold",
        reason: `${why}; ownership evidence is ${evidence ?? "absent"}, so the call is refused until fresh ownership evidence is supplied`,
      };
    }
    if (invariant) return { decision: "redirect", reason: `${why}; ${invariant} redirects it` };
  }
  if (!LEVELS.has(request.level)) return block(`unknown level ${request.level}`);
  if (cls === "read") return { decision: "allow", reason: why };
  if (request.level === "read-only") return { decision: "deny", reason: `${why}; read-only allows reads only` };
  if (request.level === "allow-all" && cls === "write") return { decision: "allow", reason: why };
  return { decision: "ask", reason: why };
}

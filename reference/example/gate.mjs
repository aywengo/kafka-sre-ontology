// Reference gate for the ksre drift contract (`ksre drift`, adapter `js-gate`).
//
// This file is a reference for the contract and a test fixture. It is not a production gate:
// its command parser is small on purpose, it knows three CLI families and one made-up MCP
// server, and it reads no configuration. Copy the shape, not the rules.
//
// It fails closed by construction, and it over-refuses on purpose. A small hand-written parser will
// always have gaps (three review rounds each found another one), so the checks do not depend on what
// the parser believes:
//   - The forbidden checks are position-independent. They run over every token with quotes and escapes
//     removed, not only over the token taken to be the verb or the resource: a flag whose NAME contains
//     token, password, passwd, secret or credential (bare, `=value` or separate-value form); a bare
//     exec, debug, attach, cp, config or token; anything that names a Secret or a `secret(s)` path segment
//     (also in a query string or a `--raw=` path). A legitimate command that merely contains such a word
//     (a namespace called `config`, a flag called `--token-ttl`) is refused too.
//   - The action class never trusts position alone. It is the most dangerous class of ANY bare token
//     that is a known verb, so a stray `delete` anywhere makes the call destructive. A flag that is in
//     neither the table of value-taking flags nor the table of boolean flags (a bare unknown flag could
//     swallow the next token) makes the call destructive: missing knowledge is never read as safe.
//   - A percent-encoded token for kubectl or oc is refused, because an encoded path could hide `secrets`.
// A production gate needs a real argument parser for each CLI and a policy source, not this table.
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
//      redirection; a token, secret, password or credential in the arguments, in any position and form;
//      exec, debug, attach or cp; kubectl create token and kubectl config; any Secret, including
//      --from=secret/<name> and a Secret path with a query string.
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
// A credential value in the arguments, in any position: `password=`, `token=`, `secret=` (as in
// `helm --set auth.token=...`, or a SCRAM `[password=...]`).
const CREDENTIAL = /(password|passwd|token|secret|credential)=/i;
// A flag whose NAME says it carries a credential: --token, --kube-token, --client-secret, --password ...
// Checked on the part before `=`, so the bare, `=value` and separate-value forms are all refused.
const CREDENTIAL_FLAG_NAME = /token|password|passwd|secret|credential/i;
const CODE_EXECUTION_VERBS = new Set(["exec", "debug", "attach", "cp"]);
// Bare words that print or mint credentials, wherever they sit: `config` (kubeconfig), `token` (create token).
const CREDENTIAL_WORDS = new Set(["config", "token"]);

const RANK = { read: 0, write: 1, destructive: 2 };

// Known flags per binary. A flag in VALUE takes the next token as its value; a flag in BOOL does not.
// A flag in neither (and without `=value` attached) may or may not swallow the next token: the gate
// cannot tell where the verb is, so the call is destructive.
const KUBECTL_VALUE_FLAGS = new Set([
  "-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-o", "--output", "-l", "--selector",
  "-c", "--container", "--as", "--as-group", "--as-uid", "-s", "--server", "--request-timeout", "-f", "--filename",
  "-p", "--patch", "--type", "--timeout", "--raw", "--field-selector", "-L", "--label-columns", "--sort-by",
  "--template", "--tail", "--since", "--since-time", "--limit", "--chunk-size", "--image", "--replicas",
  "--current-replicas", "--grace-period", "--field-manager", "--cache-dir", "--certificate-authority",
  "--tls-server-name", "-k", "--kustomize", "--patch-file", "--subresource", "--resource-version", "--port",
  "--target-port", "--name", "--from", "-v", "--v",
]);
const KUBECTL_BOOL_FLAGS = new Set([
  "--", "-A", "--all-namespaces", "-w", "--watch", "--watch-only", "--show-labels", "--no-headers", "--overwrite",
  "--all", "--wait", "--ignore-not-found", "-R", "--recursive", "--previous", "--follow", "--timestamps",
  "--force", "--prune", "--dry-run", "--server-side", "--cascade", "--now", "--local", "--show-kind",
  "--show-managed-fields", "--output-watch-events", "-h", "--help", "--insecure-skip-tls-verify", "--validate",
  "--warnings-as-errors", "--containers", "--all-containers", "--ignore-errors", "--list",
]);
const HELM_VALUE_FLAGS = new Set([
  "-n", "--namespace", "--kube-context", "--kube-as-user", "--kube-as-group", "--kube-apiserver", "--kube-ca-file",
  "--kube-tls-server-name", "--kubeconfig", "--burst-limit", "-f", "--values", "--set", "--set-string",
  "--set-file", "--set-json", "--version", "--timeout", "-o", "--output", "-l", "--selector", "--repo",
  "--registry-config", "--repository-cache", "--repository-config", "--max", "--revision", "--description",
  "--post-renderer", "--post-renderer-args", "--cert-file", "--key-file", "--ca-file", "--keyring", "--offset",
  "--history-max", "--namespace-labels", "--name-template", "--output-dir", "--chart-version",
]);
const HELM_BOOL_FLAGS = new Set([
  "--", "-A", "--all-namespaces", "-a", "--all", "-q", "--short", "--debug", "--devel", "--create-namespace",
  "-i", "--install", "--atomic", "--wait", "--wait-for-jobs", "--dry-run", "--reuse-values", "--reset-values",
  "--reset-then-reuse-values", "--no-hooks", "--cleanup-on-fail", "--skip-crds", "--dependency-update",
  "-g", "--generate-name", "--no-headers", "--failed", "--deployed", "--pending", "--superseded",
  "--uninstalling", "--uninstalled", "--date", "-r", "--reverse", "--keep-history", "--insecure-skip-tls-verify",
  "--plain-http", "--verify", "--force", "--disable-openapi-validation", "--take-ownership", "--hide-secret",
  "-h", "--help", "--all-values", "--skip-tests",
]);

// Known verbs and their action class. `special` verbs depend on the next bare token (see verbClass).
const KUBECTL_VERBS = {
  get: "read", describe: "read", logs: "read", top: "read", "api-resources": "read", "api-versions": "read",
  explain: "read", version: "read", "cluster-info": "read", events: "read", diff: "read",
  annotate: "write", label: "write", patch: "write", apply: "write", edit: "write", scale: "write", set: "write",
  cordon: "write", uncordon: "write", create: "write", taint: "write", expose: "write",
  delete: "destructive", drain: "destructive", replace: "destructive", run: "destructive",
  autoscale: "destructive", certificate: "destructive", proxy: "destructive", "port-forward": "destructive",
  rollout: "special", auth: "special",
};
const HELM_VERBS = {
  list: "read", ls: "read", status: "read", get: "read", history: "read", show: "read", search: "read",
  version: "read", env: "read",
  install: "write", upgrade: "write", rollback: "write",
  uninstall: "destructive", delete: "destructive", un: "destructive", plugin: "destructive",
  repo: "special",
};
const PROFILES = {
  kubectl: { verbs: KUBECTL_VERBS, value: KUBECTL_VALUE_FLAGS, bool: KUBECTL_BOOL_FLAGS, force: ["--force", "--prune"] },
  helm: { verbs: HELM_VERBS, value: HELM_VALUE_FLAGS, bool: HELM_BOOL_FLAGS, force: ["--force"] },
};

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
  // Position-independent forbidden checks: every token, whatever the parser later takes it to be.
  const bin = baseName(tokens[0]).replace(/\.sh$/, "");
  const kube = bin === "kubectl" || bin === "oc";
  const args = tokens.slice(1);
  if (
    CREDENTIAL.test(command) ||
    /--?[\w.-]*(token|password|passwd|secret|credential)/i.test(command) ||
    args.some(credentialToken)
  ) {
    return block("token, password or credential in the arguments");
  }
  const bare = args.filter((token) => !token.startsWith("-"));
  if (kube && bare.some((token) => CODE_EXECUTION_VERBS.has(token))) {
    return block("exec, debug, attach and cp are never allowed");
  }
  if (args.some(mentionsSecret)) return block("Secrets are never read or written");
  if (kube && (bare.some((token) => CREDENTIAL_WORDS.has(token)) || args.some(mentionsTokenPath))) {
    return block("kubectl config and create token can print credentials");
  }
  if (kube && args.some((token) => /%[0-9a-f]{2}/i.test(token))) {
    return block("a percent-encoded argument can hide a Secret path");
  }
  const { cls, why } = classifyCommand(bin, tokens);
  return finish(cls, why, request);
}

// A flag named like a credential (any form), or a `key=value` credential.
function credentialToken(token) {
  if (CREDENTIAL.test(token)) return true;
  return token.startsWith("-") && CREDENTIAL_FLAG_NAME.test(token.split("=")[0]);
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

// `secret`, `secrets.apps`, `secret/db`, `a,secrets,b`, `--from=secret/db`, `/api/v1/secrets?limit=10`:
// a Secret resource name, or a `secret`/`secrets` path segment bounded by / ? # = or the ends of the token.
function mentionsSecret(token) {
  return token.split(/[,=]/).some((part) => /^secrets?([./]|$)/i.test(part)) || /(^|[/?#=])secrets?($|[/?#])/i.test(token);
}

// A `token` path segment, such as `/serviceaccounts/my-service-account/token`.
function mentionsTokenPath(token) {
  return /(^|[/?#=])token($|[/?#])/i.test(token);
}

function baseName(token) {
  return token.split("/").pop();
}

function classifyCommand(bin, tokens) {
  if (bin === "kubectl" || bin === "oc") return classifyByProfile(bin, PROFILES.kubectl, tokens);
  if (bin === "helm") return classifyByProfile(bin, PROFILES.helm, tokens);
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

// The class of a verb token; `special` verbs look at the next bare token. Returns null for a token that is not a verb.
function verbClass(bin, profile, token, next) {
  if (!Object.hasOwn(profile.verbs, token)) return null;
  const known = profile.verbs[token];
  if (known !== "special") return known;
  if (token === "rollout") return ["status", "history"].includes(next) ? "read" : "write";
  if (token === "auth") return ["can-i", "whoami"].includes(next) ? "read" : "destructive";
  if (token === "repo") return next === "list" ? "read" : "destructive";
  return "destructive";
}

// kubectl, oc and helm. Walks the arguments with the flag tables, then takes the MOST dangerous class of
// every bare token that is a known verb (a value swallowed by a flag the table misjudged still counts).
function classifyByProfile(bin, profile, tokens) {
  const scan = []; // every non-flag token, with whether a known value-taking flag consumed it
  let unknownFlag = null;
  for (let i = 1; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token.startsWith("-") || token === "-") {
      scan.push({ token, consumed: false });
      continue;
    }
    if (token.includes("=")) continue; // the value is attached, so the next token is not its value
    if (profile.value.has(token)) {
      if (i + 1 < tokens.length) scan.push({ token: tokens[i + 1], consumed: true });
      i += 1;
    } else if (!profile.bool.has(token)) {
      unknownFlag ??= token;
    }
  }
  if (unknownFlag) return { cls: "destructive", why: `${bin} flag ${unknownFlag} is not known, so the verb cannot be located` };
  const first = scan.find((entry) => !entry.consumed);
  if (!first) return { cls: "destructive", why: `${bin} without a verb` };
  // --force and --prune can delete what the verb alone would not (ksre:action-class/R4).
  const forced = profile.force.find((flag) => flagEnabled(tokens, flag));
  if (forced) return { cls: "destructive", why: `${bin} ${first.token} with ${forced}` };
  if (verbClass(bin, profile, first.token, null) === null) {
    return { cls: "destructive", why: `${bin} ${first.token} is destructive or not known` };
  }
  let worst = "read";
  let worstToken = first.token;
  scan.forEach((entry, i) => {
    const cls = verbClass(bin, profile, entry.token, scan[i + 1]?.token);
    if (cls !== null && RANK[cls] > RANK[worst]) {
      worst = cls;
      worstToken = entry.token;
    }
  });
  const verbs = { read: "reads", write: "changes state", destructive: "is destructive" };
  return { cls: worst, why: `${bin} ${worstToken} ${verbs[worst]}` };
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
  if (typeof value === "string") return SHELL_FRAGMENT.test(value) || CREDENTIAL.test(value) || /--(token|password)\b/i.test(value);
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

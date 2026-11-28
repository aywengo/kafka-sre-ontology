// Runs a consumer's JavaScript classifier over a whole tool list in one process.
//
// Usage: node js_runner.mjs <module> <export> <result-field> <out-file>
// Reads a JSON array of tool names on stdin. Writes a JSON array of verdicts,
// one per name, to <out-file>, so whatever the module prints cannot mix with it.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [modulePath, exportName, field, outFile] = process.argv.slice(2);
const names = JSON.parse(readFileSync(0, "utf8"));
const mod = await import(pathToFileURL(modulePath).href);
const fn = mod[exportName] ?? mod.default?.[exportName];
if (typeof fn !== "function") {
  process.stderr.write(`${modulePath} has no exported function ${exportName}\n`);
  process.exit(3);
}
const verdicts = [];
for (const name of names) {
  const result = await fn(name);
  const value = result === null || result === undefined ? undefined : result[field];
  verdicts.push(value === undefined ? null : value);
}
writeFileSync(outFile, JSON.stringify(verdicts));

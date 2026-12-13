// Runs this verifier and the Python reference tool `aer` on the conformance
// vectors and fails when their standard output or exit status differ, or when
// either disagrees with test-vectors/expected.json. Where a case lists
// warnings, both tools must report exactly those.
//
// Usage: node scripts/compare-with-python.mjs
// Needs `aer` on PATH with signature support: pip install -e ".[sign]" in the
// repository root. Without the `sign` extra, `aer` cannot check a signed checkpoint.

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const tsDir = dirname(dirname(fileURLToPath(import.meta.url)));
const vectorsDir = join(dirname(tsDir), "test-vectors");
const vectors = relative(tsDir, vectorsDir);

const TOOLS = [
  { name: "aer", command: "aer", prefix: [] },
  { name: "ts", command: process.execPath, prefix: [join("src", "cli.ts")] },
];

function run(tool, args, input) {
  const done = spawnSync(tool.command, [...tool.prefix, ...args], { cwd: tsDir, input, encoding: "utf8" });
  if (done.error) {
    console.error(`cannot run ${tool.name}: ${done.error.message}`);
    process.exit(2);
  }
  return { status: done.status, stdout: done.stdout, stderr: done.stderr };
}

let checks = 0;
const failures = [];

function check(label, condition, detail) {
  checks += 1;
  if (!condition) failures.push(detail ? `${label}: ${detail}` : label);
}

function sameOutput(label, args, input) {
  const [python, ts] = TOOLS.map((tool) => run(tool, args, input));
  check(
    `${label}: exit status`,
    python.status === ts.status,
    `aer ${python.status}, ts ${ts.status}\n--- aer standard error\n${python.stderr}--- ts standard error\n${ts.stderr}`,
  );
  check(
    `${label}: standard output`,
    python.stdout === ts.stdout,
    `\n--- aer\n${python.stdout}--- ts\n${ts.stdout}`,
  );
  return { python, ts };
}

function findingsOf(stdout, prefix) {
  return JSON.parse(stdout)
    .findings.filter((finding) => finding.code.startsWith(prefix))
    .map((finding) => [finding.code, finding.line ?? null]);
}

const expected = JSON.parse(readFileSync(join(vectorsDir, "expected.json"), "utf8"));
for (const testCase of expected.cases) {
  const args = ["verify", join(vectors, testCase.log)];
  if (testCase.checkpoint) args.push("--checkpoint", join(vectors, testCase.checkpoint));
  if (testCase.public_key) args.push("--public-key", join(vectors, testCase.public_key));
  const label = [testCase.log, testCase.checkpoint, testCase.public_key].filter(Boolean).join(" + ");

  sameOutput(`verify ${label}`, args);
  const { python, ts } = sameOutput(`verify --json ${label}`, [...args, "--json"]);
  for (const [name, result] of [["aer", python], ["ts", ts]]) {
    check(`${name} exit status for ${label}`, result.status === (testCase.ok ? 0 : 1), `got ${result.status}`);
    let errors;
    let warnings;
    try {
      errors = findingsOf(result.stdout, "E_");
      warnings = findingsOf(result.stdout, "W_");
    } catch (error) {
      check(`${name} JSON output for ${label}`, false, error.message);
      continue;
    }
    check(
      `${name} errors for ${label}`,
      JSON.stringify(errors) === JSON.stringify(testCase.errors),
      `expected ${JSON.stringify(testCase.errors)}, got ${JSON.stringify(errors)}`,
    );
    if (testCase.warnings) {
      check(
        `${name} warnings for ${label}`,
        JSON.stringify(warnings) === JSON.stringify(testCase.warnings),
        `expected ${JSON.stringify(testCase.warnings)}, got ${JSON.stringify(warnings)}`,
      );
    }
  }
}

const canonical = JSON.parse(readFileSync(join(vectorsDir, "canonicalization.json"), "utf8"));
for (const testCase of canonical.valid) {
  const { python, ts } = sameOutput(`hash --show: ${testCase.name}`, ["hash", "--show"], testCase.input);
  for (const [name, result] of [["aer", python], ["ts", ts]]) {
    check(`${name} hash exit status: ${testCase.name}`, result.status === 0, `got ${result.status}`);
    check(`${name} digest: ${testCase.name}`, result.stdout.includes(testCase.sha256), result.stdout);
    check(`${name} canonical form: ${testCase.name}`, result.stdout.includes(testCase.canonical), result.stdout);
  }
}
for (const testCase of canonical.rejected) {
  const { python, ts } = sameOutput(`hash --show rejects: ${testCase.name}`, ["hash", "--show"], testCase.input);
  for (const [name, result] of [["aer", python], ["ts", ts]]) {
    check(`${name} rejects: ${testCase.name}`, result.status === 2, `exit status ${result.status}`);
  }
}

for (const failure of failures) console.error(`FAIL ${failure}`);
console.log(
  `${expected.cases.length} verification cases and ${canonical.valid.length + canonical.rejected.length} canonicalisation inputs, ` +
    `${checks} checks, ${failures.length} failed`,
);
process.exit(failures.length === 0 ? 0 : 1);

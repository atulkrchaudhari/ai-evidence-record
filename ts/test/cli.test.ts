import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { USAGE, main, resultToJson } from "../src/cli.ts";
import type { Streams } from "../src/cli.ts";

interface ExpectedCase {
  log: string;
  checkpoint?: string;
  public_key?: string;
  ok: boolean;
  errors: [string, number | null][];
  warnings?: [string, number | null][];
}

interface JsonReport {
  ok: boolean;
  records: number;
  chain_id: string | null;
  head: string | null;
  findings: { code: string; line: number | null; message: string }[];
}

const vectorPath = (name: string): string => fileURLToPath(new URL(`../../test-vectors/${name}`, import.meta.url));
const vectorText = (name: string): string => readFileSync(vectorPath(name), "utf8");
const expected = JSON.parse(vectorText("expected.json")) as { cases: ExpectedCase[] };
const canonicalization = JSON.parse(vectorText("canonicalization.json")) as {
  valid: { name: string; input: string; canonical: string; sha256: string }[];
  rejected: { name: string; input: string }[];
};

interface Run {
  status: number;
  out: string;
  err: string;
}

function run(argv: string[], stdin = ""): Run {
  let out = "";
  let err = "";
  const streams: Streams = {
    out: (text) => void (out += text),
    err: (text) => void (err += text),
    stdin: () => new TextEncoder().encode(stdin),
  };
  const status = main(argv, streams);
  return { status, out, err };
}

function verifyArgs(c: ExpectedCase): string[] {
  const args = ["verify", vectorPath(c.log)];
  if (c.checkpoint) args.push("--checkpoint", vectorPath(c.checkpoint));
  if (c.public_key) args.push("--public-key", vectorPath(c.public_key));
  return args;
}

function withTempFile(name: string, content: string | Uint8Array, body: (path: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "aer-cli-"));
  try {
    const path = join(dir, name);
    writeFileSync(path, content);
    body(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("verify --json gives the listed result for every conformance case", () => {
  assert.ok(expected.cases.length >= 13);
  for (const c of expected.cases) {
    const label = [c.log, c.checkpoint, c.public_key].filter(Boolean).join(" + ");
    const result = run([...verifyArgs(c), "--json"]);
    assert.equal(result.status, c.ok ? 0 : 1, label);
    assert.equal(result.err, "", label);
    const report = JSON.parse(result.out) as JsonReport;
    assert.equal(report.ok, c.ok, label);
    const errors = report.findings.filter((f) => f.code.startsWith("E_")).map((f) => [f.code, f.line]);
    assert.deepEqual(errors, c.errors, label);
    if (c.warnings !== undefined) {
      const warnings = report.findings.filter((f) => f.code.startsWith("W_")).map((f) => [f.code, f.line]);
      assert.deepEqual(warnings, c.warnings, label);
    }
  }
});

test("verify prints the timestamp warnings and still exits 0", () => {
  const result = run(["verify", vectorPath("timestamp-order.jsonl")]);
  assert.equal(result.status, 0);
  const lines = result.out.trimEnd().split("\n");
  assert.equal(lines[0], "W_TIMESTAMP_ORDER  line 3: timestamp is earlier than the preceding record");
  assert.equal(lines[1], "W_TIMESTAMP_ORDER  line 6: timestamp is earlier than the preceding record");
  assert.match(lines[2] ?? "", /^W_NO_CHECKPOINT  /);
  assert.match(lines[3] ?? "", /^VERIFIED: 7 records, /);
  assert.equal(lines.length, 4);
});

test("verify prints one line per finding and a status line", () => {
  const good = run(["verify", vectorPath("valid.jsonl"), "--checkpoint", vectorPath("checkpoint.json"), "--public-key", vectorPath("checkpoint-public-key.json")]);
  assert.equal(good.status, 0);
  assert.match(good.out, /^VERIFIED: 6 records, chain [0-9a-f-]{36}, head [0-9a-f]{64}\n$/);

  const bad = run(["verify", vectorPath("tampered-field.jsonl")]);
  assert.equal(bad.status, 1);
  const lines = bad.out.trimEnd().split("\n");
  assert.match(lines[0] ?? "", /^E_RECORD_HASH  line 3: /);
  assert.match(lines[1] ?? "", /^W_NO_CHECKPOINT  no checkpoint supplied/);
  assert.match(lines[2] ?? "", /^FAILED: 6 records, chain [0-9a-f-]{36}, head [0-9a-f]{64}$/);
  assert.equal(lines.length, 3);
});

test("verify without a checkpoint warns and still exits 0", () => {
  const result = run(["verify", vectorPath("valid.jsonl"), "--json"]);
  assert.equal(result.status, 0);
  const report = JSON.parse(result.out) as JsonReport;
  assert.deepEqual(report.findings.map((f) => f.code), ["W_NO_CHECKPOINT"]);
});

test("the JSON report uses the member names and order of the Python tool", () => {
  const text = resultToJson({ ok: false, records: 2, chainId: "c", head: "h", findings: [{ code: "E_X", message: "m", line: 2 }] });
  assert.deepEqual(Object.keys(JSON.parse(text) as object), ["ok", "records", "chain_id", "head", "findings"]);
  assert.match(text, /"code": "E_X",\n {6}"line": 2,\n {6}"message": "m"/);
});

test("an empty log verifies with no chain and no head", () => {
  withTempFile("empty.jsonl", "", (path) => {
    const result = run(["verify", path]);
    assert.equal(result.status, 0);
    assert.match(result.out, /VERIFIED: 0 records, chain none, head none\n$/);
    const report = JSON.parse(run(["verify", path, "--json"]).out) as JsonReport;
    assert.equal(report.chain_id, null);
    assert.equal(report.head, null);
  });
});

test("a checkpoint file that holds null is an input error, not a missing checkpoint", () => {
  withTempFile("null.json", "null\n", (path) => {
    const result = run(["verify", vectorPath("truncated.jsonl"), "--checkpoint", path]);
    assert.equal(result.status, 2);
    assert.equal(result.out, "");
    assert.match(result.err, /^error: .*holds null, not a checkpoint\n$/);
  });
});

test("unreadable and malformed input files exit with status 2", () => {
  const missing = run(["verify", join(tmpdir(), "aer-cli-no-such-log.jsonl")]);
  assert.equal(missing.status, 2);
  assert.match(missing.err, /^error: /);
  assert.equal(missing.out, "");

  withTempFile("dup.json", '{"spec": "a", "spec": "b"}', (path) => {
    const result = run(["verify", vectorPath("valid.jsonl"), "--checkpoint", path]);
    assert.equal(result.status, 2);
    assert.match(result.err, /^error: /);
  });

  withTempFile("key.pem", "not a key", (path) => {
    const result = run(["verify", vectorPath("valid.jsonl"), "--checkpoint", vectorPath("checkpoint.json"), "--public-key", path]);
    assert.equal(result.status, 2);
    assert.match(result.err, /^error: /);
  });

  withTempFile("latin1.jsonl", Uint8Array.from([0x7b, 0x22, 0xe9, 0x22, 0x7d, 0x0a]), (path) => {
    assert.equal(run(["verify", path]).status, 2);
    const hashed = run(["hash", path]);
    assert.equal(hashed.status, 2);
    assert.match(hashed.err, /not valid UTF-8/);
  });
});

test("usage errors exit with status 2 and print the usage text", () => {
  for (const argv of [[], ["frobnicate"], ["verify"], ["verify", "a.jsonl", "b.jsonl"], ["verify", "a.jsonl", "--no-such-option"], ["verify", "a.jsonl", "--checkpoint"], ["hash", "a.json", "b.json"]]) {
    const result = run(argv);
    assert.equal(result.status, 2, argv.join(" "));
    assert.equal(result.out, "", argv.join(" "));
    assert.match(result.err, /^error: /, argv.join(" "));
    assert.ok(result.err.endsWith(USAGE), argv.join(" "));
  }
});

test("--help and --version exit with status 0", () => {
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.equal(help.out, USAGE);
  const version = run(["--version"]);
  assert.equal(version.status, 0);
  assert.match(version.out, /^aer-ts \d+\.\d+\.\d+\n$/);
});

test("hash prints the listed digest and canonical form for every valid canonicalisation case", () => {
  for (const c of canonicalization.valid) {
    const fromStdin = run(["hash", "--show"], c.input);
    assert.equal(fromStdin.status, 0, c.name);
    assert.equal(fromStdin.out, `${c.sha256}\n${c.canonical}\n`, c.name);
    withTempFile("value.json", c.input, (path) => {
      assert.equal(run(["hash", path]).out, `${c.sha256}\n`, c.name);
    });
  }
});

test("hash rejects every rejected canonicalisation case with status 2", () => {
  for (const c of canonicalization.rejected) {
    const result = run(["hash"], c.input);
    assert.equal(result.status, 2, c.name);
    assert.equal(result.out, "", c.name);
    assert.match(result.err, /^error: /, c.name);
  }
});

test("run as a script, the tool sets the process exit status", () => {
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const good = spawnSync(process.execPath, [cli, "verify", vectorPath("valid.jsonl")], { encoding: "utf8" });
  assert.equal(good.status, 0);
  assert.match(good.stdout, /VERIFIED: 6 records/);

  const bad = spawnSync(process.execPath, [cli, "verify", vectorPath("truncated.jsonl"), "--checkpoint", vectorPath("checkpoint.json"), "--public-key", vectorPath("checkpoint-public-key.json")], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /E_CHECKPOINT/);

  const piped = spawnSync(process.execPath, [cli, "hash"], { input: "{}", encoding: "utf8" });
  assert.equal(piped.status, 0);
  assert.equal(piped.stdout, "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\n");

  const usage = spawnSync(process.execPath, [cli], { encoding: "utf8" });
  assert.equal(usage.status, 2);
  assert.equal(usage.stdout, "");
});

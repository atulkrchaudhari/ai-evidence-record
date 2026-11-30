import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CanonicalizationError } from "../src/canonical.ts";
import { isError, readLines, verifyLog, verifyRecords } from "../src/chain.ts";
import type { VerificationResult } from "../src/chain.ts";
import {
  checkAgainstCheckpoint,
  decodeBase64Url,
  keyIdFor,
  loadPublicKey,
  parseCheckpoint,
  signingInput,
  validateCheckpoint,
  verifySignature,
} from "../src/checkpoint.ts";
import { GENESIS_HASH, computeRecordHash } from "../src/record.ts";

type Members = Record<string, unknown>;

interface ExpectedCase {
  log: string;
  checkpoint?: string;
  public_key?: string;
  ok: boolean;
  errors: [string, number | null][];
}

const vectorUrl = (name: string): URL => new URL(`../../test-vectors/${name}`, import.meta.url);
const vectorText = (name: string): string => readFileSync(vectorUrl(name), "utf8");
const expected = JSON.parse(vectorText("expected.json")) as { cases: ExpectedCase[] };

const codes = (result: VerificationResult): [string, number | null][] =>
  result.findings.filter(isError).map((f) => [f.code, f.line]);

const vectorCheckpoint = (name = "checkpoint.json"): Members => parseCheckpoint(vectorText(name)) as Members;
const vectorKey = (): KeyObject => loadPublicKey(vectorText("checkpoint-public-key.json"));

/** Build the lines of a valid chain of n records. */
function makeLines(n: number, chainId = "chain-1"): string[] {
  const lines: string[] = [];
  let prev = GENESIS_HASH;
  for (let i = 0; i < n; i += 1) {
    const record: Members = {
      spec: "aer/0.1",
      chain_id: chainId,
      sequence: i,
      record_id: `r${i}`,
      timestamp: `2026-01-01T00:00:0${i}Z`,
      actor: { principal: "user:alice", agent: "agent:bot" },
      event: { type: "input" },
      decision: { verdict: "allow", policy: { id: "default", version: "1" } },
      prev_hash: prev,
    };
    record["record_hash"] = computeRecordHash(record);
    prev = record["record_hash"] as string;
    lines.push(JSON.stringify(record));
  }
  return lines;
}

/** A checkpoint for the last record of the lines, signed when a private key is given. */
function makeCheckpoint(lines: string[], privateKey?: KeyObject, keyId = "test-key"): Members {
  const result = verifyRecords(lines);
  assert.ok(result.ok && result.head !== null);
  const checkpoint: Members = {
    spec: "aer-checkpoint/0.1",
    chain_id: result.chainId,
    sequence: result.records - 1,
    record_hash: result.head,
    issued_at: "2026-01-01T00:01:00Z",
  };
  if (privateKey !== undefined) {
    const value = sign(null, signingInput(checkpoint), privateKey).toString("base64url");
    checkpoint["signature"] = { alg: "ed25519", key_id: keyId, value };
  }
  return checkpoint;
}

const check = (lines: string[], checkpoint: unknown, publicKey?: KeyObject): [string, number | null][] =>
  checkAgainstCheckpoint(lines, verifyRecords(lines), checkpoint, publicKey).map((f) => [f.code, f.line]);

test("every conformance case gives the listed result", () => {
  assert.equal(expected.cases.length, 13);
  for (const item of expected.cases) {
    const label = `${item.log} ${item.checkpoint ?? "no checkpoint"} ${item.public_key ?? "no key"}`;
    const checkpoint = item.checkpoint === undefined ? undefined : parseCheckpoint(vectorText(item.checkpoint));
    const publicKey = item.public_key === undefined ? undefined : loadPublicKey(vectorText(item.public_key));
    const result = verifyLog(vectorUrl(item.log), checkpoint, publicKey);
    assert.equal(result.ok, item.ok, label);
    assert.deepEqual(codes(result), item.errors, label);
  }
});

test("the six conformance cases with a checkpoint are all exercised", () => {
  const cases = expected.cases.filter((item) => item.checkpoint !== undefined);
  assert.equal(cases.length, 6);
  assert.deepEqual(new Set(cases.flatMap((item) => item.errors.map(([code]) => code))), new Set(["E_CHECKPOINT", "E_SIGNATURE"]));
});

test("the conformance checkpoints are well formed", () => {
  for (const name of ["checkpoint.json", "checkpoint-unsigned.json", "checkpoint-forged.json"]) {
    assert.deepEqual(validateCheckpoint(vectorCheckpoint(name)), [], name);
  }
});

test("a checkpoint replaces the no-checkpoint warning", () => {
  const without = verifyLog(vectorUrl("valid.jsonl"));
  assert.deepEqual(without.findings.map((f) => f.code), ["W_NO_CHECKPOINT"]);
  const signed = verifyLog(vectorUrl("valid.jsonl"), vectorCheckpoint(), vectorKey());
  assert.deepEqual(signed.findings, []);
  const unsigned = verifyLog(vectorUrl("valid.jsonl"), vectorCheckpoint("checkpoint-unsigned.json"));
  assert.ok(unsigned.ok);
  assert.deepEqual(unsigned.findings.map((f) => [f.code, f.line]), [["W_UNSIGNED_CHECKPOINT", null]]);
});

test("a truncated log reports the sequence it ends at and the one the checkpoint covers", () => {
  const result = verifyLog(vectorUrl("truncated.jsonl"), vectorCheckpoint(), vectorKey());
  assert.equal(result.ok, false);
  assert.deepEqual(result.findings, [
    {
      code: "E_CHECKPOINT",
      message: "log ends at sequence 3 but the checkpoint covers sequence 5: records are missing",
      line: null,
    },
  ]);
});

test("a rewritten log is reported on the line of the checkpointed record", () => {
  const result = verifyLog(vectorUrl("rewritten.jsonl"), vectorCheckpoint(), vectorKey());
  assert.deepEqual(result.findings, [
    {
      code: "E_CHECKPOINT",
      message: "record at sequence 5 does not match the checkpoint: history was rewritten",
      line: 6,
    },
  ]);
});

test("a signed checkpoint made here verifies, and the log may grow past it", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const lines = makeLines(6);
  const checkpoint = makeCheckpoint(lines.slice(0, 4), privateKey);
  assert.equal(checkpoint["sequence"], 3);
  assert.deepEqual(check(lines.slice(0, 4), checkpoint, publicKey), []);
  assert.deepEqual(check(lines, checkpoint, publicKey), []);
});

test("truncation is detected only with a checkpoint", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const lines = makeLines(4);
  const checkpoint = makeCheckpoint(lines, privateKey);
  assert.ok(verifyRecords(lines.slice(0, 2)).ok);
  assert.deepEqual(check(lines.slice(0, 2), checkpoint, publicKey), [["E_CHECKPOINT", null]]);
  assert.deepEqual(check([], checkpoint, publicKey), [["E_CHECKPOINT", null]]);
});

test("a wrong key and a missing key are signature errors", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const other = generateKeyPairSync("ed25519").publicKey;
  const lines = makeLines(2);
  const checkpoint = makeCheckpoint(lines, privateKey);
  assert.deepEqual(check(lines, checkpoint, publicKey), []);
  assert.deepEqual(check(lines, checkpoint, other), [["E_SIGNATURE", null]]);
  assert.deepEqual(check(lines, checkpoint), [["E_SIGNATURE", null]]);
  const missing = checkAgainstCheckpoint(lines, verifyRecords(lines), checkpoint);
  assert.equal(missing[0]?.message, "checkpoint is signed but no public key was supplied");
});

test("a key that is not an Ed25519 public key does not verify a signature", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const lines = makeLines(2);
  const checkpoint = makeCheckpoint(lines, privateKey);
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
  assert.deepEqual(check(lines, checkpoint, rsa), [["E_SIGNATURE", null]]);
  // The private key object must not be accepted in place of the public key.
  assert.deepEqual(check(lines, checkpoint, privateKey), [["E_SIGNATURE", null]]);
});

test("editing any member of a signed checkpoint breaks the signature", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const lines = makeLines(3);
  const checkpoint = makeCheckpoint(lines, privateKey);
  const issuedAt = { ...checkpoint, issued_at: "2020-01-01T00:00:00Z" };
  assert.deepEqual(check(lines, issuedAt, publicKey), [["E_SIGNATURE", null]]);
  // Moved back to an earlier record of the same log: the anchor matches, the signature does not.
  const earlier = { ...checkpoint, sequence: 1, record_hash: (JSON.parse(lines[1] as string) as Members)["record_hash"] };
  assert.deepEqual(check(lines, earlier, publicKey), [["E_SIGNATURE", null]]);
  // The key identifier is outside the signed bytes, so changing it alone does not break the signature.
  const signature = checkpoint["signature"] as Members;
  assert.deepEqual(check(lines, { ...checkpoint, signature: { ...signature, key_id: "another" } }, publicKey), []);
});

test("an unsigned checkpoint warns and still anchors the log", () => {
  const lines = makeLines(3);
  const checkpoint = makeCheckpoint(lines);
  assert.deepEqual(check(lines, checkpoint), [["W_UNSIGNED_CHECKPOINT", null]]);
  // A public key does not change the result for an unsigned checkpoint.
  assert.deepEqual(check(lines, checkpoint, generateKeyPairSync("ed25519").publicKey), [["W_UNSIGNED_CHECKPOINT", null]]);
  const wrongHash = { ...checkpoint, record_hash: "0".repeat(64) };
  assert.deepEqual(check(lines, wrongHash), [
    ["E_CHECKPOINT", 3],
    ["W_UNSIGNED_CHECKPOINT", null],
  ]);
});

test("a checkpoint for another chain is reported once and nothing else is checked", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const lines = makeLines(2);
  const checkpoint = makeCheckpoint(makeLines(2, "chain-2"), privateKey);
  const findings = checkAgainstCheckpoint(lines, verifyRecords(lines), checkpoint, publicKey);
  assert.deepEqual(findings, [{ code: "E_CHECKPOINT", message: "checkpoint is for a different chain", line: null }]);
  // An empty log has no chain_id, so no checkpoint is for it.
  assert.deepEqual(check([], checkpoint, publicKey), [["E_CHECKPOINT", null]]);
});

test("a malformed checkpoint gives one E_CHECKPOINT per fault with the reference message", () => {
  const lines = readLines(vectorUrl("valid.jsonl"));
  const cases: [string, unknown, string][] = [
    ["chain_id", "", "checkpoint.chain_id: must be a non-empty string"],
    ["chain_id", ["3f1c2a9e"], "checkpoint.chain_id: must be a non-empty string"],
    ["sequence", -1, "checkpoint.sequence: must be a non-negative integer"],
    ["sequence", "5", "checkpoint.sequence: must be a non-negative integer"],
    ["sequence", true, "checkpoint.sequence: must be a non-negative integer"],
    ["record_hash", `9500630C${"0".repeat(56)}`, "checkpoint.record_hash: must be 64 lowercase hexadecimal characters"],
    ["record_hash", 5, "checkpoint.record_hash: must be 64 lowercase hexadecimal characters"],
    ["issued_at", "yesterday", "checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix"],
    ["issued_at", "2026-11-12T10:01:00.000Z\n", "checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix"],
    ["issued_at", 1794477660, "checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix"],
    ["spec", "aer/0.1", "checkpoint.spec: must be 'aer-checkpoint/0.1'"],
    ["signature", null, "checkpoint.signature: must have exactly alg, key_id and value"],
    ["signature", "gDxD9dx", "checkpoint.signature: must have exactly alg, key_id and value"],
    ["signature", { alg: "ed25519", value: "AAAA" }, "checkpoint.signature: must have exactly alg, key_id and value"],
    [
      "signature",
      { alg: "ed25519", key_id: "k", value: "AAAA", extra: 1 },
      "checkpoint.signature: must have exactly alg, key_id and value",
    ],
    ["note", "kept offsite", "checkpoint.note: unknown member"],
  ];
  for (const [name, value, message] of cases) {
    const checkpoint = { ...vectorCheckpoint(), [name]: value };
    const findings = checkAgainstCheckpoint(lines, verifyRecords(lines), checkpoint, vectorKey());
    assert.deepEqual(findings, [{ code: "E_CHECKPOINT", message, line: null }], `${name} ${JSON.stringify(value)}`);
  }
});

test("a malformed signature member is a checkpoint error, not a signature error", () => {
  const lines = readLines(vectorUrl("valid.jsonl"));
  const cases: [string, unknown, string][] = [
    ["value", 5, "checkpoint.signature.value: must be base64url without padding"],
    ["value", "", "checkpoint.signature.value: must be base64url without padding"],
    ["value", "gDxD9dx/9msDWQQs+LmMCZHo==", "checkpoint.signature.value: must be base64url without padding"],
    ["key_id", 7, "checkpoint.signature.key_id: must be a non-empty string"],
    ["key_id", "", "checkpoint.signature.key_id: must be a non-empty string"],
    ["alg", "rsa", "checkpoint.signature.alg: must be 'ed25519'"],
  ];
  for (const [name, value, message] of cases) {
    const checkpoint = vectorCheckpoint();
    checkpoint["signature"] = { ...(checkpoint["signature"] as Members), [name]: value };
    const findings = checkAgainstCheckpoint(lines, verifyRecords(lines), checkpoint, vectorKey());
    assert.deepEqual(findings, [{ code: "E_CHECKPOINT", message, line: null }], `${name} ${JSON.stringify(value)}`);
  }
});

test("a missing member and a value that is not an object are checkpoint errors", () => {
  assert.deepEqual(validateCheckpoint([]), ["checkpoint: must be an object"]);
  assert.deepEqual(validateCheckpoint(null), ["checkpoint: must be an object"]);
  assert.deepEqual(validateCheckpoint({ spec: "nope" }), [
    "checkpoint.chain_id: required member is missing",
    "checkpoint.sequence: required member is missing",
    "checkpoint.record_hash: required member is missing",
    "checkpoint.issued_at: required member is missing",
    "checkpoint.spec: must be 'aer-checkpoint/0.1'",
    "checkpoint.sequence: must be a non-negative integer",
  ]);
  const lines = makeLines(2);
  assert.deepEqual(check(lines, "checkpoint"), [["E_CHECKPOINT", null]]);
  assert.ok(check(lines, { spec: "nope" }).every(([code]) => code === "E_CHECKPOINT"));
});

test("a member inherited from Object.prototype is not read as a checkpoint member", () => {
  const checkpoint = vectorCheckpoint("checkpoint-unsigned.json");
  delete checkpoint["sequence"];
  assert.ok(validateCheckpoint(checkpoint).includes("checkpoint.sequence: required member is missing"));
  const named = parseCheckpoint('{"constructor": 1, "toString": 2}') as Members;
  const errors = validateCheckpoint(named);
  assert.ok(errors.includes("checkpoint.constructor: unknown member"));
  assert.ok(errors.includes("checkpoint.toString: unknown member"));
});

test("a signature of the wrong length is a signature error", () => {
  const lines = readLines(vectorUrl("valid.jsonl"));
  const good = (vectorCheckpoint()["signature"] as Members)["value"] as string;
  for (const value of ["A", "AAAA", `${good}AA`, good.slice(0, -2)]) {
    const checkpoint = vectorCheckpoint();
    checkpoint["signature"] = { ...(checkpoint["signature"] as Members), value };
    assert.deepEqual(check(lines, checkpoint, vectorKey()), [["E_SIGNATURE", null]], value);
  }
});

test("the anchor is read from the line at the checkpointed sequence", () => {
  const lines = makeLines(4);
  const checkpoint = makeCheckpoint(lines.slice(0, 2));
  assert.deepEqual(check(lines, checkpoint), [["W_UNSIGNED_CHECKPOINT", null]]);
  // The checkpoint commits to record 1. Rewriting record 3 leaves the anchor intact.
  const result = verifyRecords(lines);
  const changed = [...lines.slice(0, 3), "not json"];
  const findings = checkAgainstCheckpoint(changed, result, checkpoint);
  assert.deepEqual(findings.map((f) => f.code), ["W_UNSIGNED_CHECKPOINT"]);
  // A line that does not parse at the checkpointed sequence does not match.
  const broken = [lines[0] as string, "not json", ...lines.slice(2)];
  assert.deepEqual(
    checkAgainstCheckpoint(broken, result, checkpoint).map((f) => [f.code, f.line]),
    [
      ["E_CHECKPOINT", 2],
      ["W_UNSIGNED_CHECKPOINT", null],
    ],
  );
});

test("verifyLog sets ok from the checkpoint findings", () => {
  const dir = mkdtempSync(join(tmpdir(), "aer-checkpoint-"));
  try {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const lines = makeLines(5);
    const path = join(dir, "log.jsonl");
    writeFileSync(path, `${lines.join("\n")}\n`);
    const checkpoint = makeCheckpoint(lines, privateKey);
    assert.equal(verifyLog(path, checkpoint, publicKey).ok, true);
    writeFileSync(path, `${lines.slice(0, 3).join("\n")}\n`);
    assert.equal(verifyLog(path).ok, true);
    const result = verifyLog(path, checkpoint, publicKey);
    assert.equal(result.ok, false);
    assert.deepEqual(codes(result), [["E_CHECKPOINT", null]]);
    assert.equal(verifyLog(path, null).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the signing input is the canonical form without the signature", () => {
  const checkpoint = vectorCheckpoint();
  const text = new TextDecoder().decode(signingInput(checkpoint));
  assert.equal(
    text,
    '{"chain_id":"3f1c2a9e-7b64-4d0a-9c55-0e6a1b2c3d4e","issued_at":"2026-11-12T10:01:00.000Z",' +
      '"record_hash":"9500630c0bae41b19697b96861ae7d7acc61689476ad3314af95c265fba4e731","sequence":5,' +
      '"spec":"aer-checkpoint/0.1"}',
  );
  assert.deepEqual(signingInput(vectorCheckpoint("checkpoint-unsigned.json")), signingInput(checkpoint));
  assert.equal(verifySignature(checkpoint, vectorKey()), true);
  assert.equal(verifySignature(vectorCheckpoint("checkpoint-forged.json"), vectorKey()), false);
  assert.equal(verifySignature(vectorCheckpoint("checkpoint-unsigned.json"), vectorKey()), false);
});

test("a public key loads from a JSON Web Key and from PEM", () => {
  const key = vectorKey();
  assert.equal(key.asymmetricKeyType, "ed25519");
  const published = JSON.parse(vectorText("checkpoint-public-key.json")) as Members;
  assert.equal(keyIdFor(key), published["kid"]);
  assert.equal(keyIdFor(key), (vectorCheckpoint()["signature"] as Members)["key_id"]);

  const pem = key.export({ type: "spki", format: "pem" }) as string;
  assert.equal(keyIdFor(loadPublicKey(pem)), published["kid"]);
  assert.equal(keyIdFor(loadPublicKey(new TextEncoder().encode(pem))), published["kid"]);
  assert.equal(verifySignature(vectorCheckpoint(), loadPublicKey(pem)), true);
});

test("a key that is not an Ed25519 public key is rejected", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const jwk = privateKey.export({ format: "jwk" });
  assert.throws(() => loadPublicKey(JSON.stringify(jwk)), /private key/);
  assert.throws(() => loadPublicKey(privateKey.export({ type: "pkcs8", format: "pem" }) as string), /private key/);
  assert.throws(() => loadPublicKey('{"kty": "RSA"}'), TypeError);
  assert.throws(() => loadPublicKey('{"kty": "OKP", "crv": "X25519", "x": "AAAA"}'), TypeError);
  assert.throws(() => loadPublicKey('{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}'), TypeError);
  assert.throws(() => loadPublicKey('{"kty": "OKP", "crv": "Ed25519", "x": 5}'), TypeError);
  assert.throws(() => loadPublicKey('{"kty": "OKP", "kty": "OKP"}'), TypeError);
  assert.throws(() => loadPublicKey("[]"), TypeError);
  assert.throws(() => loadPublicKey("not a key"), TypeError);
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
  assert.throws(() => loadPublicKey(rsa.export({ type: "spki", format: "pem" }) as string), TypeError);
  assert.throws(() => keyIdFor(rsa), TypeError);
});

test("base64url is decoded strictly", () => {
  assert.deepEqual(decodeBase64Url("AQID"), new Uint8Array([1, 2, 3]));
  assert.deepEqual(decodeBase64Url("AQI"), new Uint8Array([1, 2]));
  assert.deepEqual(decodeBase64Url("-_8"), new Uint8Array([0xfb, 0xff]));
  for (const text of ["", "A", "AQID=", "AQ==", "+/8", "AQ ID", "AQID\n"]) {
    assert.equal(decodeBase64Url(text), null, JSON.stringify(text));
  }
});

test("a checkpoint file is parsed strictly", () => {
  assert.throws(() => parseCheckpoint('{"sequence": 1, "sequence": 2}'), CanonicalizationError);
  assert.throws(() => parseCheckpoint('{"sequence": 1.0}'), CanonicalizationError);
  assert.throws(() => parseCheckpoint(""), CanonicalizationError);
});

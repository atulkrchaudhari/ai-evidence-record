import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { isError, readLines, splitLines, verifyLog, verifyRecords } from "../src/chain.ts";
import type { VerificationResult } from "../src/chain.ts";
import { GENESIS_HASH, computeRecordHash } from "../src/record.ts";

type Members = Record<string, unknown>;

interface ExpectedCase {
  log: string;
  checkpoint?: string;
  ok: boolean;
  errors: [string, number | null][];
  warnings?: [string, number | null][];
}

const vectorUrl = (name: string): URL => new URL(`../../test-vectors/${name}`, import.meta.url);
const expected = JSON.parse(readFileSync(vectorUrl("expected.json"), "utf8")) as { cases: ExpectedCase[] };

const codes = (result: VerificationResult): [string, number | null][] =>
  result.findings.filter(isError).map((f) => [f.code, f.line]);

/** Build a valid chain of n records. Each override is merged into the record before it is hashed. */
function makeChain(n: number, overrides: Record<number, Members> = {}, chainId = "chain-1"): Members[] {
  const records: Members[] = [];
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
      ...overrides[i],
    };
    record["record_hash"] = computeRecordHash(record);
    prev = record["record_hash"] as string;
    records.push(record);
  }
  return records;
}

const toLines = (records: Members[]): string[] => records.map((record) => JSON.stringify(record));

test("every conformance case without a checkpoint gives the listed errors", () => {
  const cases = expected.cases.filter((item) => item.checkpoint === undefined);
  assert.ok(cases.length >= 7);
  for (const item of cases) {
    const result = verifyLog(vectorUrl(item.log));
    assert.equal(result.ok, item.ok, item.log);
    assert.deepEqual(codes(result), item.errors, item.log);
    if (item.warnings !== undefined) {
      const warnings = result.findings.filter((f) => !isError(f)).map((f) => [f.code, f.line]);
      assert.deepEqual(warnings, item.warnings, item.log);
    }
  }
});

test("timestamp-order.jsonl warns at lines 3 and 6 and nowhere else", () => {
  const lines = readLines(vectorUrl("timestamp-order.jsonl"));
  const stamps = lines.map((line) => (JSON.parse(line) as Members)["timestamp"] as string);
  const result = verifyRecords(lines);
  assert.ok(result.ok);
  assert.equal(result.records, 7);
  assert.deepEqual(
    result.findings.map((f) => [f.code, f.line]),
    [
      ["W_TIMESTAMP_ORDER", 3],
      ["W_TIMESTAMP_ORDER", 6],
    ],
  );
  // Comparing the timestamps as text gives a different answer, so the vector tells the two apart.
  const asText = stamps.flatMap((stamp, i) => (i > 0 && stamp < (stamps[i - 1] as string) ? [i + 1] : []));
  assert.notDeepEqual(asText, [3, 6]);
  const listed = expected.cases.filter((item) => item.warnings !== undefined);
  assert.deepEqual(listed.map((item) => item.log), ["timestamp-order.jsonl"]);
});

test("a log whose only expected errors concern the checkpoint has a chain that verifies", () => {
  const cases = expected.cases.filter((item) => item.checkpoint !== undefined);
  assert.ok(cases.length >= 6);
  for (const item of cases) {
    assert.ok(item.errors.every(([code]) => code === "E_CHECKPOINT" || code === "E_SIGNATURE"), item.log);
    assert.deepEqual(codes(verifyRecords(readLines(vectorUrl(item.log)))), [], item.log);
  }
});

test("valid.jsonl gives its record count, chain_id and head", () => {
  const lines = readLines(vectorUrl("valid.jsonl"));
  const last = JSON.parse(lines.at(-1) as string) as Members;
  const result = verifyRecords(lines);
  assert.equal(result.records, lines.length);
  assert.equal(result.chainId, last["chain_id"]);
  assert.equal(result.head, last["record_hash"]);
  assert.deepEqual(result.findings, []);
});

test("without a checkpoint the result carries a warning and still verifies", () => {
  const result = verifyLog(vectorUrl("valid.jsonl"));
  assert.ok(result.ok);
  assert.deepEqual(
    result.findings.map((f) => [f.code, f.line]),
    [["W_NO_CHECKPOINT", null]],
  );
});

test("truncation of the tail is not detected by the chain alone", () => {
  const full = readLines(vectorUrl("valid.jsonl"));
  const cut = readLines(vectorUrl("truncated.jsonl"));
  assert.ok(cut.length < full.length);
  assert.deepEqual(cut, full.slice(0, cut.length));
  assert.ok(verifyRecords(cut).ok);
});

test("an empty log verifies with zero records", () => {
  const result = verifyRecords([]);
  assert.deepEqual(result, { ok: true, records: 0, chainId: null, head: null, findings: [] });
});

test("a built chain verifies", () => {
  const records = makeChain(5);
  const result = verifyRecords(toLines(records));
  assert.ok(result.ok);
  assert.equal(result.records, 5);
  assert.equal(result.chainId, "chain-1");
  assert.equal(result.head, records[4]?.["record_hash"]);
});

test("the first record must link to genesis", () => {
  const lines = toLines(makeChain(3));
  assert.deepEqual(codes(verifyRecords(lines.slice(1))), [
    ["E_SEQUENCE", 1],
    ["E_PREV_HASH", 1],
  ]);
});

test("a removed record is reported once, where the gap is", () => {
  const lines = toLines(makeChain(5));
  const result = verifyRecords([lines[0], lines[1], lines[3], lines[4]] as string[]);
  assert.deepEqual(codes(result), [
    ["E_SEQUENCE", 3],
    ["E_PREV_HASH", 3],
  ]);
  assert.equal(result.findings[0]?.message, "expected sequence 2, found 3");
  assert.equal(result.records, 4);
});

test("a repeated record is a sequence, link and duplicate id fault", () => {
  const lines = toLines(makeChain(2));
  assert.deepEqual(codes(verifyRecords([lines[0], lines[1], lines[1]] as string[])), [
    ["E_SEQUENCE", 3],
    ["E_PREV_HASH", 3],
    ["E_DUPLICATE_ID", 3],
  ]);
});

test("an edited field is a record hash fault on that line only", () => {
  const records = makeChain(4);
  (records[1]?.["decision"] as Members)["verdict"] = "block";
  assert.deepEqual(codes(verifyRecords(toLines(records))), [["E_RECORD_HASH", 2]]);
});

test("an edited and rehashed record breaks the link of the next record", () => {
  const records = makeChain(4);
  const edited = records[1] as Members;
  (edited["decision"] as Members)["verdict"] = "block";
  edited["record_hash"] = computeRecordHash(edited);
  assert.deepEqual(codes(verifyRecords(toLines(records))), [["E_PREV_HASH", 3]]);
});

test("parse faults are reported and do not advance the chain", () => {
  const lines = toLines(makeChain(2));
  const duplicate = `${(lines[1] as string).slice(0, -1)},"spec":"aer/0.1"}`;
  const result = verifyRecords([lines[0] as string, "not json", "", "  \t", duplicate, lines[1] as string]);
  assert.deepEqual(codes(result), [
    ["E_PARSE", 2],
    ["E_PARSE", 3],
    ["E_PARSE", 4],
    ["E_PARSE", 5],
  ]);
  assert.equal(result.records, 2);
  assert.equal(result.findings[1]?.message, "blank line inside the log");
});

test("a fraction anywhere in a record is a parse fault", () => {
  const record = { ...(makeChain(1)[0] as Members), ext: { score: 0.5 } };
  assert.deepEqual(codes(verifyRecords([JSON.stringify(record)])), [["E_PARSE", 1]]);
});

test("a line that is valid JSON but not an object is a schema fault and is not counted", () => {
  const lines = toLines(makeChain(2));
  const result = verifyRecords([lines[0] as string, "[]", "null", lines[1] as string]);
  assert.deepEqual(codes(result), [
    ["E_SCHEMA", 2],
    ["E_SCHEMA", 3],
  ]);
  assert.equal(result.records, 2);
});

test("a record without a usable record_hash is not counted", () => {
  const records = makeChain(3);
  delete (records[1] as Members)["record_hash"];
  const result = verifyRecords(toLines(records));
  assert.deepEqual(codes(result), [
    ["E_SCHEMA", 2],
    ["E_SEQUENCE", 3],
    ["E_PREV_HASH", 3],
  ]);
  assert.equal(result.records, 2);
});

test("a record with a structural fault and a record_hash still advances the chain", () => {
  const records = makeChain(3, { 1: { extra: 1 } });
  const result = verifyRecords(toLines(records));
  assert.deepEqual(codes(result), [["E_SCHEMA", 2]]);
  assert.equal(result.records, 3);
  assert.equal(result.head, records[2]?.["record_hash"]);
});

test("a sequence that is not an integer is reported and the count continues by one", () => {
  const records = makeChain(3, { 1: { sequence: "1" } });
  const result = verifyRecords(toLines(records));
  assert.deepEqual(codes(result), [
    ["E_SCHEMA", 2],
    ["E_SEQUENCE", 2],
  ]);
  assert.equal(result.findings[1]?.message, 'expected sequence 1, found "1"');
});

test("a boolean sequence is not read as a number", () => {
  for (const at of [1, 2]) {
    const records = makeChain(4);
    (records[at] as Members)["sequence"] = true;
    const result = verifyRecords(toLines(records));
    assert.deepEqual(codes(result), [
      ["E_SCHEMA", at + 1],
      ["E_SEQUENCE", at + 1],
      ["E_RECORD_HASH", at + 1],
    ]);
    assert.equal(result.records, 4);
  }
});

test("a duplicate record_id is reported on the later line", () => {
  const records = makeChain(3, { 2: { record_id: "r0" } });
  assert.deepEqual(codes(verifyRecords(toLines(records))), [["E_DUPLICATE_ID", 3]]);
});

test("a record from another chain is reported even when it links", () => {
  const records = makeChain(3, { 1: { chain_id: "chain-2" } });
  const result = verifyRecords(toLines(records));
  assert.deepEqual(codes(result), [["E_CHAIN_ID", 2]]);
  assert.equal(result.chainId, "chain-1");
});

test("a spliced record from another chain fails on chain_id, link and duplicate id", () => {
  const ours = toLines(makeChain(1));
  const theirs = toLines(makeChain(1, {}, "chain-2"));
  assert.deepEqual(codes(verifyRecords([ours[0], theirs[0]] as string[])), [
    ["E_CHAIN_ID", 2],
    ["E_SEQUENCE", 2],
    ["E_PREV_HASH", 2],
    ["E_DUPLICATE_ID", 2],
  ]);
});

test("a timestamp regression is a warning, not an error", () => {
  const records = makeChain(3, {
    0: { timestamp: "2026-01-01T00:00:01.5Z" },
    1: { timestamp: "2026-01-01T00:00:01.25Z" },
    2: { timestamp: "2026-01-01T00:00:01.250000001Z" },
  });
  const result = verifyRecords(toLines(records));
  assert.ok(result.ok);
  assert.deepEqual(
    result.findings.map((f) => [f.code, f.line]),
    [["W_TIMESTAMP_ORDER", 2]],
  );
});

test("equal timestamps, with or without a fraction, are not a regression", () => {
  const records = makeChain(3, {
    0: { timestamp: "2026-01-01T00:00:01Z" },
    1: { timestamp: "2026-01-01T00:00:01.000Z" },
    2: { timestamp: "2026-01-01T00:00:01Z" },
  });
  assert.deepEqual(verifyRecords(toLines(records)).findings, []);
});

test("a stored line does not have to be in canonical form", () => {
  const lines = makeChain(2).map((record) => JSON.stringify(Object.fromEntries(Object.entries(record).reverse()), null, 1).replaceAll("\n", " "));
  assert.deepEqual(verifyRecords(lines).findings, []);
});

test("splitLines drops only the line feed that ends the last record", () => {
  assert.deepEqual(splitLines(""), []);
  assert.deepEqual(splitLines("a\nb\n"), ["a", "b"]);
  assert.deepEqual(splitLines("a\nb"), ["a", "b"]);
  assert.deepEqual(splitLines("a\n\nb\n\n"), ["a", "", "b", ""]);
});

test("a log file is read as UTF-8, and a trailing blank line is a parse fault", () => {
  const dir = mkdtempSync(join(tmpdir(), "aer-chain-"));
  try {
    const lines = toLines(makeChain(2, { 1: { ext: { "acme.note": "café हि" } } }));
    const path = join(dir, "log.jsonl");

    writeFileSync(path, `${lines.join("\n")}\n`, "utf8");
    assert.deepEqual(readLines(path), lines);
    assert.ok(verifyLog(path).ok);

    writeFileSync(path, `${lines.join("\n")}\n\n`, "utf8");
    assert.deepEqual(codes(verifyLog(path)), [["E_PARSE", 3]]);

    writeFileSync(path, `${lines.join("\r\n")}\r\n`, "utf8");
    assert.ok(verifyLog(path).ok);

    writeFileSync(path, "", "utf8");
    assert.equal(verifyLog(path).records, 0);

    writeFileSync(path, Buffer.concat([Buffer.from(`${lines[0]}\n`, "utf8"), Buffer.from([0xff, 0x0a])]));
    assert.throws(() => readLines(path), TypeError);

    writeFileSync(path, `﻿${lines.join("\n")}\n`, "utf8");
    assert.deepEqual(codes(verifyLog(path)).slice(0, 1), [["E_PARSE", 1]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

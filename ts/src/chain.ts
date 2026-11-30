/**
 * Chain verification: the records of one log, checked in order.
 *
 * Follows SPEC.md section 6 (chain) and steps 1 to 8 of section 9
 * (verification). Finding codes are those of section 9.1. Checkpoints,
 * steps 9 to 12, are in checkpoint.ts; verifyLog applies them when it is
 * given a checkpoint.
 */

import type { KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";

import { CanonicalizationError, strictParse } from "./canonical.ts";
import { checkAgainstCheckpoint } from "./checkpoint.ts";
import { GENESIS_HASH, computeRecordHash, validateRecord } from "./record.ts";

// Finding codes. Codes starting with E fail verification. W codes are warnings.
export const E_PARSE = "E_PARSE";
export const E_SCHEMA = "E_SCHEMA";
export const E_CHAIN_ID = "E_CHAIN_ID";
export const E_SEQUENCE = "E_SEQUENCE";
export const E_PREV_HASH = "E_PREV_HASH";
export const E_RECORD_HASH = "E_RECORD_HASH";
export const E_DUPLICATE_ID = "E_DUPLICATE_ID";
export const W_TIMESTAMP_ORDER = "W_TIMESTAMP_ORDER";
export const W_NO_CHECKPOINT = "W_NO_CHECKPOINT";

type Members = Record<string, unknown>;

export interface Finding {
  code: string;
  message: string;
  /** Line number, starting at 1. Null when the finding is about the log as a whole. */
  line: number | null;
}

export interface VerificationResult {
  /** True when no finding has a code that starts with E_. */
  ok: boolean;
  /** Number of records the chain state was advanced over. */
  records: number;
  /** The chain_id of the first record that states one. */
  chainId: string | null;
  /** The record_hash of the last record counted, or null for an empty log. */
  head: string | null;
  findings: Finding[];
}

export function isError(finding: Finding): boolean {
  return finding.code.startsWith("E_");
}

function isObject(value: unknown): value is Members {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function member(record: Members, name: string): unknown {
  return Object.hasOwn(record, name) ? record[name] : undefined;
}

/** Text of a sequence value for a finding message. An absent member reads as "nothing". */
function describe(value: unknown): string {
  return value === undefined ? "nothing" : JSON.stringify(value);
}

/**
 * Split a validated timestamp into whole seconds and a fraction padded to
 * nine digits, so that "01.5Z" sorts after "01.25Z".
 */
function timestampKey(timestamp: string): [string, string] {
  const body = timestamp.slice(0, -1);
  const dot = body.indexOf(".");
  if (dot === -1) return [body, "0".repeat(9)];
  return [body.slice(0, dot), body.slice(dot + 1).padEnd(9, "0")];
}

function isEarlier(a: [string, string], b: [string, string]): boolean {
  return a[0] < b[0] || (a[0] === b[0] && a[1] < b[1]);
}

/**
 * Verify the records of one chain, given as the lines of a JSON Lines log.
 *
 * Line numbers in findings start at 1. After a fault the verifier continues
 * from the values the record claims (SPEC section 9, step 8), so one fault is
 * reported once and does not repeat on every later line.
 */
export function verifyRecords(lines: readonly string[]): VerificationResult {
  const findings: Finding[] = [];
  let records = 0;
  let chainId: string | null = null;
  let head: string | null = null;
  let expectedPrev = GENESIS_HASH;
  let expectedSequence = 0;
  let previousTimestamp: [string, string] | null = null;
  const seenIds = new Set<string>();

  for (const [index, text] of lines.entries()) {
    const line = index + 1;
    if (text.trim() === "") {
      findings.push({ code: E_PARSE, message: "blank line inside the log", line });
      continue;
    }
    let record: unknown;
    try {
      record = strictParse(text);
    } catch (error) {
      if (!(error instanceof CanonicalizationError)) throw error;
      findings.push({ code: E_PARSE, message: error.message, line });
      continue;
    }

    const errors = validateRecord(record);
    for (const message of errors) findings.push({ code: E_SCHEMA, message, line });
    // Without a well-formed record the chain state cannot be advanced safely.
    if (!isObject(record)) continue;
    const recordHash = member(record, "record_hash");
    if (typeof recordHash !== "string") continue;

    const statedChainId = member(record, "chain_id") ?? null;
    if (chainId === null && typeof statedChainId === "string") {
      chainId = statedChainId;
    } else if (statedChainId !== chainId) {
      findings.push({ code: E_CHAIN_ID, message: "chain_id differs from the first record", line });
    }

    const sequence = member(record, "sequence");
    if (sequence !== expectedSequence) {
      findings.push({
        code: E_SEQUENCE,
        message: `expected sequence ${expectedSequence}, found ${describe(sequence)}`,
        line,
      });
    }
    if (member(record, "prev_hash") !== expectedPrev) {
      findings.push({ code: E_PREV_HASH, message: "prev_hash does not match the preceding record", line });
    }

    let actual: string | null = null;
    try {
      actual = computeRecordHash(record);
    } catch (error) {
      if (!(error instanceof CanonicalizationError)) throw error;
      findings.push({ code: E_RECORD_HASH, message: `record cannot be canonicalized: ${error.message}`, line });
    }
    if (actual !== null && actual !== recordHash) {
      findings.push({ code: E_RECORD_HASH, message: "record_hash does not match the record content", line });
    }

    const recordId = member(record, "record_id");
    if (typeof recordId === "string") {
      if (seenIds.has(recordId)) {
        findings.push({ code: E_DUPLICATE_ID, message: `record_id ${JSON.stringify(recordId)} already used`, line });
      }
      seenIds.add(recordId);
    }

    if (errors.length === 0) {
      const current = timestampKey(record["timestamp"] as string);
      if (previousTimestamp !== null && isEarlier(current, previousTimestamp)) {
        findings.push({ code: W_TIMESTAMP_ORDER, message: "timestamp is earlier than the preceding record", line });
      }
      previousTimestamp = current;
    }

    // Continue from what the file claims, so one fault is reported once
    // instead of cascading down the rest of the log.
    expectedPrev = recordHash;
    expectedSequence = typeof sequence === "number" && Number.isInteger(sequence) ? sequence + 1 : expectedSequence + 1;
    records += 1;
    head = recordHash;
  }

  return { ok: !findings.some(isError), records, chainId, head, findings };
}

/**
 * Split the text of a log into lines (SPEC section 7). The line feed that
 * terminates the last record does not start another line.
 */
export function splitLines(text: string): string[] {
  const lines = text.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

/** Read a log file as UTF-8 and return its lines. Throws TypeError when the file is not valid UTF-8. */
export function readLines(path: string | URL): string[] {
  return splitLines(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(path)));
}

/**
 * Verify a log file, optionally against a checkpoint.
 *
 * `checkpoint` is the parsed checkpoint, for example from `parseCheckpoint`.
 * `publicKey` is needed when the checkpoint is signed; `loadPublicKey` reads
 * one. Without a checkpoint, removal of records from the end of the log
 * cannot be detected, and the result carries the warning W_NO_CHECKPOINT to
 * say so.
 */
export function verifyLog(path: string | URL, checkpoint?: unknown, publicKey?: KeyObject): VerificationResult {
  const lines = readLines(path);
  const result = verifyRecords(lines);
  if (checkpoint === undefined) {
    result.findings.push({
      code: W_NO_CHECKPOINT,
      message: "no checkpoint supplied: truncation of the log tail is not detectable",
      line: null,
    });
  } else {
    result.findings.push(...checkAgainstCheckpoint(lines, result, checkpoint, publicKey));
    result.ok = !result.findings.some(isError);
  }
  return result;
}

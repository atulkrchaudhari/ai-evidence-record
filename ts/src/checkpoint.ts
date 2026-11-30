/**
 * Checkpoints: a signed or published statement of a chain's state.
 *
 * Follows SPEC.md section 8 (checkpoint) and steps 9 to 12 of section 9
 * (verification). A hash chain cannot show that records were removed from
 * its end, and it cannot stop whoever holds the log from rewriting all of
 * it. A checkpoint held outside the log owner's control closes both gaps.
 *
 * This module verifies checkpoints. It does not issue or sign them.
 */

import { createHash, createPublicKey, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";

import { CanonicalizationError, canonicalize, strictParse } from "./canonical.ts";
import type { Finding, VerificationResult } from "./chain.ts";

export const CHECKPOINT_SPEC = "aer-checkpoint/0.1";

export const E_CHECKPOINT = "E_CHECKPOINT";
export const E_SIGNATURE = "E_SIGNATURE";
export const W_UNSIGNED_CHECKPOINT = "W_UNSIGNED_CHECKPOINT";

const HEX64 = /^[0-9a-f]{64}$/;
const TIMESTAMP = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

const REQUIRED = ["spec", "chain_id", "sequence", "record_hash", "issued_at"];
const SIGNATURE_MEMBERS = ["alg", "key_id", "value"];

type Members = Record<string, unknown>;

function isObject(value: unknown): value is Members {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function member(object: Members, name: string): unknown {
  return Object.hasOwn(object, name) ? object[name] : undefined;
}

/**
 * Decode base64url without padding (RFC 4648 section 5). Returns null when
 * the text is not in that form. Buffer.from is not used on unchecked text
 * because it skips characters outside the alphabet without an error.
 */
export function decodeBase64Url(text: string): Uint8Array | null {
  if (!BASE64URL.test(text) || text.length % 4 === 1) return null;
  return new Uint8Array(Buffer.from(text, "base64url"));
}

/**
 * The bytes a checkpoint signature is made over: the canonical form of the
 * checkpoint without its `signature` member (SPEC section 8.2).
 */
export function signingInput(checkpoint: Members): Uint8Array {
  const body: Members = Object.create(null);
  for (const key of Object.keys(checkpoint)) {
    if (key !== "signature") body[key] = checkpoint[key];
  }
  return canonicalize(body);
}

/**
 * Load an Ed25519 public key from a JSON Web Key (RFC 8037) or from PEM.
 *
 * Throws TypeError when the input is not an Ed25519 public key, and when a
 * JSON Web Key carries the private member `d`.
 */
export function loadPublicKey(data: string | Uint8Array): KeyObject {
  const text = typeof data === "string" ? data : new TextDecoder("utf-8", { fatal: true }).decode(data);
  if (text.trimStart().startsWith("{")) {
    let jwk: unknown;
    try {
      jwk = strictParse(text);
    } catch (error) {
      if (!(error instanceof CanonicalizationError)) throw error;
      throw new TypeError(`not an Ed25519 public key in JWK form: ${error.message}`);
    }
    if (!isObject(jwk) || member(jwk, "kty") !== "OKP" || member(jwk, "crv") !== "Ed25519") {
      throw new TypeError("not an Ed25519 public key in JWK form");
    }
    if (Object.hasOwn(jwk, "d")) {
      throw new TypeError("this JWK contains a private key: supply the public key only");
    }
    const x = member(jwk, "x");
    const raw = typeof x === "string" ? decodeBase64Url(x) : null;
    if (raw === null || raw.length !== 32) {
      throw new TypeError("not an Ed25519 public key in JWK form");
    }
    return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: x as string }, format: "jwk" });
  }
  if (text.includes("PRIVATE KEY")) {
    throw new TypeError("this PEM contains a private key: supply the public key only");
  }
  let key: KeyObject;
  try {
    key = createPublicKey(text);
  } catch {
    throw new TypeError("not an Ed25519 public key");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("not an Ed25519 public key");
  return key;
}

/** Default key identifier: SHA-256 of the 32-byte public key, first 16 hexadecimal characters (SPEC section 8.2). */
export function keyIdFor(publicKey: KeyObject): string {
  const x = publicKey.export({ format: "jwk" }).x;
  if (publicKey.asymmetricKeyType !== "ed25519" || typeof x !== "string") {
    throw new TypeError("not an Ed25519 public key");
  }
  return createHash("sha256").update(Buffer.from(x, "base64url")).digest("hex").slice(0, 16);
}

/**
 * Check the structure of a checkpoint (SPEC section 8.1 and 8.2). Returns a
 * list of messages, empty when the checkpoint is well formed. The messages
 * match the Python reference implementation.
 */
export function validateCheckpoint(checkpoint: unknown): string[] {
  if (!isObject(checkpoint)) return ["checkpoint: must be an object"];
  const errors: string[] = [];
  for (const name of REQUIRED) {
    if (!Object.hasOwn(checkpoint, name)) errors.push(`checkpoint.${name}: required member is missing`);
  }
  for (const name of Object.keys(checkpoint)) {
    if (!REQUIRED.includes(name) && name !== "signature") errors.push(`checkpoint.${name}: unknown member`);
  }
  if (member(checkpoint, "spec") !== CHECKPOINT_SPEC) {
    errors.push(`checkpoint.spec: must be '${CHECKPOINT_SPEC}'`);
  }
  if (Object.hasOwn(checkpoint, "chain_id") && !isNonEmptyString(checkpoint["chain_id"])) {
    errors.push("checkpoint.chain_id: must be a non-empty string");
  }
  const sequence = member(checkpoint, "sequence");
  if (!(typeof sequence === "number" && Number.isInteger(sequence) && sequence >= 0)) {
    errors.push("checkpoint.sequence: must be a non-negative integer");
  }
  if (Object.hasOwn(checkpoint, "record_hash")) {
    const recordHash = checkpoint["record_hash"];
    if (!(typeof recordHash === "string" && HEX64.test(recordHash))) {
      errors.push("checkpoint.record_hash: must be 64 lowercase hexadecimal characters");
    }
  }
  if (Object.hasOwn(checkpoint, "issued_at")) {
    const issuedAt = checkpoint["issued_at"];
    if (!(typeof issuedAt === "string" && TIMESTAMP.test(issuedAt))) {
      errors.push("checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix");
    }
  }
  // A signature member that is present has to be a signature. JSON null is not "unsigned".
  if (Object.hasOwn(checkpoint, "signature")) {
    const signature = checkpoint["signature"];
    const names = isObject(signature) ? Object.keys(signature) : [];
    if (
      !isObject(signature) ||
      names.length !== SIGNATURE_MEMBERS.length ||
      !SIGNATURE_MEMBERS.every((name) => Object.hasOwn(signature, name))
    ) {
      errors.push("checkpoint.signature: must have exactly alg, key_id and value");
    } else {
      if (signature["alg"] !== "ed25519") errors.push("checkpoint.signature.alg: must be 'ed25519'");
      if (!isNonEmptyString(signature["key_id"])) {
        errors.push("checkpoint.signature.key_id: must be a non-empty string");
      }
      const value = signature["value"];
      if (!(typeof value === "string" && BASE64URL.test(value))) {
        errors.push("checkpoint.signature.value: must be base64url without padding");
      }
    }
  }
  return errors;
}

/** True when the signature of a well-formed, signed checkpoint is valid for the public key. */
export function verifySignature(checkpoint: Members, publicKey: KeyObject): boolean {
  const signature = member(checkpoint, "signature");
  if (!isObject(signature) || typeof signature["value"] !== "string") return false;
  const bytes = decodeBase64Url(signature["value"]);
  // An Ed25519 signature is 64 bytes (RFC 8032).
  if (bytes === null || bytes.length !== 64) return false;
  if (publicKey.type !== "public" || publicKey.asymmetricKeyType !== "ed25519") return false;
  return verify(null, signingInput(checkpoint), publicKey, bytes);
}

/**
 * Compare a verified log with a checkpoint and verify the signature if there
 * is one (SPEC section 9, steps 9 to 12).
 *
 * `lines` are the lines that gave `result`. Returns the findings to add:
 * E_CHECKPOINT when the checkpoint is malformed, is for another chain, covers
 * a sequence the log does not reach, or names a different record hash;
 * E_SIGNATURE when the signature is invalid or no public key was supplied;
 * W_UNSIGNED_CHECKPOINT when the checkpoint carries no signature.
 */
export function checkAgainstCheckpoint(
  lines: readonly string[],
  result: Pick<VerificationResult, "records" | "chainId">,
  checkpoint: unknown,
  publicKey?: KeyObject,
): Finding[] {
  const errors = validateCheckpoint(checkpoint);
  if (errors.length > 0 || !isObject(checkpoint)) {
    return errors.map((message) => ({ code: E_CHECKPOINT, message, line: null }));
  }

  if (checkpoint["chain_id"] !== result.chainId) {
    return [{ code: E_CHECKPOINT, message: "checkpoint is for a different chain", line: null }];
  }

  const findings: Finding[] = [];
  const sequence = checkpoint["sequence"] as number;
  if (sequence >= result.records) {
    findings.push({
      code: E_CHECKPOINT,
      message: `log ends at sequence ${result.records - 1} but the checkpoint covers sequence ${sequence}: records are missing`,
      line: null,
    });
  } else {
    let anchored: unknown;
    try {
      const record = strictParse(lines[sequence] ?? "");
      anchored = isObject(record) ? member(record, "record_hash") : undefined;
    } catch (error) {
      if (!(error instanceof CanonicalizationError)) throw error;
    }
    if (anchored !== checkpoint["record_hash"]) {
      findings.push({
        code: E_CHECKPOINT,
        message: `record at sequence ${sequence} does not match the checkpoint: history was rewritten`,
        line: sequence + 1,
      });
    }
  }

  if (!Object.hasOwn(checkpoint, "signature")) {
    findings.push({
      code: W_UNSIGNED_CHECKPOINT,
      message: "checkpoint is unsigned: its integrity depends on where it was stored",
      line: null,
    });
  } else if (publicKey === undefined) {
    findings.push({ code: E_SIGNATURE, message: "checkpoint is signed but no public key was supplied", line: null });
  } else if (!verifySignature(checkpoint, publicKey)) {
    findings.push({
      code: E_SIGNATURE,
      message: "checkpoint signature is not valid for the supplied public key",
      line: null,
    });
  }
  return findings;
}

/**
 * Parse the text of a checkpoint with the strict parser of SPEC section 5.1.
 * Throws CanonicalizationError when the text is not valid JSON, has a
 * duplicate member or holds a floating-point number.
 */
export function parseCheckpoint(text: string): unknown {
  return strictParse(text);
}

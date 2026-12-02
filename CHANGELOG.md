# Changelog

## Unreleased

- TypeScript verifier started in `ts/`. First module: canonical JSON and strict parsing (`ts/src/canonical.ts`), with no runtime dependencies. It passes the 14 valid and 8 rejected cases in `test-vectors/canonicalization.json`. Chain verification, checkpoints and the command line tool are not written yet.
- TypeScript verifier, second module: record validation, record hash and content digests (`ts/src/record.ts`). Every record in the seven conformance logs validates, and the recomputed hash differs from `record_hash` only on line 3 of `tampered-field.jsonl`, as `test-vectors/expected.json` lists. Validation messages match the Python reference.
- Fix: the Python validator accepted a trailing line feed after a timestamp, a 64-character hash, a digest value or an `ext` member name, and accepted digits outside ASCII in a timestamp. The patterns now match the whole string and ASCII digits only. No conformance vector changes.
- TypeScript verifier, third module: chain verification (`ts/src/chain.ts`), steps 1 to 8 of SPEC section 9. It gives the errors listed in `test-vectors/expected.json` for the seven cases that have no checkpoint and no chain error for the six that have one. Finding codes and line numbers match the Python reference on 400 logs derived from `valid.jsonl` by removing, repeating, reordering and editing lines. Checkpoints and the command line tool are not written yet.
- Fix: the Python verifier read `"sequence": true` as the number 1. Such a record passed the sequence check when sequence 1 was expected, and the expected sequence after it was set to 2. A boolean sequence is now always reported as `E_SEQUENCE`, in addition to `E_SCHEMA`, and the expected sequence advances by one. A log with such a record failed verification before and still does. No conformance vector changes.
- TypeScript verifier, fourth module: checkpoints and the Ed25519 signature check (`ts/src/checkpoint.ts`), steps 9 to 12 of SPEC section 9, using `node:crypto` with no runtime dependency. `verifyLog` takes a checkpoint and a public key, and gives the listed result for all 13 cases in `test-vectors/expected.json`. Public keys load from a JSON Web Key or from PEM. Findings match the Python reference on 1,495 of 1,500 checkpoints derived from the conformance checkpoints; the other five pass JSON `null` as the checkpoint, which the Python function reads as no checkpoint. The command line tool is not written yet.
- Fix: the Python verifier raised `TypeError` when the `value` of a checkpoint signature was not a string. `validate_checkpoint` now checks `chain_id`, `record_hash`, `issued_at` and the signature members `key_id` and `value`, as the checkpoint schema does, and reports each fault as `E_CHECKPOINT`. A `signature` member set to JSON `null` was read as an unsigned checkpoint and is now malformed. An unsigned checkpoint with a malformed `issued_at` passed before and now fails. No conformance vector changes.
- Fix: `aer verify --checkpoint FILE` read a file that holds JSON `null` as no checkpoint, so a truncated log verified with exit status 0. It is now an input error with exit status 2.
- TypeScript verifier, fifth module: command line tool (`ts/src/cli.ts`) with `verify` and `hash`, using `node:util` with no runtime dependency. Commands, options, output and exit status follow the Python `aer` tool. Standard output and exit status were identical to `aer verify` for all 13 cases in `test-vectors/expected.json`, plain and with `--json`, and to `aer hash --show` for the 22 inputs in `test-vectors/canonicalization.json`. It does not issue checkpoints or generate keys. A CI job that runs the TypeScript tests is not set up yet.
- TypeScript verifier, sixth step: a `typescript` job in CI on Node.js 22 and 24. It runs the tests with no package installed, the type check, and `ts/scripts/compare-with-python.mjs`, which runs `aer` and the TypeScript tool on the same input and fails when standard output or exit status differ or when either disagrees with the vectors: `verify`, plain and with `--json`, for the 13 cases in `test-vectors/expected.json`, and `hash --show` for the 22 inputs in `test-vectors/canonicalization.json`. `ts/package-lock.json` pins the two development dependencies.

## 0.1.0

First public draft.

- Specification 0.1: record, chain, checkpoint, verification procedure and finding codes.
- Canonical form by RFC 8785 with floating-point numbers excluded.
- Reference implementation in Python: writer, verifier, Ed25519 checkpoints, `aer` command line tool.
- JSON Schemas for records and checkpoints.
- Conformance vectors: 14 canonicalisation cases, 8 rejected inputs, 7 logs and 13 expected verification results.

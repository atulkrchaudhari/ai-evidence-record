# Changelog

## Unreleased

- TypeScript verifier started in `ts/`. First module: canonical JSON and strict parsing (`ts/src/canonical.ts`), with no runtime dependencies. It passes the 14 valid and 8 rejected cases in `test-vectors/canonicalization.json`. Chain verification, checkpoints and the command line tool are not written yet.
- TypeScript verifier, second module: record validation, record hash and content digests (`ts/src/record.ts`). Every record in the seven conformance logs validates, and the recomputed hash differs from `record_hash` only on line 3 of `tampered-field.jsonl`, as `test-vectors/expected.json` lists. Validation messages match the Python reference.
- Fix: the Python validator accepted a trailing line feed after a timestamp, a 64-character hash, a digest value or an `ext` member name, and accepted digits outside ASCII in a timestamp. The patterns now match the whole string and ASCII digits only. No conformance vector changes.
- TypeScript verifier, third module: chain verification (`ts/src/chain.ts`), steps 1 to 8 of SPEC section 9. It gives the errors listed in `test-vectors/expected.json` for the seven cases that have no checkpoint and no chain error for the six that have one. Finding codes and line numbers match the Python reference on 400 logs derived from `valid.jsonl` by removing, repeating, reordering and editing lines. Checkpoints and the command line tool are not written yet.
- Fix: the Python verifier read `"sequence": true` as the number 1. Such a record passed the sequence check when sequence 1 was expected, and the expected sequence after it was set to 2. A boolean sequence is now always reported as `E_SEQUENCE`, in addition to `E_SCHEMA`, and the expected sequence advances by one. A log with such a record failed verification before and still does. No conformance vector changes.

## 0.1.0

First public draft.

- Specification 0.1: record, chain, checkpoint, verification procedure and finding codes.
- Canonical form by RFC 8785 with floating-point numbers excluded.
- Reference implementation in Python: writer, verifier, Ed25519 checkpoints, `aer` command line tool.
- JSON Schemas for records and checkpoints.
- Conformance vectors: 14 canonicalisation cases, 8 rejected inputs, 7 logs and 13 expected verification results.

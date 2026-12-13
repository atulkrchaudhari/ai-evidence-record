# AER verifier in TypeScript

A second implementation of the AER verifier, written against [SPEC.md](../SPEC.md) and the conformance vectors in [test-vectors/](../test-vectors). It was built one module at a time. The `typescript` job in [CI](../.github/workflows/ci.yml) runs the tests, the type check and a comparison with the Python tool on Node.js 22 and 24.

| Module | Status |
|---|---|
| Canonical JSON and strict parsing (`src/canonical.ts`, SPEC section 5) | Done. Passes all 14 valid and 8 rejected cases in `test-vectors/canonicalization.json` |
| Record validation and record hash (`src/record.ts`, SPEC sections 4 and 5.3) | Done. Every record that parses in the twelve conformance logs validates, the two lines where `E_PARSE` is expected are rejected by the parser, and the hash differs from `record_hash` only on line 3 of `tampered-field.jsonl`, as `test-vectors/expected.json` lists |
| Chain verification (`src/chain.ts`, SPEC sections 6 and 9, steps 1 to 8) | Done. Gives the listed errors for all twelve conformance cases that have no checkpoint, and no chain error for the six that have one. For `timestamp-order.jsonl` it gives the listed warnings, `W_TIMESTAMP_ORDER` at lines 3 and 6 |
| Checkpoint and Ed25519 signature check (`src/checkpoint.ts`, SPEC section 8 and section 9, steps 9 to 12) | Done. Gives the listed result for all 18 cases in `test-vectors/expected.json`, including the six that have a checkpoint |
| Command line tool (`src/cli.ts`) | Done. `verify` gives the listed result and exit status for all 18 cases in `test-vectors/expected.json`, and `hash` gives the listed digest for all 14 valid canonicalisation cases and rejects the 8 others |

It verifies a log and a checkpoint, from code or from the command line. It does not write logs, issue checkpoints, sign them or generate keys. Use the Python reference implementation for those.

## Run the tests

Node.js 22.18 or later runs the TypeScript sources directly, so there is no build step and no runtime dependency.

```
cd ts
node --test
```

To type-check as well:

```
npm ci
npm run typecheck
```

`package-lock.json` pins the two development dependencies, TypeScript and the Node.js type definitions. Neither is needed to run the verifier or its tests.

## Compare with the Python tool

```
pip install -e "..[sign]"
npm run compare
```

`scripts/compare-with-python.mjs` runs `aer` and `node src/cli.ts` on the same input and fails when standard output or exit status differ, or when either tool disagrees with the vectors. It covers `verify`, plain and with `--json`, for the 18 cases in `test-vectors/expected.json`, and `hash --show` for the 22 inputs in `test-vectors/canonicalization.json`. Where a case lists warnings, both tools must report exactly those. Standard error is not compared, because usage and input error messages are worded differently. It needs `aer` on the path, installed with the `sign` extra so that it can check a signed checkpoint.

## Canonical JSON

```ts
import { canonicalize, strictParse } from "./src/canonical.ts";

const bytes = canonicalize(strictParse('{ "b": 1, "a": [true, null] }'));
// {"a":[true,null],"b":1}
```

`strictParse` is used in place of `JSON.parse` because SPEC section 5.1 requires a verifier to reject input that `JSON.parse` accepts: duplicate members, numbers with a fraction or an exponent, integers outside -(2^53 - 1) to 2^53 - 1, and lone surrogates. Both functions throw `CanonicalizationError`.

## Records

```ts
import { strictParse } from "./src/canonical.ts";
import { computeRecordHash, validateRecord } from "./src/record.ts";

const record = strictParse(line) as Record<string, unknown>;
const errors = validateRecord(record); // [] when the record is well formed
const matches = errors.length === 0 && computeRecordHash(record) === record["record_hash"];
```

`validateRecord` checks structure only and returns the same messages as the Python reference implementation. `computeRecordHash` is SHA-256 over the canonical form of the record without `record_hash`. `contentDigest` builds the digest object of SPEC section 4.8, plain SHA-256 or HMAC-SHA-256 with a key. Checking `prev_hash` and `sequence` across records belongs to chain verification.

## Chain

```ts
import { verifyLog } from "./src/chain.ts";

const result = verifyLog("decisions.jsonl");
// { ok, records, chainId, head, findings: [{ code, message, line }] }
```

`verifyRecords` takes the lines of a log and applies steps 1 to 8 of SPEC section 9: parse, structure, `chain_id`, `sequence`, `prev_hash`, record hash and duplicate `record_id`, then it continues from the values the record claims, so one fault is reported once. A timestamp earlier than the one before it is the warning `W_TIMESTAMP_ORDER`. `readLines` reads a file as UTF-8 and splits it on line feeds, and `verifyLog` does both. Called with the log alone it adds the warning `W_NO_CHECKPOINT`, because a chain alone cannot show that records were removed from its end. `ok` is true when no finding has a code that starts with `E_`.

Finding codes and line numbers match the Python reference implementation. They were compared on the conformance logs and on 400 logs derived from `valid.jsonl` by removing, repeating, reordering and editing lines. Message text was the same for 2,966 of the 3,158 findings in that comparison. It differs where a message quotes a value from the record (Python prints `'r0'`, `None` and `True` where this verifier prints `"r0"`, `null` or `nothing`, and `true`) and in the wording of JSON syntax errors.

## Checkpoints

```ts
import { readFileSync } from "node:fs";
import { verifyLog } from "./src/chain.ts";
import { loadPublicKey, parseCheckpoint } from "./src/checkpoint.ts";

const checkpoint = parseCheckpoint(readFileSync("checkpoint.json", "utf8"));
const publicKey = loadPublicKey(readFileSync("checkpoint-public-key.json", "utf8"));
const result = verifyLog("decisions.jsonl", checkpoint, publicKey);
```

With a checkpoint, `verifyLog` also applies steps 9 to 12 of SPEC section 9 through `checkAgainstCheckpoint`:

| Finding | When |
|---|---|
| `E_CHECKPOINT` | The checkpoint is malformed, is for another `chain_id`, covers a sequence the log does not reach (records are missing), or names a `record_hash` that differs from the record at that sequence (history was rewritten; the finding carries that line) |
| `E_SIGNATURE` | The checkpoint is signed and the signature is not valid for the public key, or no public key was supplied |
| `W_UNSIGNED_CHECKPOINT` | The checkpoint has no `signature` member |

A malformed checkpoint and a checkpoint for another chain end the check, so neither is followed by a signature finding. A log may extend beyond a checkpoint.

`validateCheckpoint` checks the members of SPEC section 8.1 and 8.2 and returns the same messages as the Python reference implementation. A `signature` member that is present has to be an object with exactly `alg`, `key_id` and `value`; JSON `null` is malformed and is not read as unsigned. `verifySignature` checks Ed25519 over `signingInput`, the canonical form of the checkpoint without `signature`, using `node:crypto`. The signature value is decoded as base64url without padding and has to be 64 bytes. `key_id` is not compared with the key: the caller chooses which public key to trust.

`loadPublicKey` reads an Ed25519 public key as a JSON Web Key (RFC 8037) or as PEM. It throws `TypeError` for any other key type and for input that holds a private key. `keyIdFor` gives the default key identifier of SPEC section 8.2. `parseCheckpoint` is `strictParse`, so a checkpoint with a duplicate member is rejected before it is checked.

Findings were compared with the Python reference implementation on 1,500 combinations of a conformance log, a public key or none, and a checkpoint derived from the three conformance checkpoints by removing members and replacing values. Codes, line numbers and message text were the same for 1,495, which gave 4,520 findings. The other five passed JSON `null` as the checkpoint: the Python function `verify_log` reads `None` as no checkpoint and gives `W_NO_CHECKPOINT`, and this verifier gives `E_CHECKPOINT`. The `aer` command line tool rejects a checkpoint file that holds `null`.

## Command line

```
cd ts
node src/cli.ts verify ../test-vectors/valid.jsonl --checkpoint ../test-vectors/checkpoint.json --public-key ../test-vectors/checkpoint-public-key.json
node src/cli.ts verify decisions.jsonl --json
node src/cli.ts hash record.json --show
```

| Command | What it does |
|---|---|
| `verify LOG [--checkpoint FILE] [--public-key FILE] [--json]` | Verifies a log, optionally against a checkpoint. Prints one line per finding and a `VERIFIED` or `FAILED` line, or with `--json` an object with `ok`, `records`, `chain_id`, `head` and `findings` |
| `hash [FILE] [--show]` | Prints the SHA-256 of the canonical form of a JSON value read from the file or from standard input. `--show` also prints the canonical form |
| `--version`, `--help` | Print the version or the usage text |

Exit status is 0 when the log verifies, 1 when verification failed and 2 for a usage or input error: an unknown option, a file that cannot be read or is not valid UTF-8, a checkpoint or key file that does not parse, or a checkpoint file that holds JSON `null`. Warnings do not change the exit status, so a log verified without a checkpoint exits with 0 and prints `W_NO_CHECKPOINT`.

The commands, options, output and exit status follow the `aer` tool of the Python reference implementation. For the 18 cases in `test-vectors/expected.json`, standard output and exit status were identical to `aer verify` in both the plain and the `--json` form, and `hash --show` was identical to `aer hash --show` on the 22 inputs in `test-vectors/canonicalization.json`. Two things differ. For a log with no record the status line reads `chain none, head none`, where the Python tool prints `None`. Messages for usage and input errors are worded by Node.js and are not the same text.

`main` in `src/cli.ts` takes the arguments and returns the exit status, with the output streams passed in, so the tool can be called from code and from tests without starting a process.

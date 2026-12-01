/**
 * Command line tool for the TypeScript verifier.
 *
 *     node src/cli.ts verify LOG [--checkpoint FILE] [--public-key FILE] [--json]
 *     node src/cli.ts hash [FILE] [--show]
 *
 * Exit status: 0 the log verifies, 1 verification failed, 2 usage or input
 * error. The output of both commands has the same form as that of the `aer`
 * tool of the Python reference implementation. This tool does not issue
 * checkpoints or generate keys.
 */

import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { canonicalize, strictParse } from "./canonical.ts";
import { verifyLog } from "./chain.ts";
import type { VerificationResult } from "./chain.ts";
import { loadPublicKey } from "./checkpoint.ts";

export const USAGE = `usage: aer-ts verify LOG [--checkpoint FILE] [--public-key FILE] [--json]
       aer-ts hash [FILE] [--show]
       aer-ts --version

verify   verify a log, optionally against a checkpoint
           --checkpoint FILE   checkpoint JSON file
           --public-key FILE   Ed25519 public key for a signed checkpoint, as PEM or as a JSON Web Key
           --json              machine-readable output
hash     print the SHA-256 of the canonical form of a JSON value, read from FILE or from standard input
           --show              also print the canonical form

Exit status: 0 the log verifies, 1 verification failed, 2 usage or input error.
`;

/** Where the tool reads standard input from and writes to. Tests replace it. */
export interface Streams {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The whole of standard input as bytes. */
  stdin: () => Uint8Array;
}

const processStreams: Streams = {
  out: (text) => void process.stdout.write(text),
  err: (text) => void process.stderr.write(text),
  stdin: () => readFileSync(0),
};

/** An error in how the tool was called, as opposed to a fault in a file it was given. */
class UsageError extends Error {}

function readText(path: string): string {
  return decode(readFileSync(path), path);
}

function decode(bytes: Uint8Array, name: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error(`${name}: not valid UTF-8`);
  }
}

function version(): string {
  const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  return manifest.version;
}

/** The result as the Python tool prints it with --json: snake case names, findings as code, line, message. */
export function resultToJson(result: VerificationResult): string {
  const body = {
    ok: result.ok,
    records: result.records,
    chain_id: result.chainId,
    head: result.head,
    findings: result.findings.map((f) => ({ code: f.code, line: f.line, message: f.message })),
  };
  return JSON.stringify(body, null, 2);
}

function parse<T extends NonNullable<Parameters<typeof parseArgs>[0]>["options"]>(args: string[], options: T) {
  try {
    return parseArgs({ args, options, allowPositionals: true, strict: true });
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
}

function verify(args: string[], streams: Streams): number {
  const { values, positionals } = parse(args, {
    checkpoint: { type: "string" },
    "public-key": { type: "string" },
    json: { type: "boolean", default: false },
  });
  const log = positionals[0];
  if (log === undefined || positionals.length !== 1) throw new UsageError("verify takes one log file");

  let checkpoint: unknown;
  if (values.checkpoint !== undefined) {
    checkpoint = strictParse(readText(values.checkpoint));
    if (checkpoint === null) throw new Error(`${values.checkpoint}: holds null, not a checkpoint`);
  }
  const publicKeyFile = values["public-key"];
  const publicKey = publicKeyFile === undefined ? undefined : loadPublicKey(readFileSync(publicKeyFile));

  const result = verifyLog(log, checkpoint, publicKey);
  if (values.json) {
    streams.out(`${resultToJson(result)}\n`);
  } else {
    for (const finding of result.findings) {
      const where = finding.line === null ? "" : `line ${finding.line}: `;
      streams.out(`${finding.code}  ${where}${finding.message}\n`);
    }
    const status = result.ok ? "VERIFIED" : "FAILED";
    // The Python tool prints None for a log with no record; this tool prints none.
    streams.out(`${status}: ${result.records} records, chain ${result.chainId ?? "none"}, head ${result.head ?? "none"}\n`);
  }
  return result.ok ? 0 : 1;
}

function hash(args: string[], streams: Streams): number {
  const { values, positionals } = parse(args, { show: { type: "boolean", default: false } });
  if (positionals.length > 1) throw new UsageError("hash takes at most one file");
  const file = positionals[0];
  const text = file === undefined ? decode(streams.stdin(), "standard input") : readText(file);
  const canonical = canonicalize(strictParse(text));
  streams.out(`${createHash("sha256").update(canonical).digest("hex")}\n`);
  if (values.show) streams.out(`${new TextDecoder().decode(canonical)}\n`);
  return 0;
}

/**
 * Run the tool with the arguments that follow the script name and return the
 * exit status. Nothing is thrown: a usage error and an unreadable or
 * malformed input file are both reported on the error stream with status 2.
 */
export function main(argv: readonly string[], streams: Streams = processStreams): number {
  const [command, ...rest] = argv;
  try {
    if (command === "--version") {
      streams.out(`aer-ts ${version()}\n`);
      return 0;
    }
    if (command === "--help" || command === "-h") {
      streams.out(USAGE);
      return 0;
    }
    if (command === "verify") return verify(rest, streams);
    if (command === "hash") return hash(rest, streams);
    throw new UsageError(command === undefined ? "a command is required" : `unknown command: ${command}`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    streams.err(`error: ${message}\n`);
    if (error instanceof UsageError) streams.err(USAGE);
    return 2;
  }
}

function runsAsScript(): boolean {
  const script = process.argv[1];
  if (script === undefined) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(script)).href;
  } catch {
    return false;
  }
}

if (runsAsScript()) {
  process.exitCode = main(process.argv.slice(2));
}

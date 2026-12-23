// The native program the tests compare the module with and pair against:
// crates/latch-crypto-web/examples/peer.rs. It calls the native bindings
// (latch-crypto-ffi, compiled for this machine), and runs the reference
// relay and a real daemon.

import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import readline from "node:readline";
import { repo } from "./env.ts";

/**
 * The built program. Cargo is asked where it is; the build is a no-op when
 * `cargo build -p latch-crypto-web --example peer` was run before.
 * `LATCH_WEB_PEER_BIN` names a program built elsewhere.
 */
export function peerProgram(): string {
  if (process.env.LATCH_WEB_PEER_BIN) return process.env.LATCH_WEB_PEER_BIN;
  const cargo = process.env.CARGO ?? "cargo";
  const built = spawnSync(
    cargo,
    ["build", "--locked", "--quiet", "-p", "latch-crypto-web", "--example", "peer", "--message-format=json"],
    { cwd: repo, encoding: "utf8", maxBuffer: 1 << 28 },
  );
  if (built.error || built.status !== 0) {
    throw new Error(`building the peer program failed: ${built.error?.message ?? built.stderr}`);
  }
  for (const line of built.stdout.split("\n")) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line) as { reason?: string; target?: { name?: string }; executable?: string | null };
    if (message.reason === "compiler-artifact" && message.target?.name === "peer" && message.executable) {
      return message.executable;
    }
  }
  throw new Error("cargo did not name the peer program it built");
}

/** JSON cannot hold bytes or 64-bit values: they travel as marked objects. */
export function encode(value: unknown): unknown {
  if (value === undefined) return null;
  if (typeof value === "bigint") return { $u64: value.toString() };
  if (value instanceof Uint8Array) return { $bytes: Buffer.from(value).toString("hex") };
  if (Array.isArray(value)) return value.map(encode);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, encode(inner)]));
  }
  return value;
}

/** The other direction: what the module would have returned. */
export function decode(value: unknown): unknown {
  if (value === null) return undefined;
  if (Array.isArray(value)) return value.map(decode);
  if (typeof value === "object") {
    const object = value as Record<string, unknown>;
    if (typeof object.$bytes === "string") return Uint8Array.from(Buffer.from(object.$bytes, "hex"));
    if (typeof object.$u64 === "string") return BigInt(object.$u64);
    return Object.fromEntries(Object.entries(object).map(([key, inner]) => [key, decode(inner)]));
  }
  return value;
}

/** What a native call gave: the value, or the error's code and text. */
export type Native = { ok: unknown } | { error: string; message: string };

export class Peer {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];
  private exited = false;

  constructor() {
    this.child = spawn(peerProgram(), [], { stdio: ["pipe", "pipe", "pipe"] });
    this.child.stderr.on("data", (chunk: Buffer) => process.stderr.write(chunk));
    this.child.on("exit", () => {
      this.exited = true;
      for (const resolve of this.waiting.splice(0)) resolve('{"error":"the peer program ended"}');
    });
    readline.createInterface({ input: this.child.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  /** One request, one answer. */
  async request(message: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.exited) throw new Error("the peer program ended");
    const answer = new Promise<string>((resolve) => this.waiting.push(resolve));
    this.child.stdin.write(`${JSON.stringify(message)}\n`);
    return JSON.parse(await answer) as Record<string, unknown>;
  }

  /** An operation that must succeed. */
  async ok(message: Record<string, unknown>): Promise<Record<string, unknown>> {
    const answer = await this.request(message);
    if (!("ok" in answer)) throw new Error(`${String(message.op)}: ${JSON.stringify(answer)}`);
    return answer.ok as Record<string, unknown>;
  }

  /**
   * Calls a function of the native bindings. `nowUnixMs` is the time for
   * the three functions that read the clock.
   */
  async call(name: string, args: unknown[], nowUnixMs?: bigint): Promise<Native> {
    const answer = await this.request({ op: "call", function: name, args: args.map(encode), nowUnixMs: encode(nowUnixMs) });
    if ("ok" in answer) return { ok: decode(answer.ok) };
    return { error: String(answer.error), message: String(answer.message) };
  }

  /** Stops the program, and with it the relay and the daemon. */
  async stop(): Promise<void> {
    if (this.exited) return;
    const gone = new Promise<void>((resolve) => this.child.once("exit", () => resolve()));
    this.child.stdin.end('{"op":"stop"}\n');
    await gone;
  }
}

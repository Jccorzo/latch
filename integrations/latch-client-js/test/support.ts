import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Skip reason for tests that need a Unix socket. */
export const NO_UNIX_SOCKET = process.platform === "win32" ? "the local socket is not supported on Windows" : false;

export type Request = { id: string; op: string; [key: string]: any };
/** Returns the reply without its id, or undefined for no reply. */
export type Handler = (request: Request) => object | undefined | Promise<object | undefined>;

/** A daemon on a real Unix socket that answers what the test tells it to. */
export class FakeDaemon {
  readonly home = mkdtempSync(join(tmpdir(), "latch-"));
  readonly socket = join(this.home, "latchd.sock");
  /** Everything received except `hello`. */
  readonly requests: Request[] = [];
  /** Connections closed while a request on them had no answer. */
  withdrawn = 0;
  /** The gate answer. Tests replace it. */
  onGate: Handler = () => FakeDaemon.outcome("allow", "policy");
  onHello: Handler = (request) => ({
    result: "hello",
    daemon_version: "9.9.9",
    local_protocol_version: request.local_protocol_version,
  });
  #server: Server | undefined;
  readonly #connections = new Set<Socket>();

  static outcome(verdict: string, decided_by: string, extra: object = {}): object {
    return { result: "gate", outcome: { verdict, decided_by, ...extra } };
  }

  static async start(): Promise<FakeDaemon> {
    const daemon = new FakeDaemon();
    daemon.#server = createServer((socket) => daemon.#serve(socket));
    await new Promise<void>((resolve) => daemon.#server!.listen(daemon.socket, resolve));
    return daemon;
  }

  /** Requests of one kind. */
  of(op: string): Request[] {
    return this.requests.filter((request) => request.op === op);
  }

  async stop(): Promise<void> {
    for (const socket of this.#connections) socket.destroy();
    await new Promise((resolve) => this.#server!.close(resolve));
    rmSync(this.home, { recursive: true, force: true });
  }

  #serve(socket: Socket): void {
    this.#connections.add(socket);
    let open = 0;
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("error", () => {});
    socket.on("close", () => {
      this.#connections.delete(socket);
      if (open > 0) this.withdrawn += 1;
    });
    socket.on("data", async (chunk) => {
      buffer += chunk;
      const lines = buffer.split("\n");
      buffer = lines.pop() as string;
      for (const line of lines) {
        const request = JSON.parse(line) as Request;
        if (request.op !== "hello") this.requests.push(request);
        const handler =
          request.op === "hello" ? this.onHello : request.op === "gate" ? this.onGate : () => ({ result: "ok" });
        open += 1;
        void Promise.resolve(handler(request)).then((reply) => {
          if (reply === undefined || socket.destroyed) return;
          open -= 1;
          socket.write(`${JSON.stringify({ id: request.id, ...reply })}\n`);
        });
      }
    });
  }
}

/** Waits until `condition` holds, for at most two seconds. */
export async function until(condition: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 2000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/**
 * The built `latchd`: `$LATCHD_BIN`, or the debug build in cargo's target
 * directory, which cargo is asked for. Undefined when there is none.
 */
export function findLatchd(): string | undefined {
  if (process.env.LATCHD_BIN) return process.env.LATCHD_BIN;
  try {
    const text = execFileSync("cargo", ["metadata", "--no-deps", "--format-version", "1"], {
      cwd: join(import.meta.dirname, "..", "..", ".."),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 64 * 1024 * 1024,
    });
    const binary = join(JSON.parse(text).target_directory, "debug", "latchd");
    return existsSync(binary) ? binary : undefined;
  } catch {
    return undefined;
  }
}

/** Skip reason for tests with the real daemon. With `LATCH_REQUIRE_DAEMON=1` they never skip. */
export function noLatchd(): string | false {
  if (NO_UNIX_SOCKET) return NO_UNIX_SOCKET;
  if (findLatchd() || process.env.LATCH_REQUIRE_DAEMON === "1") return false;
  return "latchd is not built: run `cargo build -p latch-daemon` first, or set LATCHD_BIN";
}

/** Starts the real daemon in a home directory of its own and waits for its socket. */
export async function startLatchd(): Promise<{ home: string; socket: string; stop(): Promise<void> }> {
  const binary = findLatchd();
  if (!binary) throw new Error("latchd is not built");
  const home = mkdtempSync(join(tmpdir(), "latch-"));
  const socket = join(home, "latchd.sock");
  const child = spawn(binary, ["--home", home, "--foreground"], { stdio: "ignore", env: { ...process.env, LATCH_HOME: home } });
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const stop = async () => {
    if (child.exitCode === null) child.kill("SIGTERM");
    await exited;
    rmSync(home, { recursive: true, force: true });
  };
  for (let i = 0; i < 1000 && child.exitCode === null; i++) {
    const up = await new Promise<boolean>((resolve) => {
      const probe = createConnection({ path: socket });
      probe.once("connect", () => (probe.destroy(), resolve(true)));
      probe.once("error", () => resolve(false));
    });
    if (up) return { home, socket, stop };
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  await stop();
  throw new Error("latchd did not open its socket");
}

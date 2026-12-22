import { existsSync, statSync } from "node:fs";
import { connect as openSocket, type Socket } from "node:net";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";

import { POLL_EVERY_MS } from "./interim.js";
import {
  type Agent,
  type ApprovalRequest,
  type Decision,
  type LatchOptions,
  LatchUnavailable,
  type Notice,
  type Status,
} from "./types.js";
import * as wire from "./wire.js";

const DEFAULT_CALL_MS = 3000;
const DEFAULT_WAIT_MS = 15 * 60 * 1000;
const MAX_WAIT_MS = 7 * 24 * 60 * 60 * 1000;

function limited(value: number | undefined, fallback: number): number {
  return value === undefined || Number.isNaN(value) ? fallback : Math.min(Math.max(value, 0), MAX_WAIT_MS);
}

function defaultHome(): string {
  const { LATCH_HOME, HOME, USERPROFILE } = process.env;
  return LATCH_HOME ?? join(HOME ?? USERPROFILE ?? homedir(), ".latch");
}

/** Whether anything suggests that Latch is installed. */
function installed(home: string): boolean {
  if (statSync(home, { throwIfNoEntry: false })?.isDirectory()) return true;
  const dirs = (process.env.PATH ?? "").split(delimiter).filter((dir) => dir !== "");
  return dirs.some((dir) => ["latch", "latchd"].some((name) => existsSync(join(dir, name))));
}

function explain(error: unknown, home: string): LatchUnavailable {
  if (error instanceof LatchUnavailable) return error;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  if (code === "ENOENT" || code === "ECONNREFUSED") {
    return installed(home)
      ? new LatchUnavailable("not_running", "the Latch daemon is not running")
      : new LatchUnavailable("not_installed", "Latch does not seem to be installed");
  }
  return new LatchUnavailable("failed", `Latch cannot be used: ${String(error)}`);
}

/**
 * One connection to the daemon. Whatever ends it (an error, the daemon, or
 * `close`) makes the request in progress reject.
 */
class Connection {
  private readonly socket: Socket;
  private chunks: Buffer[] = [];
  private length = 0;
  private nextId = 1;
  private ended: Error | undefined;
  private waiting: { id: string; resolve: (answer: Record<string, unknown>) => void; reject: (e: Error) => void } | undefined;
  daemonVersion = "";

  constructor(path: string) {
    this.socket = openSocket(path);
    this.socket.on("data", (chunk: Buffer) => this.received(chunk));
    this.socket.on("error", (error) => this.close(error));
    this.socket.on("close", () => this.close(new LatchUnavailable("failed", "the connection to the daemon ended")));
  }

  /** Ends the connection. The first reason given is the one reported. */
  close(why: Error): void {
    this.ended ??= why;
    this.socket.destroy();
    const { waiting } = this;
    this.waiting = undefined;
    waiting?.reject(this.ended);
  }

  /** Sends one request and waits for its answer. One at a time. */
  call(fields: wire.Fields): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      if (this.ended) return reject(this.ended);
      const id = String(this.nextId++);
      const line = wire.encode(id, fields);
      this.waiting = { id, resolve, reject };
      this.socket.write(line);
    });
  }

  async greet(who: wire.Identity): Promise<void> {
    let why = "";
    for (const version of wire.VERSIONS) {
      const greeting = wire.readGreeting(await this.call(wire.hello(who, version)));
      if ("daemonVersion" in greeting) {
        this.daemonVersion = greeting.daemonVersion;
        return;
      }
      why = greeting.refused;
    }
    throw new LatchUnavailable("incompatible", `the Latch daemon speaks a different protocol version: ${why}`);
  }

  private received(chunk: Buffer): void {
    let rest = chunk;
    for (let end = rest.indexOf(10); end >= 0; end = rest.indexOf(10)) {
      this.chunks.push(rest.subarray(0, end));
      rest = rest.subarray(end + 1);
      const line = Buffer.concat(this.chunks).toString("utf8");
      this.chunks = [];
      this.length = 0;
      const { waiting } = this;
      if (!waiting) continue;
      try {
        const answer = wire.answerTo(waiting.id, line);
        if (answer) {
          this.waiting = undefined;
          waiting.resolve(answer);
        }
      } catch (error) {
        this.close(error as Error);
        return;
      }
    }
    this.chunks.push(rest);
    this.length += rest.length;
    if (this.length > wire.MAX_LINE) {
      this.close(new LatchUnavailable("failed", "the daemon's answer is too long"));
    }
  }
}

const CANCELLED = new Error("cancelled");

function timedOut(): LatchUnavailable {
  return new LatchUnavailable("not_responding", "the Latch daemon did not answer in time");
}

/**
 * The way to the Latch daemon on this machine.
 *
 * Every call opens a connection of its own, so there is nothing to connect
 * again when the daemon restarts: the next call finds the new one.
 */
export class Latch {
  private readonly who: wire.Identity;
  private readonly home: string;
  private readonly callMs: number;

  /** Prepares to talk to the daemon, without talking to it yet. */
  constructor(options: LatchOptions) {
    this.who = { name: options.name, version: options.version };
    this.home = options.home ?? defaultHome();
    this.callMs = limited(options.callTimeoutMs, DEFAULT_CALL_MS);
  }

  /**
   * Checks that the daemon runs and speaks a version this package knows.
   * Resolves to the daemon's version.
   */
  check(): Promise<string> {
    return this.call(async (connection) => connection.daemonVersion);
  }

  /** Asks for the daemon's state. */
  status(): Promise<Status> {
    return this.call(async (connection) => wire.readStatus(await connection.call(wire.status)));
  }

  /**
   * Tells the user something that needs no decision.
   *
   * Success means that the daemon took the notice, not that a phone got it:
   * the daemon drops notices while the user is at the workstation or no
   * phone can be reached, and does not say so.
   */
  notify(agent: Agent, notice: Notice): Promise<void> {
    return this.call(async (connection) =>
      wire.readOk(await connection.call(wire.notify(this.who, agent, notice))),
    );
  }

  /**
   * Waits until the state differs from `previous`. Resolves to `undefined`
   * when nothing changed within `timeoutMs` (default: 60000) or `signal`
   * was aborted. A daemon that stops makes it reject.
   *
   * Today this asks once a second; see "Proposed additions" in
   * docs/embed.md. A change that is undone within a second is missed.
   */
  async waitForChange(
    previous: Status,
    options: { timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<Status | undefined> {
    const until = Date.now() + limited(options.timeoutMs, 60_000);
    const before = JSON.stringify(previous);
    while (!options.signal?.aborted) {
      const status = await this.status();
      if (JSON.stringify(status) !== before) return status;
      const left = until - Date.now();
      if (left <= 0) return undefined;
      await pause(Math.min(left, POLL_EVERY_MS), options.signal);
    }
    return undefined;
  }

  /**
   * Asks for a decision on an action. Never rejects: whatever is wrong, the
   * verdict is `no_opinion` and `source` says why.
   *
   * Abort `signal` when the user answers in your own prompt: the phone then
   * stops asking, and the promise resolves with the source `cancelled`. When
   * the phone's answer had arrived first, the promise resolves with that
   * answer instead, so look at the result before you act on your own prompt.
   */
  async requestApproval(request: ApprovalRequest, options: { signal?: AbortSignal } = {}): Promise<Decision> {
    const { signal } = options;
    if (signal?.aborted) return { verdict: "no_opinion", source: "cancelled" };
    const waitMs = limited(request.waitMs, DEFAULT_WAIT_MS);
    const deadline = performance.now() + waitMs;
    let connection: Connection | undefined;
    let timer: NodeJS.Timeout | undefined;
    const cancel = (): void => connection?.close(CANCELLED);
    let asked = false;
    try {
      connection = this.open();
      signal?.addEventListener("abort", cancel, { once: true });
      const timeOut = (): void => connection?.close(timedOut());
      timer = setTimeout(timeOut, Math.min(waitMs, this.callMs));
      await connection.greet(this.who);
      clearTimeout(timer);
      const left = Math.max(0, deadline - performance.now());
      timer = setTimeout(timeOut, left);
      asked = true;
      const answer = await connection.call(wire.gate(this.who, request, left));
      return wire.readDecision(answer, request.acceptEditedArgs === true && request.args != null);
    } catch (error) {
      if (error === CANCELLED) return { verdict: "no_opinion", source: "cancelled" };
      const why = explain(error, this.home);
      if (asked && why.reason === "not_responding") return { verdict: "no_opinion", source: "timeout" };
      return { verdict: "no_opinion", source: "unavailable", error: why };
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
      connection?.close(CANCELLED);
    }
  }

  private open(): Connection {
    if (process.platform === "win32") {
      throw new LatchUnavailable("not_supported", "Latch cannot be reached on this operating system yet");
    }
    return new Connection(join(this.home, "latchd.sock"));
  }

  private async call<T>(work: (connection: Connection) => Promise<T>): Promise<T> {
    let connection: Connection | undefined;
    const timer = setTimeout(() => connection?.close(timedOut()), this.callMs);
    try {
      connection = this.open();
      await connection.greet(this.who);
      return await work(connection);
    } catch (error) {
      throw explain(error, this.home);
    } finally {
      clearTimeout(timer);
      connection?.close(CANCELLED);
    }
  }
}

function pause(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve) => {
    const done = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/** Creates a `Latch` and checks that the daemon can be used. */
export async function connect(options: LatchOptions): Promise<Latch> {
  const latch = new Latch(options);
  await latch.check();
  return latch;
}

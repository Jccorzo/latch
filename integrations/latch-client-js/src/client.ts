import { createConnection, type Socket } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  type AgentInfo,
  decodeReply,
  encodeRequest,
  type GateOutcome,
  type GateRequest,
  type Notice,
  type Operation,
  readOutcome,
  type Reply,
  SUPPORTED_PROTOCOL_VERSIONS,
} from "./protocol.ts";

/** Why a request got no usable answer. */
export type LatchErrorKind =
  /** No daemon listens on the socket. */
  | "unreachable"
  /** The deadline passed. */
  | "timeout"
  /** The connection broke. */
  | "closed"
  /** The daemon speaks no protocol version this client knows. */
  | "unsupported_version"
  /** The daemon answered with an error. `code` says which. */
  | "refused"
  /** The daemon's answer could not be understood. */
  | "protocol"
  /** The caller gave up. */
  | "aborted"
  /** The local socket does not exist on this system. */
  | "unsupported_platform";

/** The one error type this package throws. */
export class LatchError extends Error {
  readonly kind: LatchErrorKind;
  /** The daemon's error code, when `kind` is `refused` or `unsupported_version`. */
  readonly code: string | undefined;

  constructor(kind: LatchErrorKind, message: string, code?: string) {
    super(message);
    this.name = "LatchError";
    this.kind = kind;
    this.code = code;
  }
}

/** The Latch home directory: `$LATCH_HOME`, or `.latch` in the user's home. */
export function latchHome(env: NodeJS.ProcessEnv = process.env): string {
  return env.LATCH_HOME || join(homedir(), ".latch");
}

/** The daemon's socket in the given home directory. */
export function socketPath(home: string = latchHome()): string {
  return join(home, "latchd.sock");
}

/** Limits for one request. */
export interface RequestOptions {
  timeoutMs: number;
  /** Aborting rejects the request. It does not withdraw it; closing the connection does. */
  signal?: AbortSignal;
}

export interface ConnectOptions {
  /** Name and version of the caller, shown in the daemon's log. */
  client: string;
  /** Path of the socket. The default is the one in the Latch home directory. */
  socket?: string;
  /** Limit for connecting and the version check together. The default is 2000. */
  timeoutMs?: number;
  signal?: AbortSignal;
}

interface Waiting {
  resolve(reply: Reply): void;
  reject(error: LatchError): void;
}

/** A reply longer than this is not from a working daemon. */
const MAX_REPLY_CHARS = 32 * 1024 * 1024;

/**
 * One connection to the daemon.
 *
 * Several requests may be under way at the same time: replies are matched by
 * id, in whatever order they arrive. Closing the connection cancels the gate
 * requests that are still open on it, and the daemon then withdraws them from
 * the user's phones. To cancel one gate and keep the connection, give the
 * gate a key (`withdrawKey`, from `newWithdrawKey`) and call `withdraw` with
 * it, on this connection or on another one.
 */
export class LatchClient {
  /** The version of the daemon, as it reports it. */
  daemonVersion = "";
  /** The protocol version both sides agreed on. */
  protocolVersion = -1;

  readonly #socket: Socket;
  readonly #waiting = new Map<string, Waiting>();
  #nextId = 1;
  #buffer = "";
  #ended: LatchError | undefined;

  private constructor(socket: Socket) {
    this.#socket = socket;
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => this.#read(String(chunk)));
    socket.on("error", (error) => this.#end(new LatchError("closed", `the connection failed: ${error.message}`)));
    socket.on("close", () => this.#end(new LatchError("closed", "latchd closed the connection")));
  }

  /** Connects and agrees on a protocol version. */
  static async connect(options: ConnectOptions): Promise<LatchClient> {
    if (process.platform === "win32") {
      throw new LatchError("unsupported_platform", "the local socket is not supported on Windows yet");
    }
    const deadline = Date.now() + (options.timeoutMs ?? 2000);
    const socket = await openSocket(options.socket ?? socketPath(), deadline - Date.now(), options.signal);
    const client = new LatchClient(socket);
    try {
      await client.#hello(options.client, deadline, options.signal);
      return client;
    } catch (error) {
      client.close();
      throw error;
    }
  }

  async #hello(name: string, deadline: number, signal: AbortSignal | undefined): Promise<void> {
    let refusal: LatchError | undefined;
    for (const version of SUPPORTED_PROTOCOL_VERSIONS) {
      const operation: Operation = { op: "hello", client: name, local_protocol_version: version };
      let reply: Reply;
      try {
        reply = await this.#request(operation, { timeoutMs: deadline - Date.now(), signal });
      } catch (error) {
        if (error instanceof LatchError && error.kind === "unsupported_version") {
          refusal = error;
          continue;
        }
        throw error;
      }
      if (reply.result !== "hello" || typeof reply.local_protocol_version !== "number") {
        throw new LatchError("protocol", "latchd did not answer `hello` as expected");
      }
      if (reply.local_protocol_version !== version) {
        refusal = new LatchError(
          "unsupported_version",
          `latchd speaks local protocol version ${reply.local_protocol_version}, which this plugin does not know`,
        );
        continue;
      }
      this.daemonVersion = typeof reply.daemon_version === "string" ? reply.daemon_version : "";
      this.protocolVersion = version;
      return;
    }
    throw refusal ?? new LatchError("unsupported_version", "no protocol version in common with latchd");
  }

  /**
   * Asks for a decision. The daemon is told to answer a little before
   * `timeoutMs`, so that its answer still arrives in time.
   */
  async gate(request: GateRequest, options: RequestOptions & { withdrawKey?: string }): Promise<GateOutcome> {
    const margin = Math.min(2000, options.timeoutMs / 4);
    const max_wait_ms = Math.max(1, Math.floor(options.timeoutMs - margin));
    const { agent, action, capabilities } = request;
    const key = options.withdrawKey === undefined ? {} : { withdraw_key: options.withdrawKey };
    const reply = await this.#request({ op: "gate", agent, action, capabilities, max_wait_ms, ...key }, options);
    const outcome = readOutcome(reply);
    if (!outcome) throw new LatchError("protocol", "latchd sent a decision this plugin does not understand");
    return outcome;
  }

  /**
   * Takes back the gate request that was sent with `withdrawKey`, on any
   * connection: the phones stop showing it, and the gate is answered `ask`
   * with `decided_by: "withdrawn"`. False when no such request is waiting.
   *
   * Only the caller that raised a request can take it back. The daemon
   * refuses a withdrawal by event identifier from another connection.
   */
  async withdraw(withdrawKey: string, options: RequestOptions): Promise<boolean> {
    let reply: Reply;
    try {
      reply = await this.#request({ op: "withdraw", withdraw_key: withdrawKey }, options);
    } catch (error) {
      if (error instanceof LatchError && error.kind === "refused" && error.code === "not_found") return false;
      throw error;
    }
    if (reply.result !== "ok") throw new LatchError("protocol", `unexpected answer \`${reply.result}\` to a withdrawal`);
    return true;
  }

  /** Reports something. The daemon also answers `ok` when it drops the notice. */
  async notify(agent: AgentInfo, notice: Notice, options: RequestOptions): Promise<void> {
    const reply = await this.#request({ op: "notify", agent, notice }, options);
    if (reply.result !== "ok") throw new LatchError("protocol", `unexpected answer \`${reply.result}\` to a notice`);
  }

  /** Closes the connection and withdraws every gate request still open on it. */
  close(): void {
    this.#end(new LatchError("closed", "the connection was closed"));
  }

  #request(operation: Operation, { timeoutMs, signal }: RequestOptions): Promise<Reply> {
    return new Promise((resolve, reject) => {
      if (this.#ended) return reject(this.#ended);
      if (signal?.aborted) return reject(new LatchError("aborted", "the request was cancelled"));
      if (timeoutMs <= 0) return reject(new LatchError("timeout", "no time was left for the request"));
      const id = String(this.#nextId++);
      const line = encodeRequest(id, operation);
      const settle = () => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        this.#waiting.delete(id);
      };
      const fail = (error: LatchError) => {
        settle();
        reject(error);
      };
      const onAbort = () => fail(new LatchError("aborted", "the request was cancelled"));
      const timer = setTimeout(() => fail(new LatchError("timeout", "latchd did not answer in time")), timeoutMs);
      signal?.addEventListener("abort", onAbort, { once: true });
      this.#waiting.set(id, {
        resolve: (reply) => {
          if (reply.result !== "error") {
            settle();
            return resolve(reply);
          }
          const code = typeof reply.code === "string" ? reply.code : "unknown";
          const kind = code === "unsupported_version" ? "unsupported_version" : "refused";
          fail(new LatchError(kind, `latchd refused: ${String(reply.message ?? code)}`, code));
        },
        reject: fail,
      });
      this.#socket.write(line);
    });
  }

  #read(chunk: string): void {
    let from = 0;
    for (let end = chunk.indexOf("\n"); end !== -1; end = chunk.indexOf("\n", from)) {
      const line = this.#buffer + chunk.slice(from, end);
      this.#buffer = "";
      from = end + 1;
      if (line.trim() === "") continue;
      const reply = decodeReply(line);
      if (!reply) return this.#end(new LatchError("protocol", "latchd sent a line that is not a reply"));
      // A reply to a request that was given up has nobody waiting for it.
      this.#waiting.get(reply.id)?.resolve(reply);
    }
    this.#buffer += chunk.slice(from);
    if (this.#buffer.length > MAX_REPLY_CHARS) this.#end(new LatchError("protocol", "latchd sent an oversized reply"));
  }

  #end(error: LatchError): void {
    if (this.#ended) return;
    this.#ended = error;
    this.#buffer = "";
    this.#socket.destroy();
    for (const waiting of [...this.#waiting.values()]) waiting.reject(error);
  }
}

function openSocket(path: string, timeoutMs: number, signal: AbortSignal | undefined): Promise<Socket> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new LatchError("aborted", "the request was cancelled"));
    const socket = createConnection({ path });
    const settle = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.removeListener("connect", onConnect);
      socket.removeListener("error", onError);
    };
    const fail = (error: LatchError) => {
      settle();
      // A late error of a socket nobody uses any more must not be thrown.
      socket.on("error", () => {});
      socket.destroy();
      reject(error);
    };
    const onConnect = () => {
      settle();
      resolve(socket);
    };
    const onError = (error: Error) => fail(new LatchError("unreachable", `latchd is not reachable: ${error.message}`));
    const onAbort = () => fail(new LatchError("aborted", "the request was cancelled"));
    const timer = setTimeout(() => fail(new LatchError("timeout", "connecting to latchd took too long")), timeoutMs);
    socket.once("connect", onConnect);
    socket.once("error", onError);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** What {@link gateOrFallThrough} returns. */
export type GateResult =
  | { opinion: true; outcome: GateOutcome }
  /** Latch has nothing to say: do what the harness would do without Latch. */
  | { opinion: false; error: LatchError };

export interface OneShotOptions {
  /** Name and version of the caller, shown in the daemon's log. */
  client: string;
  socket?: string;
  /** Limit for everything together: connecting, the version check and the answer. */
  timeoutMs: number;
  /** Aborting closes the connection, which withdraws the request. */
  signal?: AbortSignal;
}

/** Limit for connecting and the version check, when the total limit is longer. */
const CONNECT_LIMIT_MS = 2000;

/** Runs one request on a connection of its own, within one deadline. */
async function oneShot<T>(options: OneShotOptions, run: (client: LatchClient, leftMs: number) => Promise<T>): Promise<T> {
  const deadline = Date.now() + options.timeoutMs;
  const { client: name, socket, signal } = options;
  const connectLimit = Math.min(CONNECT_LIMIT_MS, options.timeoutMs);
  const client = await LatchClient.connect({ client: name, socket, signal, timeoutMs: connectLimit });
  try {
    return await run(client, deadline - Date.now());
  } finally {
    client.close();
  }
}

function asLatchError(error: unknown): LatchError {
  if (error instanceof LatchError) return error;
  return new LatchError("protocol", error instanceof Error ? error.message : String(error));
}

/**
 * Asks for a decision and never throws. Any failure, and a daemon that does
 * not answer before `timeoutMs`, gives "no opinion".
 */
export async function gateOrFallThrough(request: GateRequest, options: OneShotOptions): Promise<GateResult> {
  try {
    const outcome = await oneShot(options, (client, timeoutMs) =>
      client.gate(request, { timeoutMs, signal: options.signal }),
    );
    return { opinion: true, outcome };
  } catch (error) {
    return { opinion: false, error: asLatchError(error) };
  }
}

/** Sends a notice and never throws. Returns the error when it was not delivered. */
export async function notifyOrIgnore(
  agent: AgentInfo,
  notice: Notice,
  options: OneShotOptions,
): Promise<LatchError | undefined> {
  try {
    await oneShot(options, (client, timeoutMs) => client.notify(agent, notice, { timeoutMs, signal: options.signal }));
    return undefined;
  } catch (error) {
    return asLatchError(error);
  }
}

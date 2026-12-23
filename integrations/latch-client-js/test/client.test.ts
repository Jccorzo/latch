import assert from "node:assert/strict";
import { createServer } from "node:net";
import { join } from "node:path";
import { afterEach, beforeEach, describe, test } from "node:test";
import { gateOrFallThrough, LatchClient, LatchError, newWithdrawKey, notifyOrIgnore } from "../dist/index.js";
import { FakeDaemon, NO_UNIX_SOCKET, until } from "./support.ts";

const agent = { adapter: "A1", harness: "test", session_id: "s", bypass_mode: false } as const;
const capabilities = { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false };
const request = (tool = "bash") => ({ agent, action: { tool, command: "ls", args: { command: "ls" } }, capabilities });

describe("client", { skip: NO_UNIX_SOCKET }, () => {
  let daemon: FakeDaemon;
  beforeEach(async () => void (daemon = await FakeDaemon.start()));
  afterEach(() => daemon.stop());

  const connect = () => LatchClient.connect({ client: "test/1", socket: daemon.socket });
  const ask = (timeoutMs = 1000, signal?: AbortSignal) =>
    gateOrFallThrough(request(), { client: "test/1", socket: daemon.socket, timeoutMs, ...(signal && { signal }) });
  /** Checks for "no opinion" of the given kind. */
  const none = async (kind: string, timeoutMs = 1000) => {
    const started = performance.now();
    const result = await ask(timeoutMs);
    assert.equal(result.opinion, false);
    assert.equal(result.opinion === false && result.error.kind, kind);
    return performance.now() - started;
  };

  test("agrees on a version and sends requests in the documented form", async () => {
    const client = await connect();
    assert.equal(client.protocolVersion, 1);
    assert.equal(client.daemonVersion, "9.9.9");
    const outcome = await client.gate(request(), { timeoutMs: 10_000 });
    assert.deepEqual(outcome, { verdict: "allow", decided_by: "policy" });
    await client.notify(agent, { kind: "attention", message: "hello" }, { timeoutMs: 1000 });
    client.close();
    assert.deepEqual(daemon.requests, [
      { id: "2", op: "gate", ...request(), max_wait_ms: 8000 },
      { id: "3", op: "notify", agent, notice: { kind: "attention", message: "hello" } },
    ]);
  });

  test("matches replies by id when they arrive out of order", async () => {
    const answers = new Map<string, (reply: object) => void>();
    daemon.onGate = (r) => new Promise((resolve) => answers.set(r.action.tool, resolve));
    const client = await connect();
    const first = client.gate(request("first"), { timeoutMs: 1000 });
    const second = client.gate(request("second"), { timeoutMs: 1000 });
    await until(() => answers.size === 2, "both requests");
    answers.get("second")!(FakeDaemon.outcome("deny", "phone", { reason: "second" }));
    answers.get("first")!(FakeDaemon.outcome("allow", "phone"));
    assert.equal((await first).verdict, "allow");
    assert.equal((await second).reason, "second");
    client.close();
  });

  test("a late reply to a request that was given up is ignored", async () => {
    let answer: (reply: object) => void = () => {};
    daemon.onGate = () => new Promise((resolve) => (answer = resolve));
    const client = await connect();
    await assert.rejects(client.gate(request(), { timeoutMs: 30 }), { kind: "timeout" });
    answer(FakeDaemon.outcome("allow", "phone"));
    daemon.onGate = () => FakeDaemon.outcome("deny", "phone");
    assert.equal((await client.gate(request(), { timeoutMs: 1000 })).verdict, "deny");
    client.close();
  });

  test("returns every verdict with its fields", async () => {
    daemon.onGate = () => FakeDaemon.outcome("allow", "phone", { edited_args: { command: "ls -l" }, event_id: "e1" });
    assert.deepEqual(await ask(), {
      opinion: true,
      outcome: { verdict: "allow", decided_by: "phone", edited_args: { command: "ls -l" }, event_id: "e1" },
    });
    daemon.onGate = () => FakeDaemon.outcome("ask", "offline");
    assert.deepEqual(await ask(), { opinion: true, outcome: { verdict: "ask", decided_by: "offline" } });
    // A word that only a newer daemon knows is passed on.
    daemon.onGate = () => FakeDaemon.outcome("ask", "carrier_pigeon", { stop_run: true });
    assert.deepEqual(await ask(), { opinion: true, outcome: { verdict: "ask", decided_by: "carrier_pigeon" } });
    daemon.onGate = () => FakeDaemon.outcome("deny", "phone", { stop_run: true });
    assert.deepEqual(await ask(), { opinion: true, outcome: { verdict: "deny", decided_by: "phone", stop_run: true } });
  });

  test("no daemon: no opinion, at once", async () => {
    const started = performance.now();
    const result = await gateOrFallThrough(request(), {
      client: "test/1",
      socket: join(daemon.home, "absent.sock"),
      timeoutMs: 5000,
    });
    assert.equal(result.opinion === false && result.error.kind, "unreachable");
    assert.ok(performance.now() - started < 1000);
  });

  test("a daemon that never answers a gate: no opinion at the deadline", async () => {
    daemon.onGate = () => undefined;
    const took = await none("timeout", 200);
    assert.ok(took >= 190 && took < 1000, `took ${took} ms`);
  });

  test("a daemon that never answers `hello`: no opinion at the deadline", async () => {
    daemon.onHello = () => undefined;
    const took = await none("timeout", 200);
    assert.ok(took >= 190 && took < 1000, `took ${took} ms`);
  });

  test("a newer daemon that refuses the version: no opinion", async () => {
    daemon.onHello = () => ({
      result: "error",
      code: "unsupported_version",
      message: "this daemon speaks local protocol version 7",
    });
    await none("unsupported_version");
    assert.equal(daemon.requests.length, 0);
  });

  test("a daemon that answers `hello` with another version: no opinion", async () => {
    daemon.onHello = () => ({ result: "hello", daemon_version: "2.0.0", local_protocol_version: 2 });
    await none("unsupported_version");
    assert.equal(daemon.requests.length, 0);
  });

  test("errors, unknown verdicts and unexpected results: no opinion", async () => {
    daemon.onGate = () => ({ result: "error", code: "bad_request", message: "no" });
    await none("refused");
    daemon.onGate = () => FakeDaemon.outcome("maybe", "policy");
    await none("protocol");
    daemon.onGate = () => ({ result: "ok" });
    await none("protocol");
  });

  test("a request that cannot be written as JSON: no opinion", async () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    const result = await gateOrFallThrough(
      { ...request(), action: { tool: "bash", args: circular } },
      { client: "test/1", socket: daemon.socket, timeoutMs: 1000 },
    );
    assert.equal(result.opinion, false);
  });

  test("a peer that is not a daemon: no opinion", async () => {
    const path = join(daemon.home, "other.sock");
    const server = createServer((socket) => socket.resume().end("HTTP/1.1 400 Bad Request\r\n\r\n").on("error", () => {}));
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const result = await gateOrFallThrough(request(), { client: "test/1", socket: path, timeoutMs: 1000 });
    assert.equal(result.opinion === false && result.error.kind, "protocol");
    await new Promise((resolve) => server.close(resolve));
  });

  test("a connection that breaks while waiting: no opinion, at once", async () => {
    daemon.onGate = () => undefined;
    const client = await connect();
    const waiting = assert.rejects(client.gate(request(), { timeoutMs: 5000 }), { kind: "closed" });
    await until(() => daemon.requests.length === 1, "the request");
    client.close();
    await waiting;
    await until(() => daemon.withdrawn === 1, "the withdrawal");
    await assert.rejects(client.gate(request(), { timeoutMs: 5000 }), LatchError);
  });

  test("aborting closes the connection, which withdraws the request", async () => {
    daemon.onGate = () => undefined;
    const controller = new AbortController();
    const waiting = ask(5000, controller.signal);
    await until(() => daemon.requests.length === 1, "the request");
    controller.abort();
    const result = await waiting;
    assert.equal(result.opinion === false && result.error.kind, "aborted");
    await until(() => daemon.withdrawn === 1, "the withdrawal");
    const again = await ask(5000, controller.signal);
    assert.equal(again.opinion === false && again.error.kind, "aborted");
  });

  test("a gate with a key is withdrawn by that key, and the connection stays open", async () => {
    const key = newWithdrawKey();
    assert.match(key, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(key, newWithdrawKey());
    // As the real daemon does: the gate is held, and the withdrawal ends it.
    let end: (reply: object) => void = () => {};
    daemon.onGate = () => new Promise((resolve) => (end = resolve));
    const client = await connect();
    const waiting = client.gate(request(), { timeoutMs: 10_000, withdrawKey: key });
    await until(() => daemon.requests.length === 1, "the request");
    assert.equal(await client.withdraw(key, { timeoutMs: 1000 }), true);
    assert.deepEqual(daemon.requests, [
      { id: "2", op: "gate", ...request(), max_wait_ms: 8000, withdraw_key: key },
      { id: "3", op: "withdraw", withdraw_key: key },
    ]);
    end(FakeDaemon.outcome("ask", "withdrawn"));
    assert.deepEqual(await waiting, { verdict: "ask", decided_by: "withdrawn" });
    // The connection is still good for the next request.
    daemon.onGate = () => FakeDaemon.outcome("deny", "phone");
    assert.equal((await client.gate(request(), { timeoutMs: 1000 })).verdict, "deny");
    client.close();
  });

  test("replies split over packets and with multi-byte text are read whole", async () => {
    const reason = "né 🙂 ".repeat(100_000);
    daemon.onGate = () => FakeDaemon.outcome("deny", "phone", { reason });
    const result = await ask();
    assert.equal(result.opinion && result.outcome.reason, reason);
  });

  test("notices report failure without throwing", async () => {
    const notice = { kind: "attention", message: "x" } as const;
    assert.equal(await notifyOrIgnore(agent, notice, { client: "t", socket: daemon.socket, timeoutMs: 1000 }), undefined);
    const error = await notifyOrIgnore(agent, notice, { client: "t", socket: "/nonexistent/s", timeoutMs: 1000 });
    assert.equal(error?.kind, "unreachable");
  });
});

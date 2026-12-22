// What the package does when the daemon is healthy, missing, old, stuck or
// gone. The daemon here is a stand-in; real.test.mjs uses the real one.

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";

import { connect, Latch, LatchUnavailable } from "../dist/index.js";

const skip = process.platform === "win32" ? "there is no local transport on Windows yet" : false;

/**
 * Runs `work` with a daemon that gives each connection to `serve`, which
 * gets `read()` (the next request, or undefined when the caller has gone),
 * `answer(request, fields)` and the raw `socket`.
 */
async function withDaemon(serve, work) {
  const home = mkdtempSync(join(tmpdir(), "latch-embed-"));
  const connections = [];
  let failed;
  const server = createServer((socket) => {
    socket.on("error", () => {});
    const lines = createInterface({ input: socket })[Symbol.asyncIterator]();
    const caller = {
      socket,
      read: async () => {
        const { value } = await lines.next();
        return value === undefined ? undefined : JSON.parse(value);
      },
      answer: (request, fields) => socket.write(`${JSON.stringify({ id: request.id, ...fields })}\n`),
      greet: async () => {
        const hello = await caller.read();
        assert.equal(hello.op, "hello");
        assert.equal(hello.client, "example-ade/1.4.0");
        const local_protocol_version = hello.local_protocol_version;
        caller.answer(hello, { result: "hello", daemon_version: "9.9", local_protocol_version });
        return caller.read();
      },
    };
    connections.push(serve(caller).catch((error) => (failed ??= error)));
  });
  await new Promise((resolve) => server.listen(join(home, "latchd.sock"), resolve));
  try {
    await work(home);
    await Promise.all(connections);
    if (failed) throw failed;
  } finally {
    server.close();
    rmSync(home, { recursive: true, force: true });
  }
}

const latchAt = (home, more = {}) =>
  new Latch({ name: "example-ade", version: "1.4.0", home, callTimeoutMs: 300, ...more });
const request = { agent: { sessionId: "ses_1", label: "left pane" }, tool: "bash", command: "npm publish" };
const isUnavailable = (reason) => (error) => error instanceof LatchUnavailable && error.reason === reason;

test("a request is answered, in pieces and after other lines", { skip }, async () => {
  let gate;
  await withDaemon(
    async (caller) => {
      gate = await caller.greet();
      const yes = { verdict: "deny", decided_by: "phone", reason: "use é", event_id: "evt_1" };
      const line = Buffer.from(`{"id":"1","result":"ok"}\n${JSON.stringify({ id: gate.id, result: "gate", outcome: yes })}\n`);
      // Cut in the middle of the two bytes of "é".
      const cut = line.indexOf("é") + 1;
      caller.socket.write(line.subarray(0, cut));
      await new Promise((resolve) => setTimeout(resolve, 30));
      caller.socket.write(line.subarray(cut));
    },
    async (home) => {
      assert.deepEqual(await latchAt(home).requestApproval(request), {
        verdict: "deny",
        source: "phone",
        message: "use é",
        eventId: "evt_1",
      });
    },
  );
  assert.equal(gate.action.command, "npm publish");
  assert.equal(gate.agent.launched_by, "example-ade (left pane)");
});

test("aborting closes the connection, and the promise still resolves", { skip }, async () => {
  const controller = new AbortController();
  let gone = false;
  await withDaemon(
    async (caller) => {
      await caller.greet();
      controller.abort();
      gone = (await caller.read()) === undefined;
    },
    async (home) => {
      const decision = await latchAt(home).requestApproval(request, { signal: controller.signal });
      assert.deepEqual(decision, { verdict: "no_opinion", source: "cancelled" });
      // A signal that is aborted already asks nobody.
      const second = await latchAt(home).requestApproval(request, { signal: controller.signal });
      assert.equal(second.source, "cancelled");
    },
  );
  assert.ok(gone);
});

test("an abort after the answer changes nothing", { skip }, async () => {
  const controller = new AbortController();
  await withDaemon(
    async (caller) => {
      const gate = await caller.greet();
      caller.answer(gate, { result: "gate", outcome: { verdict: "allow", decided_by: "phone" } });
    },
    async (home) => {
      const pending = latchAt(home).requestApproval(request, { signal: controller.signal });
      const decision = await pending;
      controller.abort();
      assert.equal(decision.verdict, "allow");
      assert.equal((await pending).verdict, "allow");
    },
  );
});

test("a missing daemon is told apart from a missing installation", { skip }, async () => {
  const home = mkdtempSync(join(tmpdir(), "latch-embed-"));
  const path = process.env.PATH;
  try {
    await assert.rejects(latchAt(home).status(), isUnavailable("not_running"));
    process.env.PATH = join(home, "bin");
    const missing = join(home, "nothing");
    await assert.rejects(connect({ name: "a", version: "1", home: missing }), isUnavailable("not_installed"));
    const decision = await latchAt(missing).requestApproval(request);
    assert.equal(decision.verdict, "no_opinion");
    assert.equal(decision.source, "unavailable");
    assert.equal(decision.error.reason, "not_installed");
    mkdirSync(missing);
    await assert.rejects(latchAt(missing).check(), isUnavailable("not_running"));
  } finally {
    process.env.PATH = path;
    rmSync(home, { recursive: true, force: true });
  }
});

test("a daemon of another version is incompatible", { skip }, async () => {
  await withDaemon(
    async (caller) => {
      for (let hello = await caller.read(); hello; hello = await caller.read()) {
        assert.equal(hello.op, "hello");
        caller.answer(hello, { result: "error", code: "unsupported_version", message: "version 99" });
      }
    },
    async (home) => {
      await assert.rejects(latchAt(home).status(), isUnavailable("incompatible"));
      const decision = await latchAt(home).requestApproval(request);
      assert.equal(decision.error.reason, "incompatible");
    },
  );
});

test("a silent daemon holds nothing up", { skip }, async () => {
  const started = performance.now();
  await withDaemon(
    async (caller) => {
      while (await caller.read());
    },
    async (home) => {
      await assert.rejects(latchAt(home).status(), isUnavailable("not_responding"));
      // The wait for a person does not apply to a daemon that says no hello.
      const decision = await latchAt(home).requestApproval(request);
      assert.equal(decision.error.reason, "not_responding");
    },
  );
  await withDaemon(
    async (caller) => {
      const gate = await caller.greet();
      assert.ok(gate.max_wait_ms <= 150);
      assert.equal(await caller.read(), undefined);
    },
    async (home) => {
      const decision = await latchAt(home).requestApproval({ ...request, waitMs: 150 });
      assert.deepEqual(decision, { verdict: "no_opinion", source: "timeout" });
    },
  );
  assert.ok(performance.now() - started < 4000);
});

test("answers that make no sense are no opinion", { skip }, async () => {
  const lines = ["", "not json\n", '{"id":"2","result":"gate","outcome":{"verdict":"allow"', '{"id":"2","result":"ok"}\n'];
  for (const line of lines) {
    await withDaemon(
      async (caller) => {
        await caller.greet();
        caller.socket.end(line);
      },
      async (home) => {
        const decision = await latchAt(home).requestApproval({ ...request, waitMs: 2000 });
        assert.equal(decision.verdict, "no_opinion", line);
        assert.equal(decision.error?.reason, "failed", line);
      },
    );
  }
});

test("arguments that are not JSON do not throw", { skip }, async () => {
  const args = {};
  args.self = args;
  await withDaemon(
    async (caller) => {
      assert.equal(await caller.greet(), undefined);
    },
    async (home) => {
      const decision = await latchAt(home).requestApproval({ ...request, args });
      assert.equal(decision.verdict, "no_opinion");
      assert.equal(decision.error.reason, "failed");
    },
  );
});

test("waitForChange resolves when the state changes and not before", { skip }, async () => {
  let away = false;
  let asked = 0;
  await withDaemon(
    async (caller) => {
      const status = await caller.greet();
      assert.equal(status.op, "status");
      if (++asked === 4) away = true;
      caller.answer(status, { result: "status", status: { away, relay_connected: true, away_mode: "auto" } });
    },
    async (home) => {
      const latch = latchAt(home);
      const before = await latch.status();
      assert.equal(before.asksPhone, false);
      assert.equal(await latch.waitForChange(before, { timeoutMs: 0 }), undefined);
      assert.equal((await latch.waitForChange(before, { timeoutMs: 5000 })).away, true);
      const controller = new AbortController();
      const stopped = latch.waitForChange(await latch.status(), { signal: controller.signal });
      setTimeout(() => controller.abort(), 50);
      assert.equal(await stopped, undefined);
    },
  );
});

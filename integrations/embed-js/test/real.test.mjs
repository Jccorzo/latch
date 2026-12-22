// Against the real daemon, the reference relay and the test phone. Runs only
// when their programs are named in the environment; `npm run test:real`
// builds them and sets it.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";

import { Latch } from "../dist/index.js";

const { LATCHD_BIN, LATCH_BIN, LATCH_DEV_RELAY_BIN, LATCH_TESTPHONE_BIN } = process.env;
const ready = LATCHD_BIN && LATCH_BIN && LATCH_DEV_RELAY_BIN && LATCH_TESTPHONE_BIN;
const skip = ready ? false : "run `npm run test:real` to test against the real daemon";

test("a real daemon and a phone answer", { skip, timeout: 120_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "latch-embed-real-"));
  const home = join(dir, "home");
  const phone = join(dir, "phone");
  const env = { ...process.env, LATCH_HOME: home, HOME: dir };
  const children = [];
  const start = (program, args) => {
    const child = spawn(program, args, { env, stdio: ["pipe", "pipe", "inherit"] });
    children.push(child);
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const ended = new Promise((resolve) => child.once("close", resolve));
    return { child, ended, line: async () => (await lines.next()).value };
  };
  const phoneDoes = async (...args) => {
    const run = start(LATCH_TESTPHONE_BIN, [...args, "--state", phone]);
    const out = [];
    for (let line = await run.line(); line !== undefined; line = await run.line()) out.push(line);
    assert.equal(await run.ended, 0, `latch-testphone ${args[0]} failed`);
    return out.join("\n");
  };
  const nextEvent = async () => JSON.parse(await phoneDoes("events", "--wait", "20", "--json")).pending[0].event;
  try {
    const relay = await start(LATCH_DEV_RELAY_BIN, ["--listen", "127.0.0.1:0", "--quiet"]).line();
    start(LATCHD_BIN, ["--home", home, "--relay", relay.match(/http:\S+/)[0], "--foreground"]);
    const latch = new Latch({ name: "example-ade", version: "1.4.0", home });
    let status;
    for (let tries = 0; !status?.relayConnected; tries++) {
      assert.ok(tries < 200, "the daemon never connected to the relay");
      await new Promise((resolve) => setTimeout(resolve, 50));
      status = await latch.status().catch(() => undefined);
    }
    assert.equal(status.asksPhone, false);

    const pairing = start(LATCH_BIN, ["pair", "--json", "--accept-code", "-"]);
    const link = JSON.parse(await pairing.line()).app_url;
    const answering = phoneDoes("pair", link, "--label", "Embed phone");
    pairing.child.stdin.end(`${JSON.parse(await pairing.line()).code}\n`);
    await answering;
    assert.equal(await pairing.ended, 0);
    status = await latch.waitForChange(status, { timeoutMs: 10_000 });
    assert.ok(status.asksPhone);
    assert.equal(status.devices[0].label, "Embed phone");

    const agent = { sessionId: "ses_1", label: "left pane", harness: "example-agent" };
    const request = { agent, tool: "bash", command: "npm install left-pad", waitMs: 60_000 };
    const asked = latch.requestApproval(request);
    let event = await nextEvent();
    assert.equal(event.agent.adapter, "embed");
    assert.equal(event.agent.launched_by, "example-ade (left pane)");
    await phoneDoes("steer", event.event_id, "Use the standard library.");
    const decision = await asked;
    assert.deepEqual(
      [decision.verdict, decision.source, decision.message, decision.eventId],
      ["deny", "phone", "Use the standard library.", event.event_id],
    );

    // Answered in the application: the phone sees the event end.
    const controller = new AbortController();
    const withdrawn = latch.requestApproval(request, { signal: controller.signal });
    event = await nextEvent();
    controller.abort();
    assert.equal((await withdrawn).source, "cancelled");
    const resolved = [];
    for (let tries = 0; !resolved.includes(event.event_id); tries++) {
      assert.ok(tries < 100, "the phone never saw the event end");
      await new Promise((resolve) => setTimeout(resolve, 50));
      resolved.push(...JSON.parse(await phoneDoes("events", "--json")).resolved);
    }

    await latch.notify(agent, { kind: "finished", outcome: "completed", message: "Tests pass." });
    for (let tries = 0, seen = ""; !seen.includes("Tests pass."); tries++) {
      assert.ok(tries < 100, "the phone never got the notice");
      await new Promise((resolve) => setTimeout(resolve, 50));
      seen = await phoneDoes("events", "--json");
    }
  } finally {
    for (const child of children) child.kill("SIGTERM");
    rmSync(dir, { recursive: true, force: true });
  }
});

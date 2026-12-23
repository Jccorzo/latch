// A real approval, end to end, in Node: the web phone of test/e2e against
// the reference relay and a real daemon, with keys WebCrypto made and will
// not export.
//
// The same steps run in Chromium, in a page and in a service worker:
// test/browser/chromium.test.ts.

import assert from "node:assert/strict";
import test, { after, before } from "node:test";
import { runStep, stepNames, type Control } from "./e2e/scenario.ts";
import { Peer } from "./support/peer.ts";

const peer = new Peer();
const control: Control = (message) => peer.ok(message);

before(async () => {
  const { relayUrl } = await peer.ok({ op: "startRelay" });
  await peer.ok({ op: "startDaemon", relayUrl });
});
after(() => peer.stop());

for (const name of stepNames) {
  test(`node: ${name}`, { skip: process.platform === "win32" ? "the daemon runs on Unix" : false }, async (t) => {
    const result = await runStep(name, { control });
    assert.ok(result.ok, result.ok ? "" : result.error);
    t.diagnostic(JSON.stringify(result.facts));
  });
}

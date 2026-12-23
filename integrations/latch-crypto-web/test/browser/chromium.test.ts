// The end-to-end steps in headless Chromium, twice: in a page, and in a
// module service worker, where there is no window and no document.
//
// The browser's own WebCrypto makes the keys (not extractable) and signs;
// the reference relay and a real daemon are the other side, as in
// test/e2e.test.ts. Playwright only drives the browser.
//
//   npm run test:browser
//
// The browser is the Chromium that Playwright has installed
// (`npx playwright install chromium`, or $PLAYWRIGHT_BROWSERS_PATH).

import assert from "node:assert/strict";
import test, { after, before } from "node:test";
import { chromium, type Browser, type Page } from "playwright";
import { stepNames } from "../e2e/scenario.ts";
import { Peer } from "../support/peer.ts";
import { startServer, type TestServer } from "./server.ts";

type Request = Record<string, unknown>;
interface InBrowser {
  latchTest: { inPage(request: Request): Promise<unknown>; inWorker(request: Request): Promise<unknown> };
}

let peer: Peer;
let server: TestServer;
let browser: Browser;
let page: Page;
const consoleErrors: string[] = [];
const elsewhere: string[] = [];

/** Runs a request in the page or in the service worker. */
function run<T>(where: "inPage" | "inWorker", request: Request): Promise<T> {
  return page.evaluate(
    ([place, what]) => (globalThis as unknown as InBrowser).latchTest[place as "inPage" | "inWorker"](what as Request),
    [where, request] as const,
  ) as Promise<T>;
}

before(async () => {
  peer = new Peer();
  server = await startServer();
  server.control = (message) => peer.ok(message);
  // The relay is told the address clients use for it: the server's.
  const { relayUrl } = await peer.ok({ op: "startRelay", publicUrl: server.origin });
  const relay = new URL(String(relayUrl));
  server.relay = { host: relay.hostname, port: Number(relay.port) };
  await peer.ok({ op: "startDaemon", relayUrl: server.origin });

  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ serviceWorkers: "allow" });
  context.on("request", (request) => {
    if (!request.url().startsWith(server.origin)) elsewhere.push(request.url());
  });
  page = await context.newPage();
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  page.on("pageerror", (error) => consoleErrors.push(String(error)));
  await page.goto(`${server.origin}/`);
  await page.waitForFunction(() => "latchTest" in globalThis, undefined, { timeout: 30_000 });
});

after(async () => {
  await browser?.close();
  // The daemon first: it says goodbye to the relay through the server.
  await peer?.stop();
  await server?.close();
});

interface Described {
  scope: string;
  hasWindow: boolean;
  hasDocument: boolean;
  secureContext: boolean;
  hasLocks: boolean;
  userAgent: string;
  versions: { bindingVersion: string; protocolVersion: number };
  ready: boolean;
}

test("the module loads in a page and in a service worker, from its own file only", async (t) => {
  const inPage = await run<Described>("inPage", { do: "describe" });
  const inWorker = await run<Described>("inWorker", { do: "describe" });
  assert.equal(inPage.scope, "Window");
  assert.equal(inWorker.scope, "ServiceWorkerGlobalScope");
  assert.equal(inWorker.hasWindow, false);
  assert.equal(inWorker.hasDocument, false);
  for (const context of [inPage, inWorker]) {
    assert.equal(context.ready, true);
    assert.equal(context.secureContext, true);
    assert.equal(context.hasLocks, true);
    assert.equal(context.versions.protocolVersion, 1);
  }
  // `init()` with no argument fetched the file next to the package's
  // JavaScript: once for the page, once for the worker.
  const wasm = server.requests.filter((request) => request.endsWith(".wasm"));
  assert.deepEqual(wasm, ["GET /pkg/wasm/latch_crypto_web_bg.wasm", "GET /pkg/wasm/latch_crypto_web_bg.wasm"]);
  // And the package is these files and no others.
  const packageFiles = [...new Set(server.requests.filter((request) => request.startsWith("GET /pkg/")))].sort();
  assert.deepEqual(packageFiles, [
    "GET /pkg/generated/main.js",
    "GET /pkg/generated/types.js",
    "GET /pkg/index.js",
    "GET /pkg/loader.js",
    "GET /pkg/wasm/latch_crypto_web.js",
    "GET /pkg/wasm/latch_crypto_web_bg.wasm",
  ]);
  t.diagnostic(`${browser.browserType().name()} ${browser.version()}: ${inPage.userAgent}`);
});

for (const where of ["inPage", "inWorker"] as const) {
  const place = where === "inPage" ? "page" : "service worker";
  for (const name of stepNames) {
    test(`chromium, ${place}: ${name}`, async (t) => {
      const result = await run<{ ok: boolean; facts?: unknown; error?: string }>(where, { do: "step", name });
      assert.ok(result.ok, result.error);
      t.diagnostic(JSON.stringify(result.facts));
    });
  }
}

interface SharedReport {
  opened: string[];
  alreadyOpened: number;
  otherErrors: string[];
  approved: string;
  generationAfter: string;
}

test("chromium: a page and a service worker share one session, under one lock", async (t) => {
  const name = "shared";
  const { deviceId } = await run<{ deviceId: string }>("inPage", { do: "pairShared", name });
  assert.match(deviceId, /^dev_[0-9a-f]{40}$/);

  // Six approvals wait at once.
  const commands = ["one", "two", "three", "four", "five", "six"].map((word) => `npm install pkg-${word}`);
  const gates: unknown[] = [];
  for (const command of commands) {
    gates.push((await peer.ok({ op: "gate", command, maxWaitMs: 20_000 })).gateId);
  }

  // Both contexts fetch the queue and open what they find, at the same
  // time. Then each approves one event.
  const [inPage, inWorker] = await Promise.all([
    run<SharedReport>("inPage", { do: "share", name, commands, approve: commands[0] }),
    run<SharedReport>("inWorker", { do: "share", name, commands, approve: commands[1] }),
  ]);
  t.diagnostic(`page ${JSON.stringify(inPage)}`);
  t.diagnostic(`service worker ${JSON.stringify(inWorker)}`);

  // Every event was opened, and none twice: what one context opened, the
  // other found already opened.
  assert.deepEqual([...inPage.opened, ...inWorker.opened].sort(), [...commands].sort());
  assert.deepEqual(inPage.otherErrors, []);
  assert.deepEqual(inWorker.otherErrors, []);
  // The session is still one: the daemon took a decision from each
  // context. Had both sealed from the same state, the second would have
  // reused the first one's number and been dropped.
  assert.equal(((await peer.ok({ op: "gateResult", gateId: gates[0] })) as { verdict: string }).verdict, "allow");
  assert.equal(((await peer.ok({ op: "gateResult", gateId: gates[1] })) as { verdict: string }).verdict, "allow");
  // One "paired" message, six events and two decisions.
  const last = Math.max(Number(inPage.generationAfter), Number(inWorker.generationAfter));
  assert.equal(last, 1 + commands.length + 2);
});

test("chromium: nothing was fetched from another origin, and the policy blocked nothing", () => {
  assert.deepEqual(elsewhere, []);
  // The errors the page's console has are two answers of the relay, both
  // provoked on purpose: 404 for a subscription made for another key, and
  // 404 for the decision that the approval step sends a second time.
  const unexpected = consoleErrors.filter((text) => !/^Failed to load resource: the server responded with a status of 404/.test(text));
  assert.deepEqual(unexpected, []);
  assert.ok(consoleErrors.length <= 2, consoleErrors.join("\n"));
});

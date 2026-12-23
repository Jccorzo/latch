// Loading the module: what `init` accepts, that nothing happens before it,
// and what the package does when the environment lacks something or the
// module faults.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { packageDir, withRandom } from "./support/env.ts";
import { latch, LatchError, testing, throwsCode } from "./support/checked.ts";
import { surface } from "./support/surface.ts";

const wasmFile = path.join(packageDir, "dist", "wasm", "latch_crypto_web_bg.wasm");

interface ChildReport {
  atImport: { fetched: number; read: number; ready: boolean };
  beforeInit?: string;
  fetched: string[];
  read: number;
  failure?: string;
  ready: boolean;
  version?: string;
}

/** One way of loading, in a process of its own: `init` works once. */
function load(how: string, address?: string): ChildReport {
  const child = spawnSync(
    process.execPath,
    [path.join(import.meta.dirname, "support", "init-child.ts"), how, ...(address ? [address] : [])],
    { cwd: packageDir, encoding: "utf8" },
  );
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout.trim().split("\n").pop()!) as ChildReport;
}

test("importing the package loads nothing, and a call before init is an error with a code", () => {
  const report = load("bytes");
  assert.deepEqual(report.atImport, { fetched: 0, read: 0, ready: false });
  assert.equal(report.beforeInit, "Internal");
  assert.equal(report.failure, undefined);
  assert.equal(report.ready, true);
});

test("init with the bytes or a compiled module makes no request at all", () => {
  for (const how of ["bytes", "buffer", "module", "response", "response-plain", "twice"]) {
    const report = load(how);
    assert.equal(report.failure, undefined, how);
    assert.deepEqual(report.fetched, [], how);
    assert.equal(report.read, 0, how);
    assert.equal(report.version, latch.versions().bindingVersion, how);
  }
});

test("init with no argument loads the module's own file, and only that", () => {
  const report = load("default");
  assert.equal(report.failure, undefined);
  // In Node the file is read; in a browser it is fetched (the browser tests
  // check that it is the only request).
  assert.deepEqual(report.fetched, []);
  assert.equal(report.read, 1);
  assert.equal(report.ready, true);
  assert.equal(load("file-url").read, 1);
});

test("init with an address fetches exactly that address", async () => {
  const server = http.createServer((request, response) => {
    if (request.url === "/module.wasm") {
      response.writeHead(200, { "content-type": "application/wasm" }).end(fs.readFileSync(wasmFile));
    } else if (request.url === "/plain.wasm") {
      response.writeHead(200, { "content-type": "text/plain" }).end(fs.readFileSync(wasmFile));
    } else {
      response.writeHead(404).end("no");
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };
  const base = `http://127.0.0.1:${port}`;
  try {
    const { execFile } = await import("node:child_process");
    const run = (how: string, address: string) =>
      new Promise<ChildReport>((resolve, reject) => {
        execFile(
          process.execPath,
          [path.join(import.meta.dirname, "support", "init-child.ts"), how, address],
          { cwd: packageDir },
          (error, stdout, stderr) => (error ? reject(new Error(stderr)) : resolve(JSON.parse(stdout.trim()) as ChildReport)),
        );
      });
    for (const how of ["url", "url-string", "request"]) {
      const report = await run(how, `${base}/module.wasm`);
      assert.equal(report.failure, undefined, how);
      assert.deepEqual(report.fetched, [`${base}/module.wasm`], how);
      assert.equal(report.ready, true, how);
    }
    // A server that does not say `application/wasm` still works.
    assert.equal((await run("url", `${base}/plain.wasm`)).ready, true);
    // A failed load is an error, and nothing is half loaded.
    const missing = await run("url", `${base}/missing.wasm`);
    assert.match(missing.failure ?? "", /HTTP status 404/);
    assert.equal(missing.ready, false);
    assert.equal(missing.version, undefined);
  } finally {
    server.close();
  }
});

test("without crypto.getRandomValues, init fails with an error and not a fault", () => {
  const report = load("no-random");
  assert.match(report.failure ?? "", /^LatchError Internal: no source of random bytes/);
  assert.equal(report.ready, false);
});

const internals = (
  (await import(path.join(packageDir, "dist", "loader.js"))) as {
    internals: {
      restarts(): number;
      guarded<T>(work: () => T): T;
      firstInstance(): { __wbindgen_malloc(size: number, align: number): number };
      maxInputBytes(): number;
    };
  }
).internals;

/** A valid call of every function that takes no session, for "still works". */
function stillWorks(): void {
  assert.equal(latch.versions().protocolVersion, 1);
  assert.equal(testing.createDeviceKeys().authKey.length, 32);
  assert.equal(latch.eventsRequest("dev_1", 1n).method, "GET");
  throwsCode(() => latch.parsePairingLink("latch://pair"), "InvalidPairingLink");
}

test("a call that draws random bytes fails with an error when the source fails", () => {
  const before = internals.restarts();
  const broken = () => {
    throw new Error("no entropy");
  };
  withRandom(broken, () => {
    throwsCode(() => testing.createDeviceKeys(), "Internal");
    try {
      testing.createDeviceKeys();
    } catch (error) {
      assert.match((error as Error).message, /random/);
    }
    // Every function, with arguments of the wrong type or none: whatever
    // the answer, it is an error with a code and never a fault.
    for (const declared of surface.functions) {
      const call = (declared.entry === "main" ? latch : testing) as Record<string, (...args: unknown[]) => unknown>;
      try {
        call[declared.name]!();
      } catch (error) {
        assert.ok(error instanceof LatchError, `${declared.name}: ${String(error)}`);
      }
    }
    // Calls that need no random bytes go on working.
    assert.equal(latch.eventsRequest("dev_1", 1n).method, "GET");
  });
  assert.equal(internals.restarts(), before, "no fault: the module was not restarted");
  stillWorks();
});

test("a clock that gives no usable time is an error", () => {
  const before = internals.restarts();
  const request = latch.eventsRequest("dev_1", 0n);
  const real = Date.now;
  try {
    for (const bad of [Number.NaN, -1, Number.POSITIVE_INFINITY, 2 ** 60]) {
      Date.now = () => bad;
      throwsCode(() => testing.signRequest(new Uint8Array(32).fill(1), "dev_1", "https://relay.example", request), "Internal");
    }
    Date.now = () => {
      throw new Error("no clock");
    };
    // An exception from the clock passes through the module. That is a
    // fault of the environment, reported as an error like any other.
    throwsCode(() => testing.signRequest(new Uint8Array(32).fill(1), "dev_1", "https://relay.example", request), "Internal");
  } finally {
    Date.now = real;
  }
  assert.ok(internals.restarts() - before <= 1);
  stillWorks();
});

test("after a fault inside the module, the module is started again and works", () => {
  const before = internals.restarts();
  // A real fault: the module's allocator is asked, directly, for more
  // memory than WebAssembly can address, and aborts. No function of the
  // package can be made to do this (the next test file tries), so the
  // test reaches past the package to the instance.
  const instance = internals.firstInstance();
  let fault: unknown;
  try {
    internals.guarded(() => instance.__wbindgen_malloc(0xffff_fff0, 1));
  } catch (error) {
    fault = error;
  }
  assert.ok(fault instanceof LatchError, String(fault));
  assert.equal(fault.code, "Internal");
  assert.equal(internals.restarts(), before + 1);
  assert.equal(latch.isReady(), true);
  stillWorks();
  // A second fault is handled the same way.
  assert.throws(() => internals.guarded(() => instance.__wbindgen_malloc(0xffff_fff0, 1)), LatchError);
  assert.equal(internals.restarts(), before + 2);
  stillWorks();
});

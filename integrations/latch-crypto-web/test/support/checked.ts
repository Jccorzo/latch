// The package as the tests use it: the two public entry points, with every
// result checked against the surface UniFFI describes for Swift and Kotlin.
//
// So whatever a test calls, it also proves that the value the module
// returned has exactly the declared shape: the right property names, a
// bigint where the phones have a 64-bit value, bytes as Uint8Array, and no
// property the declaration does not have.

import assert from "node:assert/strict";
import fs from "node:fs";
import * as main from "@latch/crypto-web";
import * as testingOnly from "@latch/crypto-web/testing";
import { encode } from "./peer.ts";
import { mismatch, surface } from "./surface.ts";

// With LATCH_WEB_RECORD=<file>, every call is also written to that file,
// one line of JSON each: the function, its arguments, the time the module
// was given and what came out. The parity test gives the same calls to the
// native bindings and compares.
const recordTo = process.env.LATCH_WEB_RECORD;

function checked<T extends object>(module: T): T {
  const wrapped: Record<string, unknown> = { ...(module as Record<string, unknown>) };
  for (const declared of surface.functions) {
    const real = (module as Record<string, unknown>)[declared.name];
    if (typeof real !== "function") continue;
    const run = (args: unknown[]) => {
      const result: unknown = real(...args);
      assert.equal(mismatch(declared.returns, result, `${declared.name}()`), undefined);
      return result;
    };
    wrapped[declared.name] = (...args: unknown[]) => {
      if (!recordTo) return run(args);
      // One time for the whole call, so that it can be repeated.
      const now = Date.now();
      const clock = Date.now;
      Date.now = () => now;
      let outcome: Record<string, unknown> = {};
      try {
        const result = run(args);
        outcome = { ok: encode(result) };
        return result;
      } catch (error) {
        if (error instanceof main.LatchError) outcome = { error: error.code, message: error.message };
        throw error;
      } finally {
        Date.now = clock;
        fs.appendFileSync(recordTo, `${JSON.stringify({ name: declared.name, args: args.map(encode), now: String(now), ...outcome })}\n`);
      }
    };
  }
  return wrapped as T;
}

await main.init();

/** `@latch/crypto-web`. */
export const latch = checked(main);
/** `@latch/crypto-web/testing`. */
export const testing = checked(testingOnly);
export { LatchError } from "@latch/crypto-web";
export type * from "@latch/crypto-web";

/** Asserts that `work` throws a `LatchError` with this code. */
export function throwsCode(work: () => unknown, code: main.LatchErrorCode, note?: string): void {
  assert.throws(
    work,
    (error: unknown) => {
      assert.ok(error instanceof main.LatchError, `${note ?? ""}: threw ${String(error)}`);
      assert.equal(error.code, code, `${note ?? ""}: ${error.message}`);
      return true;
    },
    note,
  );
}

/** The code of the `LatchError` `work` throws, or undefined when it returns. */
export function codeOf(work: () => unknown): main.LatchErrorCode | undefined {
  try {
    work();
    return undefined;
  } catch (error) {
    assert.ok(error instanceof main.LatchError, `threw something that is not a LatchError: ${String(error)}`);
    return error.code;
  }
}

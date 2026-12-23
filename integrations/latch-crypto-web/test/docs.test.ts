// The guide's TypeScript is real: every `ts` block of the section
// "In a browser" of docs/bindings.md compiles against this package's types,
// with the same strict settings as the package itself.
//
// The blocks are compiled as one file, in the order of the guide. What the
// guide leaves to the app (its storage, its user interface, the scanned
// link) is declared in front of them.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { packageDir, repo } from "./support/env.ts";

/** What the walk-through takes from the app around it. */
const APP = `
declare const link: string;
declare let lastSeq: bigint;
declare const eventJson: string;
declare const agentSession: latch.AgentSession;
declare const registration: ServiceWorkerRegistration;
declare const applicationServerKey: Uint8Array<ArrayBuffer>;
declare function show(...what: unknown[]): void;
declare const store: {
  load(): Promise<Uint8Array | undefined>;
  update<T>(work: (state: Uint8Array | undefined) => Promise<{ state: Uint8Array; result: T }>): Promise<T>;
};
`;

function section(): string {
  const guide = fs.readFileSync(path.join(repo, "docs", "bindings.md"), "utf8");
  const from = guide.indexOf("\n## In a browser\n");
  const to = guide.indexOf("\n## Functions\n");
  assert.ok(from > 0 && to > from, "the guide has the section \"In a browser\" before \"Functions\"");
  return guide.slice(from, to);
}

test("the TypeScript in the guide compiles against the package", (t) => {
  const blocks = [...section().matchAll(/```ts\n([\s\S]*?)```/g)].map((match) => match[1] ?? "");
  assert.ok(blocks.length >= 3, `the section has ${blocks.length} TypeScript blocks`);
  const source = blocks.join("\n");
  // The blocks are the walk-through, not a fragment of it.
  for (const call of [
    "generateKey", "exportKey(\"raw\"", "respondToPairingWithPublicAuthKey", "pairingCode", "openEnvelope",
    "prepareDecision", "finishDecision", "prepareStop", "finishCommand", "\"raw\")", "requestSigningInput", "finishRequest", "pushTokenRequest",
  ]) {
    assert.ok(source.includes(call), `the guide's TypeScript calls ${call}`);
  }
  // Both keys are made so that they cannot be exported.
  assert.equal(source.match(/generateKey\(/g)?.length, 2);
  assert.equal(source.match(/generateKey\(\s*\{[^}]*\},\s*false,\s*\["sign"\]\)/g)?.length, 2);
  // The guide never reaches for the functions that take a private key.
  assert.ok(!source.includes("/testing"));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "latch-web-docs-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  // `.mts`: a module wherever the file lies.
  fs.writeFileSync(path.join(dir, "guide.mts"), blocks[0] + APP + blocks.slice(1).join("\n"));
  fs.writeFileSync(
    path.join(dir, "tsconfig.json"),
    JSON.stringify({
      extends: path.join(packageDir, "tsconfig.json"),
      compilerOptions: {
        paths: { "@latch/crypto-web": [path.join(packageDir, "src", "index.ts")] },
        typeRoots: [path.join(packageDir, "node_modules", "@types")],
        // An example may name a value it only shows.
        noUnusedLocals: false,
      },
      include: ["guide.mts"],
    }),
  );
  const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
  const run = spawnSync(process.execPath, [tsc, "-p", dir], { encoding: "utf8" });
  assert.equal(run.status, 0, `the guide's TypeScript does not compile:\n${run.stdout}${run.stderr}`);
});

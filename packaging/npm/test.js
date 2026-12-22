"use strict";
// Runs the rendered package against a made-up release on a local server.
// Needs python3, for packaging/render.py and packaging/archive.py.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const packaging = path.join(__dirname, "..");
const targets = [
  "x86_64-unknown-linux-gnu",
  "x86_64-unknown-linux-musl",
  "aarch64-unknown-linux-gnu",
  "x86_64-apple-darwin",
  "aarch64-apple-darwin",
];
let root, server, base, rendered, damage;
let requests = 0;

before(async () => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "latch-npm-"));
  const programs = path.join(root, "programs");
  fs.mkdirSync(programs);
  for (const name of ["latch", "latchd"]) {
    const body = `#!/bin/sh\n[ "$1" = stop ] && kill -TERM $$\n[ "$1" = fail ] && exit 7\necho "${name} got $*"\n`;
    fs.writeFileSync(path.join(programs, name), body, { mode: 0o755 });
  }
  let sums = "";
  const archives = new Map();
  for (const target of targets) {
    const top = `latch-v1.2.3-${target}`;
    const file = path.join(root, `${top}.tar.gz`);
    execFileSync("python3", [path.join(packaging, "archive.py"), file, top, ...["latch", "latchd"].map((name) => path.join(programs, name))]);
    const bytes = fs.readFileSync(file);
    archives.set(`/download/v1.2.3/${top}.tar.gz`, bytes);
    sums += `${crypto.createHash("sha256").update(bytes).digest("hex")}  ${top}.tar.gz\n`;
  }
  fs.writeFileSync(path.join(root, "SHA256SUMS"), sums);
  execFileSync("python3", [
    path.join(packaging, "render.py"),
    "--repository", "owner/name", "--sums", path.join(root, "SHA256SUMS"), "--out", path.join(root, "out"),
  ]);
  rendered = path.join(root, "out/npm");
  server = http.createServer((request, response) => {
    requests += 1;
    const bytes = archives.get(request.url);
    if (!bytes || damage === "missing") return response.writeHead(404).end();
    if (damage === "short") {
      response.writeHead(200, { "content-length": bytes.length });
      return response.write(bytes.subarray(0, 100), () => response.destroy());
    }
    response.end(damage === "changed" ? Buffer.concat([bytes, Buffer.from("x")]) : bytes);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.close();
  fs.rmSync(root, { recursive: true });
});

/** A fresh copy of the package, and a way to run a file of it. */
function copy(name) {
  const dir = path.join(root, name);
  fs.cpSync(rendered, dir, { recursive: true });
  const run = (file, ...args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [path.join(dir, file), ...args], {
        env: { ...process.env, LATCH_NPM_BASE_URL: base },
      });
      let output = "";
      child.stdout.on("data", (data) => (output += data));
      child.stderr.on("data", (data) => (output += data));
      child.on("close", (code, signal) => resolve({ code, signal, output }));
    });
  return { dir, run };
}

test("installs both programs once and runs them", async () => {
  const { dir, run } = copy("good");
  assert.deepEqual(await run("lib/postinstall.js"), { code: 0, signal: null, output: "" });
  assert.deepEqual(fs.readdirSync(path.join(dir, "vendor")).sort(), ["latch", "latchd"]);
  const seen = requests;
  assert.equal((await run("bin/latch.js", "status", "--json")).output, "latch got status --json\n");
  assert.equal((await run("bin/latchd.js", "x")).output, "latchd got x\n");
  assert.equal(requests, seen, "a second download");
  assert.equal((await run("bin/latch.js", "fail")).code, 7);
  assert.equal((await run("bin/latch.js", "stop")).signal, "SIGTERM");
});

test("downloads at first use when install scripts were skipped", async () => {
  assert.equal((await copy("skipped").run("bin/latch.js", "hi")).output, "latch got hi\n");
});

for (const [kind, message] of [
  ["changed", /the checksum of .* is wrong/],
  ["short", /cannot download/],
  ["missing", /the server answered 404/],
]) {
  test(`installs nothing from a download that is ${kind}`, async () => {
    damage = kind;
    try {
      const { dir, run } = copy(kind);
      const install = await run("lib/postinstall.js");
      assert.equal(install.code, 0);
      assert.match(install.output, message);
      const start = await run("bin/latch.js");
      assert.equal(start.code, 1);
      assert.match(start.output, message);
      assert.ok(!fs.existsSync(path.join(dir, "vendor")));
    } finally {
      damage = undefined;
    }
  });
}

test("the copy in the repository refuses to install", () => {
  const { stderr, status } = require("node:child_process").spawnSync(process.execPath, [path.join(__dirname, "bin/latch.js")]);
  assert.equal(status, 1);
  assert.match(String(stderr), /not made from a release/);
});

// npm refuses to publish a package with this mark. `npm publish --dry-run`
// does not look at it, so the mark itself is what can be checked here.
test("the rendered package is still marked private", () => {
  assert.equal(JSON.parse(fs.readFileSync(path.join(rendered, "package.json"))).private, true);
});

"use strict";
// Downloads latch and latchd for this machine from a GitHub release, checks
// the archive against the checksum in release.json, and unpacks the two
// programs into vendor/.

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");

const PROGRAMS = ["latch", "latchd"];
const root = path.join(__dirname, "..");
const vendor = path.join(root, "vendor");

/** The path of one of the two programs. It may not exist yet. */
function programPath(name) {
  return path.join(vendor, name);
}

/** The name of the build for this machine. */
function target() {
  const machine = { x64: "x86_64", arm64: "aarch64" }[process.arch];
  if (machine && process.platform === "darwin") return `${machine}-apple-darwin`;
  if (machine && process.platform === "linux") {
    // Same rule as install/install.sh: the glibc build needs 2.35, and only
    // x86_64 has a static build for everything else.
    const glibc = process.report?.getReport()?.header?.glibcVersionRuntime;
    const [major, minor] = (glibc ?? "0.0").split(".").map(Number);
    if (major > 2 || (major === 2 && minor >= 35)) return `${machine}-unknown-linux-gnu`;
    if (machine === "x86_64") return "x86_64-unknown-linux-musl";
    throw new Error(`the arm64 Linux build needs glibc 2.35 or newer; this system has ${glibc ?? "none"}`);
  }
  throw new Error(`there is no Latch build for ${process.platform} on ${process.arch}`);
}

/** Reads the regular files of a tar archive in memory: a Map of name to bytes. */
function readTar(tar) {
  const files = new Map();
  const text = (start, length) => tar.toString("latin1", start, start + length).replace(/\0.*$/s, "");
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0; ) {
    const size = parseInt(text(at + 124, 12).trim(), 8);
    if (!(size >= 0) || at + 512 + size > tar.length) throw new Error("the archive is damaged");
    const type = text(at + 156, 1);
    const prefix = text(at + 345, 155);
    const name = (prefix ? `${prefix}/` : "") + text(at, 100);
    if (type === "0" || type === "") files.set(name, tar.subarray(at + 512, at + 512 + size));
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

async function install() {
  const release = JSON.parse(fs.readFileSync(path.join(root, "release.json"), "utf8"));
  if (!release.version) throw new Error("this copy of the package was not made from a release (release.json is empty)");
  const name = `latch-v${release.version}-${target()}`;
  const expected = release.sha256[`${name}.tar.gz`];
  if (!/^[0-9a-f]{64}$/.test(expected ?? "")) throw new Error(`release v${release.version} has no build ${name}`);
  const base = process.env.LATCH_NPM_BASE_URL || `https://github.com/${release.repository}/releases`;
  const url = `${base}/download/v${release.version}/${name}.tar.gz`;

  let archive;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(300_000) });
    if (!response.ok) throw new Error(`the server answered ${response.status}`);
    archive = Buffer.from(await response.arrayBuffer());
  } catch (error) {
    throw new Error(`cannot download ${url}: ${error.cause?.message ?? error.message}`);
  }
  const actual = crypto.createHash("sha256").update(archive).digest("hex");
  if (actual !== expected) throw new Error(`the checksum of ${url} is wrong: expected ${expected}, got ${actual}`);

  const files = readTar(zlib.gunzipSync(archive));
  fs.mkdirSync(vendor, { recursive: true });
  for (const program of PROGRAMS) {
    const bytes = files.get(`${name}/${program}`);
    if (!bytes) throw new Error(`${name}.tar.gz does not hold ${program}`);
    // Written beside its place and renamed, so that two installations at
    // the same time never leave half a program.
    const temporary = path.join(vendor, `.${program}.${process.pid}`);
    try {
      fs.writeFileSync(temporary, bytes, { mode: 0o755 });
      fs.renameSync(temporary, programPath(program));
    } finally {
      fs.rmSync(temporary, { force: true });
    }
  }
}

/** Installs the programs unless both are there already. */
async function ensure() {
  if (!PROGRAMS.every((program) => fs.existsSync(programPath(program)))) await install();
}

module.exports = { ensure, programPath };

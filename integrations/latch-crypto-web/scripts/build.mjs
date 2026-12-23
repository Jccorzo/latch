// Builds the package: the WebAssembly module, its JavaScript glue, the
// TypeScript generated from the surface of latch-crypto-ffi, and `dist/`.
//
//   node scripts/build.mjs            the release build
//   node scripts/build.mjs --sizes    also print what each build setting saves
//
// What it needs: a Rust toolchain with the target wasm32-unknown-unknown,
// and the `wasm-bindgen` command-line tool in exactly the version of the
// `wasm-bindgen` crate in Cargo.lock. Nothing is downloaded here.

import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const packageDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const repo = path.dirname(path.dirname(packageDir));
const cargo = process.env.CARGO ?? "cargo";
const exe = process.platform === "win32" ? ".exe" : "";

function fail(message) {
  console.error(`build: ${message}`);
  process.exit(1);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { stdio: "inherit", cwd: repo, ...options });
  if (result.error) fail(`${command} could not be run: ${result.error.message}`);
  if (result.status !== 0) fail(`${command} ${args.join(" ")} failed`);
}

// The version of the wasm-bindgen crate this workspace is locked to.
function lockedVersion() {
  const lock = fs.readFileSync(path.join(repo, "Cargo.lock"), "utf8");
  const found = /\[\[package\]\]\nname = "wasm-bindgen"\nversion = "([^"]+)"/.exec(lock);
  if (!found) fail("Cargo.lock names no wasm-bindgen crate");
  return found[1];
}

// The wasm-bindgen tool, checked: the JavaScript it writes fits only a
// module built with the same version of the crate.
function wasmBindgen(version) {
  const install = `cargo install wasm-bindgen-cli --version ${version} --locked --root target/tools`;
  const candidates = [
    process.env.WASM_BINDGEN,
    path.join(repo, "target", "tools", "bin", `wasm-bindgen${exe}`),
    "wasm-bindgen",
  ].filter(Boolean);
  for (const tool of candidates) {
    const probe = spawnSync(tool, ["--version"], { encoding: "utf8" });
    if (probe.error || probe.status !== 0) continue;
    const has = probe.stdout.trim().split(/\s+/)[1];
    if (has !== version) {
      fail(
        `${tool} is wasm-bindgen ${has}, but Cargo.lock has the wasm-bindgen crate at ${version}.\n` +
          `The tool and the crate must be the same version. Install the right one from the repository root:\n  ${install}`,
      );
    }
    return tool;
  }
  fail(`the wasm-bindgen tool was not found. Install it from the repository root:\n  ${install}`);
}

// The settings of the release build, for this build only. They are given
// to cargo here and not written into the workspace's Cargo.toml, so the
// release profile of every other build stays as it is.
//
// Each line was measured (docs/bindings.md has the numbers): `--sizes`
// prints them again.
const SETTINGS = [
  // Smallest code. The module is fetched by a page; its speed is not the
  // limit of anything (a call takes well under a millisecond).
  ["opt-level", '"z"'],
  // One unit and whole-program optimisation: the unused parts of the
  // dependencies go.
  ["lto", '"fat"'],
  ["codegen-units", "1"],
  // A panic cannot be caught on this target in any case; without the
  // unwinding tables and the landing pads the module is smaller.
  ["panic", '"abort"'],
  ["strip", "true"],
  ["debug", "false"],
];

// Where the sources are on this machine must not be in the module: with
// these, two machines build the same bytes.
function remaps() {
  const cargoHome = process.env.CARGO_HOME ?? path.join(os.homedir(), ".cargo");
  return [`--remap-path-prefix=${cargoHome}=/cargo`, `--remap-path-prefix=${repo}=/latch`];
}

// Builds the module with `settings` and returns the path of the file.
function cargoBuild(settings, targetDir) {
  const args = ["build", "--locked", "--release", "-p", "latch-crypto-web", "--target", "wasm32-unknown-unknown"];
  for (const [name, value] of settings) args.push("--config", `profile.release.${name}=${value}`);
  if (targetDir) args.push("--target-dir", targetDir);
  args.push("--message-format=json");
  const env = { ...process.env, RUSTFLAGS: remaps().join(" ") };
  const built = spawnSync(cargo, args, { cwd: repo, env, encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "inherit"] });
  if (built.error || built.status !== 0) fail("building the WebAssembly module failed");
  // Cargo is asked where the file is.
  for (const line of built.stdout.split("\n")) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line);
    if (message.reason !== "compiler-artifact" || message.target?.name !== "latch_crypto_web") continue;
    const file = message.filenames.find((name) => name.endsWith(".wasm"));
    if (file) return file;
  }
  fail("cargo did not name the WebAssembly module it built");
}

function bindgen(tool, input, outDir) {
  fs.rmSync(outDir, { recursive: true, force: true });
  run(tool, [
    "--target", "web",
    // The loader gives the module to the glue itself, so the glue needs
    // no address of its own.
    "--omit-default-module-path",
    // `__wbg_reset_state`: a new instance from the compiled module, which
    // the loader asks for after a fault.
    "--experimental-reset-state-function",
    "--no-typescript",
    "--remove-name-section",
    "--remove-producers-section",
    "--out-name", "latch_crypto_web",
    "--out-dir", outDir,
    input,
  ]);
  return path.join(outDir, "latch_crypto_web_bg.wasm");
}

function sizes(file) {
  const bytes = fs.readFileSync(file);
  return {
    raw: bytes.length,
    gzip: zlib.gzipSync(bytes, { level: 9 }).length,
    brotli: zlib.brotliCompressSync(bytes, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }).length,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  };
}

function row(label, size) {
  return `${label.padEnd(44)} ${String(size.raw).padStart(9)} ${String(size.gzip).padStart(9)} ${String(size.brotli).padStart(9)}`;
}

const version = lockedVersion();
const tool = wasmBindgen(version);

if (process.argv.includes("--sizes")) {
  // Each setting added to the ones before it, in a target directory of its
  // own so that the real build is not disturbed.
  const scratch = path.join(repo, "target", "wasm-sizes");
  console.log(row("setting (added to the ones above)", { raw: "raw", gzip: "gzip -9", brotli: "brotli" }));
  const workspaceRelease = [];
  console.log(row("the workspace's release profile", sizes(bindgen(tool, cargoBuild(workspaceRelease, scratch), path.join(scratch, "out")))));
  for (let count = 1; count <= SETTINGS.length; count++) {
    const [name, value] = SETTINGS[count - 1];
    const built = bindgen(tool, cargoBuild(SETTINGS.slice(0, count), scratch), path.join(scratch, "out"));
    console.log(row(`${name} = ${value}`, sizes(built)));
  }
  process.exit(0);
}

const wasmDir = path.join(packageDir, "src", "wasm");
const generatedDir = path.join(packageDir, "src", "generated");
const dist = path.join(packageDir, "dist");

const module = bindgen(tool, cargoBuild(SETTINGS), wasmDir);

// What the loader uses of the glue. The glue's functions take and return
// any value; the typed functions are the generated ones.
fs.writeFileSync(
  path.join(wasmDir, "latch_crypto_web.d.ts"),
  "// Written by scripts/build.mjs.\n" +
    "/** Instantiates the module. */\n" +
    "export default function init(input: { module_or_path: WebAssembly.Module }): Promise<unknown>;\n" +
    "/** Replaces the instance by a new one from the same compiled module. */\n" +
    "export function __wbg_reset_state(): void;\n",
);

// The TypeScript declarations, from the library Swift and Kotlin are
// generated from.
fs.rmSync(generatedDir, { recursive: true, force: true });
run(cargo, ["run", "--locked", "--quiet", "-p", "latch-crypto-web", "--example", "generate", "--", generatedDir]);

fs.rmSync(dist, { recursive: true, force: true });
const tsc = path.join(packageDir, "node_modules", "typescript", "bin", "tsc");
if (!fs.existsSync(tsc)) fail("TypeScript is not installed: run `npm ci --ignore-scripts` in this directory first");
run(process.execPath, [tsc, "-p", "tsconfig.build.json"], { cwd: packageDir });
fs.mkdirSync(path.join(dist, "wasm"), { recursive: true });
for (const name of fs.readdirSync(wasmDir)) {
  fs.copyFileSync(path.join(wasmDir, name), path.join(dist, "wasm", name));
}
fs.copyFileSync(path.join(generatedDir, "surface.json"), path.join(dist, "surface.json"));

const size = sizes(module);
console.log(`wasm-bindgen ${version}, ${execFileSync("rustc", ["--version"], { encoding: "utf8" }).trim()}`);
console.log(`latch_crypto_web_bg.wasm: ${size.raw} bytes, ${size.gzip} gzip -9, ${size.brotli} brotli`);
console.log(`sha256 ${size.sha256}`);

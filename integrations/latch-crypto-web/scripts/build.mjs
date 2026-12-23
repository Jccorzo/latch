// Builds the package: the WebAssembly module, its JavaScript glue, the
// TypeScript generated from the surface of latch-crypto-ffi, and `dist/`.
//
//   node scripts/build.mjs            the release build
//   node scripts/build.mjs --sizes    also print what each build setting saves
//
// What it needs: the Rust toolchain that package.json names (`config.rust`;
// another one is a warning) with the target wasm32-unknown-unknown,
// and the `wasm-bindgen` command-line tool in exactly the version of the
// `wasm-bindgen` crate in Cargo.lock. Nothing is downloaded here.

import { spawnSync } from "node:child_process";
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
// release profile of every other build stays as it is. The workspace's
// profile is the start: thin LTO, one codegen unit, symbols stripped.
//
// Each line was measured (docs/bindings.md has the numbers): `--sizes`
// prints them again, with what was tried and not kept.
const SETTINGS = [
  // Smallest code: a sixth smaller than the workspace's profile. The module
  // is fetched by a page; its speed is not the limit of anything (a call
  // takes well under a millisecond).
  ["opt-level", '"z"'],
  // Not `true`, which the workspace has: that also removes the section
  // that says which WebAssembly features the module uses, and the
  // wasm-bindgen tool reads it to choose the glue it writes. The tool then
  // removes the names itself (`--remove-name-section`). Costs 1734 bytes.
  ["strip", '"debuginfo"'],
  // The workspace's profile says these already. They are repeated so that
  // this build does not change when that profile does.
  ["lto", '"thin"'],
  ["codegen-units", "1"],
];

// Tried and not kept: each is measured with the settings above, in the
// place of the setting of the same name or added to them.
const ALTERNATIVES = [
  // Larger.
  ["opt-level", '"s"'],
  ["opt-level", "3"],
  // The same size to within a few hundred bytes, for a slower build.
  ["lto", '"fat"'],
  // This target stops on a panic in any case: no smaller.
  ["panic", '"abort"'],
  // 1734 bytes smaller, and the tool warns that it cannot see the features.
  ["strip", "true"],
];

// What the compiler that cargo uses here says about itself.
function rustc(...args) {
  const asked = spawnSync(process.env.RUSTC ?? "rustc", args, { cwd: repo, encoding: "utf8" });
  if (asked.error || asked.status !== 0) fail(`rustc ${args.join(" ")} failed`);
  return asked.stdout.trim();
}

// The version this build is meant for: `config.rust` in package.json, and
// nowhere else. Another one gives a module that works and has other bytes
// and another size.
function checkRust() {
  const meant = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8")).config.rust;
  const used = rustc("--version").split(" ")[1];
  if (used !== meant) {
    console.warn(
      `build: warning: this is Rust ${used}, and the package is built with ${meant}: the module will differ in size and bytes.\n` +
        `  RUSTUP_TOOLCHAIN=${meant} npm run build   (after: rustup toolchain install ${meant} --target wasm32-unknown-unknown)`,
    );
  }
}

// Where the sources are on this machine must not be in the module: the
// paths hold the name of an account, and with other paths two machines
// would build other bytes. When more than one fits, rustc takes the last.
function remaps() {
  const home = os.homedir();
  const commit = /^commit-hash: (\w+)$/m.exec(rustc("-vV"))?.[1];
  const from = [
    [home, "/build"],
    [process.env.CARGO_HOME ?? path.join(home, ".cargo"), "/cargo"],
    // The standard library's sources. A toolchain without the component
    // `rust-src` has this name for them already; one with it would write
    // where the component is.
    [path.join(rustc("--print", "sysroot"), "lib", "rustlib", "src", "rust"), `/rustc/${commit}`],
    [repo, "/latch"],
  ];
  // The compiler may see a folder under its real name.
  const both = from.flatMap(([folder, name]) => {
    const real = fs.existsSync(folder) ? fs.realpathSync(folder) : folder;
    return real === folder ? [[folder, name]] : [[real, name], [folder, name]];
  });
  return both.map(([folder, name]) => `--remap-path-prefix=${folder}=${name}`);
}

// Builds the module with `settings` and returns the path of the file.
function cargoBuild(settings, targetDir) {
  const args = ["build", "--locked", "--release", "-p", "latch-crypto-web", "--target", "wasm32-unknown-unknown"];
  for (const [name, value] of settings) args.push("--config", `profile.release.${name}=${value}`);
  if (targetDir) args.push("--target-dir", targetDir);
  args.push("--message-format=json");
  // This form, and not RUSTFLAGS: a folder may have a space in its name.
  const env = { ...process.env, CARGO_ENCODED_RUSTFLAGS: remaps().join("\x1f") };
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

checkRust();
const version = lockedVersion();
const tool = wasmBindgen(version);

if (process.argv.includes("--sizes")) {
  // Each setting added to the ones before it, in a target directory of its
  // own so that the real build is not disturbed.
  const scratch = path.join(repo, "target", "wasm-sizes");
  const measure = (settings) => sizes(bindgen(tool, cargoBuild(settings, scratch), path.join(scratch, "out")));
  console.log(row("setting (added to the ones above)", { raw: "raw", gzip: "gzip -9", brotli: "brotli" }));
  console.log(row("the workspace's release profile", measure([])));
  for (let count = 1; count <= SETTINGS.length; count++) {
    const [name, value] = SETTINGS[count - 1];
    console.log(row(`${name} = ${value}`, measure(SETTINGS.slice(0, count))));
  }
  console.log("\nnot kept: all settings above, with this one in the place of its namesake, or added");
  for (const [name, value] of ALTERNATIVES) {
    const changed = SETTINGS.filter((setting) => setting[0] !== name).concat([[name, value]]);
    console.log(row(`${name} = ${value}`, measure(changed)));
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
console.log(`wasm-bindgen ${version}, ${rustc("--version")}`);
console.log(`latch_crypto_web_bg.wasm: ${size.raw} bytes, ${size.gzip} gzip -9, ${size.brotli} brotli`);
console.log(`sha256 ${size.sha256}`);

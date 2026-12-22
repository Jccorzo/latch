// Builds the daemon, the relay, the test phone and the `latch` command, asks
// cargo where it put them, and runs the test that uses them.

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const programs = {
  latchd: "LATCHD_BIN",
  latch: "LATCH_BIN",
  "latch-dev-relay": "LATCH_DEV_RELAY_BIN",
  "latch-testphone": "LATCH_TESTPHONE_BIN",
};
const packages = ["latch-daemon", "latch-cli", "latch-dev-relay", "latch-testphone"];
const args = ["build", "--locked", "--bins", "--message-format=json", ...packages.flatMap((name) => ["-p", name])];
const cwd = fileURLToPath(new URL("../../..", import.meta.url));
const built = spawnSync("cargo", args, {
  cwd,
  encoding: "utf8",
  maxBuffer: 256 * 1024 * 1024,
  stdio: ["ignore", "pipe", "inherit"],
});
if (built.status !== 0) {
  console.error("cargo could not build the programs", built.error ?? "");
  process.exit(1);
}
const env = { ...process.env };
for (const line of built.stdout.split("\n")) {
  if (!line.startsWith("{")) continue;
  const { reason, target, executable } = JSON.parse(line);
  if (reason === "compiler-artifact" && executable && programs[target.name]) env[programs[target.name]] = executable;
}
const test = fileURLToPath(new URL("../test/real.test.mjs", import.meta.url));
const run = process.versions.bun ? ["test", test] : ["--test", test];
process.exit(spawnSync(process.execPath, run, { env, stdio: "inherit" }).status ?? 1);

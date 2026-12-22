#!/usr/bin/env node
/** Copies the built extension to where Pi or omp finds it. See `runInstaller` for the options. */
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInstaller } from "@latch/client/install";

const { PI_CODING_AGENT_DIR, PI_CONFIG_DIR } = process.env;
// Both hosts read `PI_CODING_AGENT_DIR`.
const piDir = PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");
const ompDir = PI_CODING_AGENT_DIR || join(homedir(), PI_CONFIG_DIR || ".omp", "agent");
process.exitCode = runInstaller(fileURLToPath(new URL("latch.js", import.meta.url)), "latch.js", {
  pi: { globalDir: join(piDir, "extensions"), projectDir: join(".pi", "extensions") },
  omp: { globalDir: join(ompDir, "extensions"), projectDir: join(".omp", "extensions") },
});

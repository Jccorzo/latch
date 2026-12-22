#!/usr/bin/env node
/** Copies the built plugin to where OpenCode finds it. See `runInstaller` for the options. */
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInstaller } from "@latch/client/install";

const config = process.env.XDG_CONFIG_HOME || join(homedir(), ".config");
process.exitCode = runInstaller(fileURLToPath(new URL("latch.js", import.meta.url)), "latch.js", {
  opencode: { globalDir: join(config, "opencode", "plugins"), projectDir: join(".opencode", "plugins") },
});

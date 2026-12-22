/**
 * The Latch plugin for OpenCode. One file serves both major versions:
 * OpenCode 2 calls `setup`, OpenCode 1 calls `server`.
 */
import type { Plugin as PluginV2 } from "@opencode/plugin";
import type { PluginModule as PluginV1 } from "@opencode-ai/plugin";
import { serverV1 } from "./v1.ts";
import { setupV2 } from "./v2.ts";

// OpenCode 1 refuses plugin files with other exports than this one.
export default { id: "latch", setup: setupV2, server: serverV1 } satisfies PluginV2.Plugin & PluginV1;

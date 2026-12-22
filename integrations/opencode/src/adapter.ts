import { Adapter } from "@latch/client";

declare const LATCH_PLUGIN_VERSION: string;

/** OpenCode sets no limit for hooks. Ten minutes is also what the Claude Code adapter waits. */
const GATE_TIMEOUT_MS = 10 * 60 * 1000;

export function createAdapter(version: string | undefined): Adapter {
  return new Adapter({
    adapter: "A1",
    harness: "opencode",
    ...(version && { version }),
    gateTimeoutMs: GATE_TIMEOUT_MS,
    client: `latch-opencode/${LATCH_PLUGIN_VERSION}`,
  });
}

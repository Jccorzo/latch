// Stand-ins for things the local protocol does not have yet.
//
// PROPOSED: each item here covers one of the "Proposed additions" in
// docs/embed.md. When the protocol gains the real thing, only this file
// changes; the public API stays as it is.

import type { Agent } from "./types.js";

/**
 * PROPOSED `agent.session_label`: the protocol has no field for the name of
 * a pane or session. Until it does, the label travels at the end of
 * `launched_by`, which phones are given with every event.
 */
export function launchedBy(name: string, agent: Agent): string {
  const label = agent.label?.trim();
  return label ? `${name} (${label})` : name;
}

/**
 * PROPOSED `subscribe`: the daemon cannot tell a client that something
 * changed. Until it can, `waitForChange` asks again this often.
 */
export const POLL_EVERY_MS = 1000;

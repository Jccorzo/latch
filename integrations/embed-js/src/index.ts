/**
 * Latch inside your own application: ask for decisions on what an agent
 * wants to do, tell the user about finished and waiting agents, and show
 * Latch's state. See docs/embed.md in the Latch repository.
 */

export { connect, Latch } from "./latch.js";
export { LatchUnavailable } from "./types.js";
export type {
  Agent,
  ApprovalRequest,
  Decision,
  Diff,
  LatchOptions,
  Notice,
  PairedDevice,
  PendingRequest,
  Source,
  Status,
  UnavailableReason,
} from "./types.js";

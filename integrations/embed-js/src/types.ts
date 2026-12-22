/** The application that embeds Latch, and how to reach the daemon. */
export interface LatchOptions {
  /** Name of your application. Shown on the phone. */
  name: string;
  /** Version of your application. */
  version: string;
  /** Latch home directory. Default: `$LATCH_HOME`, or `~/.latch`. */
  home?: string;
  /**
   * How long `check`, `status` and `notify` may take, and how long the
   * daemon may take to say hello before a request for approval gives up.
   * Default: 3000.
   */
  callTimeoutMs?: number;
}

/** One agent the embedder runs: a session, a pane or a task. */
export interface Agent {
  /**
   * Stable for as long as the agent's session lives, and different for
   * every session: patterns the user allows "for this session" are
   * remembered under it and the harness name.
   */
  sessionId: string;
  /** What the user calls this agent in your application, such as a pane title. */
  label?: string;
  /** The agent program, such as `claude-code`. Default: your application's name. */
  harness?: string;
  /** Version of the agent program. */
  harnessVersion?: string;
  /** Name of the repository. */
  repository?: string;
  /** Worktree or branch. */
  worktree?: string;
  /**
   * Set when nobody is asked in your application when Latch has no answer.
   * Latch then asks the phone even when the user may be at the workstation,
   * and answers `deny` when the phone cannot be asked. When Latch itself
   * cannot be reached the verdict is still `no_opinion`, and your
   * application must then not run the action.
   */
  withoutOwnPrompt?: boolean;
}

/** A summary of the change an action would make. */
export interface Diff {
  filesChanged: number;
  insertions: number;
  deletions: number;
  /** The unified diff. */
  text?: string;
}

/** An action an agent wants to take. */
export interface ApprovalRequest {
  agent: Agent;
  /** Name of the tool, such as `bash`. */
  tool: string;
  /** The command line, exactly as it will run. Policy rules match on it. */
  command?: string;
  /** The tool's arguments. */
  args?: unknown;
  /** The directory the action runs in, as an absolute path. */
  directory?: string;
  diff?: Diff;
  /** Set only if you handle the verdict `allow_edited`. Needs `args`. */
  acceptEditedArgs?: boolean;
  /**
   * How long to wait for a decision. Default: 15 minutes; at most 7 days.
   * After it the verdict is `no_opinion`. The user's own approval timeout
   * applies too, and can end the wait earlier with `deny` and the source
   * `timeout`.
   */
  waitMs?: number;
}

/**
 * Where a decision came from. `present`: the user is at the workstation, so
 * the phone was not asked. `no_device`: no phone is paired. `offline`: the
 * relay cannot be reached, or the daemon is stopping. `withdrawn`: the request
 * was withdrawn elsewhere. `cannot_block`: a phone was told and nobody was
 * asked. `unavailable`: Latch could not be asked. `cancelled`: the request was aborted here. A
 * newer daemon may send words that are not in this list.
 */
export type Source =
  | "policy"
  | "phone"
  | "local"
  | "present"
  | "timeout"
  | "offline"
  | "quota"
  | "no_device"
  | "withdrawn"
  | "cannot_block"
  | "unavailable"
  | "cancelled"
  | (string & {});

/**
 * The answer to an approval request.
 *
 * - `allow`: run the action.
 * - `allow_edited`: run it with `args` in place of yours. Only when the
 *   request set `acceptEditedArgs`.
 * - `deny`: do not run it. Give `message` to the agent: it is often an
 *   instruction from the user.
 * - `no_opinion`: Latch has no decision. Do what you would do without Latch.
 *   Never read it as a yes.
 */
export type Decision = {
  source: Source;
  /** Latch's identifier for the request, when it was sent to a phone. */
  eventId?: string;
  /** With the source `unavailable`: what is wrong. */
  error?: LatchUnavailable;
} & (
  | { verdict: "allow" }
  | { verdict: "allow_edited"; args: unknown }
  | { verdict: "deny"; message?: string }
  | { verdict: "no_opinion" }
);

/** Something the user should know that needs no decision. */
export type Notice =
  | {
      kind: "finished";
      outcome: "completed" | "failed" | "cancelled";
      message?: string;
      durationMs?: number;
    }
  | { kind: "attention"; message: string }
  | { kind: "stuck"; reason: "repeat" | "hang" | "budget"; detail: string };

/** A phone paired with this workstation. */
export interface PairedDevice {
  deviceId: string;
  /** Text chosen on the phone. Untrusted. */
  label: string;
  /** `ios`, `android`, `web`, or a word that a newer daemon knows. */
  platform: string;
}

/** A request, from any program, that waits for a decision. */
export interface PendingRequest {
  eventId: string;
  harness: string;
  tool: string;
  /** Untrusted text. */
  command?: string;
  /** `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. */
  riskLevel: string;
  expiresAtUnixMs: number;
}

/** The state of the daemon. */
export interface Status {
  daemonVersion: string;
  relayConnected: boolean;
  /** `on`, `off` or `auto`. */
  awayMode: string;
  /** Whether the daemon considers the user away right now. */
  away: boolean;
  devices: PairedDevice[];
  /** Requests that wait for a decision, from all programs. */
  pending: PendingRequest[];
  /**
   * Whether a request made now would normally be sent to a phone: the user
   * is away, a phone is paired and the relay is connected. A rule can still
   * decide first, and the push quota is not visible here.
   */
  asksPhone: boolean;
}

/**
 * Why Latch cannot be used.
 *
 * - `not_installed`: no sign of Latch: no home directory, and no `latch` or
 *   `latchd` on `PATH`.
 * - `not_running`: Latch is there, its daemon is not running.
 * - `incompatible`: the daemon speaks no protocol version this package knows.
 * - `not_responding`: the daemon did not answer in time.
 * - `not_supported`: there is no local transport on this system yet.
 * - `failed`: anything else; see the message.
 */
export type UnavailableReason =
  | "not_installed"
  | "not_running"
  | "incompatible"
  | "not_responding"
  | "not_supported"
  | "failed";

/** Thrown by `connect`, `check`, `status`, `notify` and `waitForChange`. */
export class LatchUnavailable extends Error {
  readonly reason: UnavailableReason;

  constructor(reason: UnavailableReason, message: string) {
    super(message);
    this.name = "LatchUnavailable";
    this.reason = reason;
  }
}

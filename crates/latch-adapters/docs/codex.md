# Codex adapter: what is verified and what is not

This file records where each fact used by `src/codex/` comes from, which
design was chosen, and what still has to be checked against a real Codex.

**Read this first.** There are four levels of knowledge in this file, and
each statement belongs to one of them:

- **Read in the source.** "Verified in the source" means "the Codex source
  code says so, in the file and at the commit given".
- **Run with a real Codex binary, without an account.** Codex CLI 0.179.0
  was run for everything that does not need a model: its version, its
  feature list, the app-server handshake, how it loads `hooks.json`, how it
  names and trusts a hook, and its generated schemas. Those results are in
  [Checked with a real Codex binary, without an account](#checked-with-a-real-codex-binary-without-an-account).
  Several of them changed the adapter; see
  [What the real binary changed](#what-the-real-binary-changed).
- **Run with a real Codex binary and a script in the place of the model.**
  `codex exec` 0.179.0 called `latch hook codex` in the runs of
  `compat/recipes/openai-codex`. What those runs show, and what they do
  not, is in
  [Run with a real Codex binary and a scripted model](#run-with-a-real-codex-binary-and-a-scripted-model).
- **Not checked.** No signed-in account was available, so **no turn with a
  real model was ever run**, nobody approved Latch's hooks inside Codex,
  and the proxy has never seen a real approval request. Everything of that
  kind is listed under [To verify](#to-verify).

The automated tests drive the code with hand-written payloads, a scripted
stand-in for `codex app-server`, and a stand-in daemon. They do not start
Codex.

## Sources

Two sources were used. The first is the public repository `openai/codex` on
GitHub, at commit `5724afb4a6b58ac06794e1cbae1ab4c633555245` (committed
2026-12-22), read on 2026-12-22. Paths below are relative to `codex-rs/` in
that repository. The second is the Codex CLI 0.179.0 binary itself, as
described above. The binary and the commit are not known to be the same
code; where they were seen to differ, the section on the binary says so.

The official documentation site (`developers.openai.com/codex/...`) could not
be reached from the machine this was written on. The files under `docs/` in
the repository are now only links to that site. So no statement here comes
from the published documentation, and anything the documentation promises
about stability is not known. That is item 1 under [To verify](#to-verify).

| Short name | File |
|:--|:--|
| hooks | `hooks/src/lib.rs`, `hooks/src/events/*.rs`, `hooks/src/engine/*.rs` |
| hook schemas | `hooks/schema/generated/*.schema.json` (generated JSON Schema for hook input and output) |
| hook config | `protocol/src/hooks.rs`, `config/src/hook_config.rs`, `hooks/src/config_rules.rs` |
| approvals | `core/src/tools/approvals.rs`, `core/src/hook_runtime.rs`, `core/src/tools/hook_names.rs` |
| features | `features/src/lib.rs` |
| protocol | `app-server-protocol/src/rpc.rs`, `app-server-protocol/schema/json/*.json`, `app-server-protocol/schema/typescript/**/*.ts` (generated) |
| server | `app-server/src/outgoing_message.rs`, `app-server/src/bespoke_event_handling.rs`, `app-server/tests/suite/v2/turn_start.rs`, `app-server/README.md` |
| tui | `tui/src/chatwidget.rs` |
| transport | `app-server-transport/src/transport/*.rs` |
| daemon | `app-server-daemon/README.md` |
| cli | `cli/src/main.rs` |
| exec | `exec/src/lib.rs` |
| patch | `apply-patch/src/parser.rs` |

## Verified in the source

### Hooks

| Fact | Source |
|:--|:--|
| Codex has lifecycle hooks modelled on Claude Code's. The events are `PreModelRequest`, `PostModelRequest`, `PreToolUse`, `PermissionRequest`, `PostToolUse`, `PreCompact`, `PostCompact`, `SessionStart`, `SessionEnd`, `UserPromptSubmit`, `SubagentStart`, `SubagentStop`, `Stop`, `Interrupt`. There is no `Notification` event. | hooks, `HOOK_EVENT_NAMES` |
| The feature is on by default and marked stable (`Feature::CodexHooks`, key `hooks`, `Stage::Stable`, `default_enabled: true`). | features |
| Hooks are read from `hooks.json` in a configuration folder (`~/.codex/hooks.json` for the user) and from a `[hooks]` table in `config.toml`. When one layer has both, both are loaded and a warning is shown: "prefer a single representation for this layer". | hooks, `engine/discovery.rs` |
| `hooks.json` is `{"description": ..., "hooks": {<Event>: [ {"matcher": ..., "hooks": [handler, ...]} ]}}`. No other top-level key is allowed: the type refuses unknown fields, and a file that does not parse gives no hooks at all. | hook config, `HooksFile` (`deny_unknown_fields`) |
| A command handler is `{"type": "command", "command": "...", "timeout": <seconds>, ...}`. The command line is run by a shell (`<shell> -lc <command>` on Unix). | hook config, `HookHandlerConfig`; hooks, `engine/command_runner.rs` |
| A handler may also have `commandWindows` (also read as `command_windows`). On Windows Codex runs that line in place of `command` when it is there. The shell on Windows is the one named by `COMSPEC`, else `cmd.exe`, started with `/C` and the line. | hook config, `HookHandlerConfig`; hooks, `engine/discovery.rs`, `engine/command_runner.rs` (`default_shell_program`) |
| `timeout` defaults to 600 seconds. No upper limit is applied, except for `SessionEnd` and `Interrupt`. | hooks, `engine/discovery.rs`, `normalize_command_hook` |
| A handler from a user file runs only when it is enabled and its hash equals the `trusted_hash` recorded under `[hooks.state."<key>"]` in the user's `config.toml`. A new or changed handler is "untrusted" or "modified" and is skipped. The key is `<file path>:<event>:<group index>:<handler index>`. Every group of the event is counted, also one with no handlers. | hooks, `engine/discovery.rs` (`hook_trust_status`, the `enabled && ...` check), `lib.rs` (`hook_key`), `config_rules.rs` |
| `--dangerously-bypass-hook-trust` runs hooks without that check. | cli |
| Managed settings can restrict hooks to managed ones (`allow_managed_hooks_only` in `requirements.toml`). | repository `docs/config.md`; hooks, `engine/discovery.rs` |
| A hook that fails, times out or prints something invalid does not block, unless its handler sets `onFailure: "block"`. Latch does not set it. | hooks, `events/common.rs` (`apply_failure_policy`); hook config |
| `permission_mode` in hook input is `bypassPermissions` when the approval policy is `never`, and `default` otherwise. | approvals, `hook_runtime.rs` (`hook_permission_mode`) |

### `PermissionRequest`

| Fact | Source |
|:--|:--|
| It runs "in the approval path, before guardian or user approval UI is shown". | hooks, `events/permission_request.rs` |
| It is raised for shell commands (`tool_name` `Bash`, `tool_input.command` is the command line), input to a running terminal (`write_stdin`), file edits (`apply_patch`, the patch text in `tool_input.command`), MCP tool calls (the tool's hook name, `tool_input` is its arguments), network access (`Bash`, with `description` starting `network-access`), and requests for more permissions (`request_permissions`). | approvals, `tools/approvals.rs` (`permission_request_payload`), `tools/hook_names.rs` |
| Input fields: `session_id`, `turn_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`, `permission_mode`, `tool_name`, `tool_input`, and inside a sub-agent `agent_id` and `agent_type`. | hook schemas, `permission-request.command.input.schema.json` |
| Output: `{"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": {"behavior": "allow" \| "deny", "message": "..."}}}`. Unknown fields are refused. | hook schemas, `permission-request.command.output.schema.json` |
| `allow` approves the action without a prompt. `deny` rejects it, and the message is given to the model as the reason. No output means no decision: the normal approval flow goes on. | approvals, `request_approval_with_user_prompt` |
| `updatedInput`, `updatedPermissions` and `interrupt: true` in the decision are refused ("fail closed"). | hook schemas; hooks, `engine/output_parser.rs` |
| With several handlers, any `deny` wins. | hooks, `events/permission_request.rs` |
| For a managed "human command checkpoint", an `allow` from a hook is ignored and a person is still asked. | approvals, `needs_verdict` |
| Exit code 2 with text on standard error is a denial. Other non-zero exit codes are a failed hook. | hooks, `events/permission_request.rs` |

### `PreToolUse`, `Stop`, `SubagentStop`

| Fact | Source |
|:--|:--|
| `PreToolUse` can stop a call: `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}`. | hooks, `events/pre_tool_use.rs` and its tests |
| `permissionDecision: "allow"` is accepted only together with `updatedInput`, which replaces the tool's input. A plain `allow`, and `ask`, are reported as unsupported and ignored. So `PreToolUse` cannot approve a call that Codex would prompt for. | hooks, `events/pre_tool_use.rs` tests (`permission_decision_allow_without_updated_input_fails_open`, `unsupported_permission_decision_fails_open`) |
| `PreToolUse` input adds `tool_use_id` and optional `review_only`, `parent_tool_use_id`, `tool_target_is_remote`. | hook schemas, `pre-tool-use.command.input.schema.json` |
| `Stop` input has `last_assistant_message` (may be null) and `stop_hook_active`. `SubagentStop` adds `agent_id`, `agent_type`, `agent_transcript_path`. | hook schemas |

### Approval policy and non-interactive runs

| Fact | Source |
|:--|:--|
| `codex exec` is itself an app-server client, and it refuses every approval request it receives ("command execution approval is not supported in exec mode"). So in an `exec` run a `PermissionRequest` hook is the only way an action that needs approval can be approved. | exec, `lib.rs` (`reject_server_request` and the match on `ServerRequest`) |
| `codex exec --dangerously-bypass-approvals-and-sandbox` sets the approval policy to `never`. | exec, `lib.rs` |

### The app-server protocol

| Fact | Source |
|:--|:--|
| Messages are JSON-RPC shaped but without the `"jsonrpc": "2.0"` field: a request has `id`, `method`, optional `params`; a notification has `method`; a response has `id` and `result`; an error has `id` and `error` (`code`, `message`, optional `data`). `id` is a string or an integer. | protocol, `rpc.rs` |
| On standard input and output each message is one line of JSON. The server reads lines with no size limit of its own. When its input ends, it closes the connection and starts shutting down. | transport, `stdio.rs` |
| `codex app-server --listen` accepts `stdio://` (the default), `unix://` or `unix://PATH`, `ws://IP:PORT`, and `off`. The default Unix socket is `<CODEX_HOME>/app-server-control/app-server-control.sock`. | transport, `mod.rs` |
| A client starts with an `initialize` request (`clientInfo`, `capabilities`) and an `initialized` notification. `capabilities.experimentalApi` opts in to experimental methods and fields. The response has `userAgent`, `codexHome`, `platformFamily`, `platformOs`. There is no protocol version number in the handshake. | protocol, `InitializeParams.ts`, `InitializeCapabilities.ts`, `InitializeResponse.ts` |
| Requests the server sends to a client: `item/commandExecution/requestApproval`, `item/fileChange/requestApproval`, `item/permissions/requestApproval`, `item/tool/requestUserInput`, `mcpServer/elicitation/request`, `item/tool/call`, `account/chatgptAuthTokens/refresh`, `attestation/generate`, and the older `execCommandApproval` and `applyPatchApproval`. | protocol, `ServerRequest.ts` |
| Command approval: params `threadId`, `turnId`, `itemId`, `startedAtMs`, optional `approvalId`, `kind` (`command`, `writeStdin`, `humanCommand`), `command`, `cwd`, `reason`, `commandActions`, `networkApprovalContext`, proposed policy amendments. The answer is `{"decision": ...}` with `accept`, `acceptForSession`, `decline`, `cancel`, or one of two objects that also change policy. `decline` lets the turn go on; `cancel` also interrupts the turn. | protocol, `CommandExecutionRequestApprovalParams.json`, `CommandExecutionRequestApprovalResponse.json` |
| File change approval: params `threadId`, `turnId`, `itemId`, `startedAtMs`, optional `reason`, `grantRoot`. The request does not carry the changes. The answer is `{"decision": "accept" \| "acceptForSession" \| "decline" \| "cancel"}`. | protocol, `FileChangeRequestApprovalParams.ts`, `FileChangeApprovalDecision.ts` |
| The older requests answer with `{"decision": "approved" \| "approved_for_session" \| {"denied": {"rejection": "..."}} \| "abort" \| ...}`. `applyPatchApproval` carries the changes in `fileChanges`. | protocol, `ReviewDecision.ts`, `ApplyPatchApprovalParams.ts`, `ExecCommandApprovalParams.ts` |
| The v2 approval answers have no field for a reason. Only the older `denied.rejection` carries text to the model. | protocol, the response schemas |
| A `humanCommand` approval is sent only to clients that initialized with `experimentalApi` and `requiredHumanApproval`; "only `accept`, `decline`, and `cancel` are valid", and it "requires a fresh human decision". | server, `README.md` ("Managed human command checkpoints") |
| A request for a thread is sent, with the same `id`, to every connection subscribed to that thread. The first answer is used. The server then sends `serverRequest/resolved` (`threadId`, `requestId`) to every subscriber, the one that answered included. | server, `outgoing_message.rs` (`send_request_to_connections`, `resolve_server_request`), `bespoke_event_handling.rs` (the `on_..._approval_response` functions); the server's own tests in `tests/suite/v2/turn_start.rs` wait for it after answering |
| An answer to a request that is no longer waiting is logged ("could not find callback") and otherwise ignored. | server, `outgoing_message.rs` (`notify_client_response`) |
| The terminal UI removes its prompt for a request that was resolved elsewhere. | tui, `chatwidget.rs` (`dismiss_app_server_request`) |
| Ids of server requests are integers counted up from a counter in the server. | server, `outgoing_message.rs` (`next_server_request_id`) |
| At this commit the server sends only the current approval requests. `execCommandApproval` and `applyPatchApproval` are still in the schema, but nothing outside the server's tests sends them. | server, `bespoke_event_handling.rs` (`ExecApprovalRequest`, `ApplyPatchApprovalRequest`) |
| A second client can join a running thread with `thread/resume` and is then sent the requests that are still waiting. | server, `README.md` ("Rejoining a running thread"); protocol, `ThreadResumeParams.ts`; server, `replay_requests_to_connection` |
| `turn/completed` carries `threadId` and `turn` with `status` (`completed`, `interrupted`, `failed`, `inProgress`), `error` (an object with a `message` string, or null) and `durationMs`. It does not carry the last message. | protocol, `TurnCompletedNotification.json` |
| The terminal UI is an app-server client too. It uses a server inside its own process, or a shared background app-server ("daemon") over the control socket, or the endpoint given with `--remote ws://...`, `wss://...` or `unix://PATH`. | daemon; cli (`InteractiveRemoteOptions`) |
| `codex app-server proxy --sock PATH` bridges standard input and output to an app-server Unix socket. | cli |
| `codex app-server generate-json-schema` and `generate-ts` write the schema files this adapter's types are based on. | cli |
| The app-server daemon is "experimental and its lifecycle contract may change". | daemon |

### Checked with a real Codex binary, without an account

Everything above was read in the source. The rows below were run instead:
Codex CLI 0.179.0 from the npm package `@openai/codex`, on Linux x86_64, on
2026-12-22, with `CODEX_HOME` set to a new temporary directory. Nobody was
signed in and no sign-in was tried, so in these runs no turn was made: no
model was called, no hook was called and no approval was requested. What
needs a turn is under [To verify](#to-verify), and the turns that were made
with a scripted model are in the next section but one.

| What was run | What happened |
|:--|:--|
| `codex --version` | Standard output is one line, `codex-cli 0.179.0`. With `CODEX_HOME` under the system's temporary directory, a warning about "PATH aliases" goes to standard error first. A caller that reads both streams together would not find the version on the first line. |
| `codex features list` | Has the line `hooks  stable  true`. |
| `codex exec --help` | Lists `--dangerously-bypass-hook-trust` and `--dangerously-bypass-approvals-and-sandbox`. |
| `codex app-server --help` | `--listen` takes `stdio://` (default), `unix://`, `unix://PATH`, `ws://IP:PORT`, `off`. Subcommands: `daemon`, `proxy`, `generate-ts`, `generate-json-schema`. |
| `codex app-server`, then one line `{"id":1,"method":"initialize","params":{"clientInfo":{...}}}` | Starts without an account. Answers in under a second with `{"id":1,"result":{"userAgent":...,"codexHome":...,"platformFamily":"unix","platformOs":"linux"}}`: one line, no `jsonrpc` field, the four fields named above and no others. |
| the same server, after `initialized` | Sends the notifications `configWarning` and `remoteControl/status/changed` before any thread exists. |
| a request with a method that does not exist, with a string `id` | `{"error":{"code":-32600,"message":"Invalid request: unknown variant ..."},"id":"s-3"}`. The `id` keeps its type. |
| closing the server's standard input | The server exits with code 0 in under a second. |
| `hooks/list` with `{"cwds":[<directory>]}`, and a `hooks.json` in `CODEX_HOME` holding the four groups Latch's installer writes | Lists four handlers with `handlerType: "command"`, the command line as written, `timeoutSec` 600, 600, 10 and 10, `source: "user"`, `enabled: true`, `trustStatus: "untrusted"`, and empty `warnings` and `errors`. So the file the installer writes is accepted as it is, and a new handler is not trusted. |
| the `key` and `currentHash` of each listed handler | The key is `<path of hooks.json>:<event>:<group index>:<handler index>` with the event in snake case: `pre_tool_use`, `permission_request`, `stop`, `subagent_stop`. The hash is `sha256:<64 hex digits>`. |
| `[hooks.state."<key>"]` with `trusted_hash = "<currentHash>"` written to `config.toml` | That handler is listed with `trustStatus: "trusted"`. |
| the trusted handler's `timeout` changed from 600 to 599 | `trustStatus: "modified"`. |
| another group put in front of the trusted one, so that it moves from index 0 to 1 | The handler at the new index is `untrusted`, and the other handler, now at the trusted key, is `modified`. Trust belongs to the position and the content together. Adding a group at the end, as the installer does, keeps the keys of the groups already there. Removing a group changes the keys of the groups after it in the same event. |
| `hooks.json` with one more top-level key (`"version": 1`) | No hook from the file is loaded. `warnings` has `failed to parse hooks config <path>: unknown field ...`. |
| `hooks.json` that is not valid JSON | The same: no hooks, and a `failed to parse hooks config` warning. |
| an event name Codex does not have (`Notification`), and an unknown field inside a handler | Accepted without a warning or an error. The unknown event's handlers are not listed. |
| hooks in both `hooks.json` and a `[hooks]` table in `config.toml` | Both are loaded, with the warning `loading hooks from both <path> and <path>; prefer a single representation for this layer`. |
| `codex app-server generate-json-schema --out DIR` and `generate-ts --out DIR` | Both work without an account: 333 schema files and 843 TypeScript files. |
| each file in `tests/fixtures/codex/appserver/` except `future_message.json`, checked against the generated JSON Schema of its message, and as a whole message against `ServerRequest.json`, `ServerNotification.json` or `ClientRequest.json` | All valid. |
| the answers the proxy writes (`accept`, `decline`, `approved`, `{"denied":{"rejection":...}}` under `decision`), checked against the generated response schemas | All valid. A bare `"denied"` is not valid for the older requests; the proxy does not write it. |
| `run_codex_server` in front of the real `codex app-server`, from a throwaway program, with no daemon running | `initialize`, `hooks/list`, the two notifications and the error answer passed through unchanged in both directions. When the front end closed its side the proxy ended with code 0 and logged `ended: ClientClosed`. The server's standard error passed through. |

Not possible with the binary alone: Codex 0.179.0 has no command that prints
the JSON Schemas of hook input and output. The files under
`tests/fixtures/codex/hooks/` could therefore not be checked this way.

### What the real binary changed

Each of these was a fault found by the runs above. Each has a test that
failed before the fix.

| Seen | What the adapter does now |
|:--|:--|
| `turn.durationMs` is a signed 64-bit integer. The adapter read it as unsigned, so one negative value made the whole `turn/completed` notification unreadable, and no `run_complete` was sent. | A field that only describes a message is read leniently everywhere in this crate: a value of the wrong type or out of range counts as missing, and the rest of the message is used. The fields that say which message it is or what is being approved (method, thread id, command, changes) stay strict. A duration that does not fit is left out of the report. |
| A warning can come on standard error before the version. | Version detection reads standard output only (`codex::query_version`); standard error is thrown away. `version_from_output` must be given standard output alone. |
| One extra top-level key in `hooks.json` makes Codex load no hook from the file. | The installer writes only `hooks` at the top level and never adds a key. It refuses to install into a file that has a top-level key other than `description` and `hooks`, and names the key: Codex is already ignoring that file, and removing the user's key is the user's decision. Uninstalling still works on such a file. |
| An event name Codex does not have is ignored without a warning. | The installer holds the list of Codex's 14 event names and checks, as its last step before writing, that every event it added is on it. A test compares the list with the events it registers. |
| Trust belongs to position and content together. | See "Installing" below: Latch's group is always the last one of its event, and nothing else is moved. |

Where the generated schema of 0.179.0 has more than the tables above say.
None of these breaks the adapter, which ignores fields it does not know:

| Message | In the generated schema of 0.179.0 |
|:--|:--|
| `item/commandExecution/requestApproval` params | Also `environmentId`. `itemId`, `startedAtMs`, `threadId` and `turnId` are required. |
| `execCommandApproval` params | `callId`, `command`, `conversationId`, `cwd` and `parsedCmd` are required. |
| `turn/completed`, `turn` | Also `clientTurnId`, `completedAt`, `itemsView`, `rootTurnId`, `startedAt`. `durationMs` is a signed 64-bit integer or null. `error` also has `additionalDetails`, `codexErrorInfo` and `misalignment`. |
| `initialize` params | `clientInfo.version` is required, and `clientInfo` has an optional `title`. `capabilities` also has `explicitGatewayOauth`, `extensions`, `mcpServerOpenaiFormElicitation`, `optOutNotificationMethods` and `requestAttestation`. |
| requests a client can send | 110 methods, `hooks/list` among them. |
| notifications the server sends | 88 methods, among them `hook/started` and `hook/completed`. |

### Run with a real Codex binary and a scripted model

`compat/recipes/openai-codex/recipe.toml` (checked 2026-12-22) records runs
of its script `run.py --scripted-model --all`: Codex CLI 0.179.0 as
`codex exec`, the real `latch hook codex`, `latchd`, a relay on the same
machine, a test phone, and a small server that plays the model and asks for
one command. Codex was set to `approval_policy = "on-request"` with the
read-only sandbox, where a command that writes a file needs approval.

What the recipe records as seen:

- Every automated scenario passed once: `approve-runs`, `deny-blocks`,
  `timeout-falls-back`, `daemon-stopped`, `steer-reaches-model`,
  `bypass-mode`, `run-complete` and `relay-unreachable`. So Codex does call
  the hook in `codex exec`, an answer from the phone decides the command,
  and the end of the run reaches the phone.
- With no answer from Latch, `codex exec` refuses the command by itself, as
  it does without Latch.
- Codex 0.179.0 refuses `approval_policy = "untrusted"`.

What these runs do not show:

- Anything about a real model: whether it asks to leave the sandbox, and
  whether it acts on a denial or on text sent from the phone.
- The step where a person approves the hooks inside Codex. The runs skip it
  with `--dangerously-bypass-hook-trust`.
- The terminal UI, an IDE front end and sub-agents. Only `codex exec` ran.
- The app-server proxy. It was not part of the runs.

The numbered list under [To verify](#to-verify) was written before these
runs and was not gone through again item by item. Items 2 and 4 are settled
for `codex exec` with a scripted model, and open for everything else.

## The design, and why

The blueprint for Latch described the Codex adapter as a JSON-RPC proxy in
front of `codex app-server`, with an MCP gate as a second mode. **That does
not match Codex as it is today.** Codex now has hooks, and one of them,
`PermissionRequest`, exists to answer approval requests. So this adapter has
two parts, and the first is the one to use.

### 1. Hooks: `latch hook codex` (the default)

`latch init` adds `latch hook codex` to `~/.codex/hooks.json` for four
events:

| Event | What the hook does |
|:--|:--|
| `PermissionRequest` | Sends a `gate` to `latchd`. `allow` and `deny` are printed. `ask` prints nothing, so Codex shows its own prompt. |
| `PreToolUse` | Acts only when `permission_mode` is `bypassPermissions`. Sends a `gate`; `deny` is printed, an approval with changed arguments is printed as `allow` with `updatedInput`, anything else prints nothing. |
| `Stop` | Sends `run_complete` with the last message. |
| `SubagentStop` | Sends `run_complete`, with the message starting `Subagent <type> finished`. |

Why hooks and not the proxy:

- The hook is inside Codex. It is called the same way from the terminal UI,
  from `codex exec` and under any front end, whether Codex was started by the
  user or by another tool. A proxy only sees a Codex that was started through
  it.
- In `codex exec` it is the only way to approve anything: `exec` refuses
  approval requests itself.
- A denial from the hook carries text to the model, so steering works. The
  current app-server approval answers have no reason field.
- Nothing has to stay running, and nothing sits in the path of Codex's other
  traffic. If the hook breaks, one approval falls back to Codex's prompt.
- The feature is marked stable in the source. The app-server gains
  experimental methods often and has no version number to negotiate.

Capabilities sent with each `gate`:

| | `can_block` | `can_steer` | `can_edit_args` | `can_cancel` |
|:--|:--|:--|:--|:--|
| `PermissionRequest` | yes | yes | no: Codex refuses `updatedInput` here | no: Codex refuses `interrupt` here |
| `PreToolUse` (bypass mode) | yes | yes | yes | no |

Events from the hook carry `adapter: "A1"` (hook-native), `harness: "codex"`.

Decisions made in the hook:

- **`PreToolUse` is ignored outside bypass mode.** In that mode Codex never
  raises `PermissionRequest`, so `PreToolUse` is the one place a call can be
  stopped, and the daemon is told `bypass_mode: true`. In the other modes
  gating both events would send the same call to the phone twice, because a
  `PreToolUse` hook cannot approve. The cost: outside bypass mode Latch sees
  only the actions Codex wants approval for, not every tool call, so a Latch
  `deny` rule does not stop a command that Codex's own rules let through. The
  hook process still starts for every tool call and exits at once.
- **`ask` prints nothing.** Codex then goes on to its own reviewer or prompt.
- **Failing open.** Every failure ends with exit code 0 and no output. In
  bypass mode that means a call Latch could not decide runs without anyone
  being asked, as with Claude Code.
- **An approval with changed arguments from `PermissionRequest` is printed as
  a denial** with an explanation. Codex would refuse the answer otherwise,
  and running the unchanged action would run something the user did not
  approve.
- **`review_only` calls are not gated.** The field's exact meaning was not
  traced; the hook does nothing when it is true.
- **One odd field does not cost the call.** A field of the hook input that
  only describes the call, with a value of the wrong type, is treated as
  missing. `hook_event_name`, `tool_name` and `tool_input` are read
  strictly; when one of them cannot be read the hook does nothing.
- **Patches.** For `apply_patch` the patch text is sent in `args`, not as
  `command`, and the files and changed lines are counted into `diff`. The
  hunks themselves are not put into `diff`.
- **Timeouts.** The gate hooks get `"timeout": 600`, Codex's default written
  out, and the hook's own deadline is 590 seconds. The others get
  `"timeout": 10` and a 6 second deadline.
- **The log** is the same file as for Claude Code, with the component
  `codex`. It never holds commands, arguments, reasons or message text.

Installing:

- The installer writes `hooks.json` only, with the shared JSON settings code:
  key order kept, a backup named `hooks.json.latch-backup` before the first
  change, replacement in one step. `config.toml` is never written, so no TOML
  editor is needed.
- **Only what Codex loads is written.** The top level gets `hooks` and
  nothing else. A file with a top-level key other than `description` and
  `hooks` is refused with a message that names the key, because Codex loads
  no hook from such a file and Latch will not delete what the user wrote.
  Event names are checked against Codex's list before the file is written.
- **Positions.** Codex names a hook by its position in the file
  (`<path>:<event>:<group index>:<handler index>`) when it records the
  user's review. So:
  - Install puts Latch's group **last** in each event. Groups already there
    keep their index, their name and their review. An older Latch group
    that is not last is brought up to date where it is, not moved.
  - Uninstall removes Latch's group, and the event when nothing is left in
    it, and changes nothing else: no group is reordered, and a group the
    user left empty stays.
  - **The case that remains:** a group the user adds *after* Latch's in
    the same event. Removing Latch's group lowers the index of each such
    group by one, Codex sees them as new, and the user has to approve them
    again. Latch cannot avoid this without leaving something behind in the
    file. `uninstall` reports these in `Change::moved_user_hooks`, as
    `<Event> group <n>` with the index they had, so the caller can tell
    the user which hooks to approve again. Checked with 0.179.0 only as
    far as the table above goes (a moved handler is listed as `untrusted`);
    what the user is then shown was not seen.
- **Windows.** An install on Windows also writes `commandWindows`:
  `"<path of latch.exe>" hook codex`, quoted for `cmd.exe`. A path with a
  `"`, a `%` or a control character is refused, because no quoting makes
  those safe in a `cmd.exe /C` line. An install on another system leaves a
  `commandWindows` that is already there alone. Nothing here was run on
  Windows; see item 11 under [To verify](#to-verify).
- **The user has to approve the hooks in Codex before they run.** Codex
  skips a user hook whose hash is not recorded as trusted. Latch does not
  write that record itself: the review is Codex's safety check and the
  decision is the user's. `install` returns `needs_review: true` whenever it
  added or changed a handler. Changing the path of the `latch` binary
  changes the hash, so the hooks have to be approved again.
- `detect` reports `toml_hooks: true` when `config.toml` appears to define
  hooks. Codex then warns about hooks in two places. The check is a line
  scan for a `[hooks.<Event>]` header, not a TOML parser.
- `detect` does not start Codex. `codex::query_version` does, on request,
  with a deadline, and reads standard output only.
- The home directory is found the same way for every adapter
  (`system::home_dir`): `HOME` first, except on Windows, where
  `USERPROFILE` comes first because only some shells there set `HOME`.

### 2. The app-server proxy: `latch codex-server`

For a Codex where the hooks cannot be used (an older version, hooks turned
off, or managed settings that allow managed hooks only), Latch can sit
between a front end and `codex app-server`:

```text
front end  <-- lines of JSON -->  latch codex-server  <-- lines of JSON -->  codex app-server
```

The front end is configured to start `latch codex-server -- codex app-server`
instead of `codex app-server`. Latch starts Codex itself; it is a wrapper,
not something that attaches to a running session. The library function is
`codex::appserver::run_codex_server`; `run_proxy` is the same without the
child process.

What it does:

- Every line is passed on as the bytes that were read, in order, in both
  directions. Lines are looked at, never rewritten. From most lines only
  `id` and `method` are read; unknown methods and fields, and lines that are
  not JSON at all, pass like any other.
- An approval request from the server (`item/commandExecution/requestApproval`,
  `item/fileChange/requestApproval`, `execCommandApproval`,
  `applyPatchApproval`) is passed on to the front end **and** sent to
  `latchd` as a `gate`. The first answer wins:
  - the front end answers first: its answer is passed on, and Latch's later
    answer is dropped;
  - `latchd` answers `allow` or `deny` first: the proxy writes the answer to
    the server, and drops the front end's answer to that request if one
    still comes;
  - `latchd` answers `ask`, fails, or is too slow: nothing happens, and the
    front end's prompt stays the only way to answer.
- **The answer to the server is the only line the proxy writes itself.** It
  writes nothing of its own to the front end. The front end learns that its
  prompt is no longer needed from the `serverRequest/resolved` notification
  Codex sends after any answer, which passes through like every other line.
- `turn/completed` is passed on and also reported as `run_complete`
  (`completed`, `failed`, or `cancelled` for an interrupted turn). The
  notification has no last message, so the report has none either, except
  the error message of a failed turn.
- Traffic never waits for `latchd`. Each question runs on its own thread, at
  most 32 at once; an approval beyond that is left to the front end.
- A line longer than 4 MiB is passed on in pieces without being looked at,
  so memory stays bounded. An approval request that long is therefore left
  to the front end.
- One odd field does not cost the message. In an approval request, a
  `cwd`, `reason`, `turnId` or `itemId` of the wrong type is treated as
  missing and the question is still sent to `latchd`. The command, the
  changes and the thread id are not treated that way: when one of those
  cannot be read, Latch does not ask about something it cannot describe,
  and the front end's prompt is the only way to answer.
- A request id is free again once it was answered. When the server sends
  any new request, approval or not, with an id Latch answered earlier, the
  front end's reply to the new request is passed on. (Codex counts its ids
  up, so this is not expected from Codex itself.)
- When the app-server closes, the proxy ends. When the front end closes, the
  app-server's input is closed, what it still writes is passed on for up to
  5 seconds, and it is given 10 more seconds to exit before it is stopped.
  The wrapper returns the app-server's exit code.
- The app-server's error output is passed through untouched.

Answers the proxy writes:

| Request | `allow` | `deny` |
|:--|:--|:--|
| the two current requests | `{"decision": "accept"}` | `{"decision": "decline"}`: the turn goes on, and no text reaches the model |
| the two older requests | `{"decision": "approved"}` | `{"decision": {"denied": {"rejection": "<reason>"}}}` |

An approval with changed arguments is answered as a denial, as in the hook.

Capabilities sent with each `gate` from the proxy: `can_block` yes;
`can_steer` only for the two older requests, whose answer can carry text;
`can_edit_args` no; `can_cancel` yes. When the user stops the run on the
phone, the next request is answered `cancel`, or `abort` for the older ones,
which interrupts the turn. Neither carries text. Events carry
`adapter: "A2"`, and `tool` is `Bash` or `apply_patch`, the names the hooks
use, so one policy rule covers both parts. The thread id is the session id.
`launched_by` is the name the front end gives in `initialize`.

Not gated by the proxy, on purpose:

- `kind: "humanCommand"`: Codex asks for a fresh decision by a person at a
  capable client. Latch leaves it to the front end.
- `kind: "writeStdin"`, `item/permissions/requestApproval`,
  `item/tool/requestUserInput`, `mcpServer/elicitation/request`: these are
  not "may this command run" questions, and their answers need more than
  allow or deny.
- `acceptForSession` and the policy-changing answers are never sent by
  Latch.

Known limits:

- When the front end answers first, the proxy does not take its question
  back from `latchd`. The phone keeps showing the approval until it is
  answered or times out, and that late answer is used for nothing. The
  ACP and MCP bridges take a question back by closing the connection it is
  on (`bridge::daemon::withdraw`), and this proxy could do the same. It
  does not yet.
- A current file change request says nothing about the change, so the phone
  is asked "apply a file change" with the reason only.
- A current denial carries no text to the model. To steer, use the hooks.
- With the older requests, nothing tells the front end that Latch answered.
  Its prompt stays open until the turn moves on, and an answer given there
  is dropped. Whether Codex versions that sent those requests also sent
  `serverRequest/resolved` was not checked.

**Do not use both parts for the same Codex.** The hook is asked first; an
action it left to the user would then reach the proxy and be sent to the
phone a second time.

## Alternatives that were rejected

- **Proxy only, as in the blueprint.** It misses every Codex not started
  through the proxy, including the terminal UI with its in-process server and
  every `codex exec` run, and it cannot steer with the current approval
  answers.
- **Attaching to the shared app-server as a second client.** The source shows
  it is possible: join the thread with `thread/resume`, receive the same
  approval requests, answer first. It was not built because it only works
  when the user's Codex uses the shared background server (the terminal UI
  falls back to a server inside its own process), the daemon is marked
  experimental, joining a thread needs the thread id from somewhere, and
  `thread/resume` takes parameters that can change the thread's settings. The
  hook covers the same sessions with none of that.
- **The MCP gate (`latch mcp-gate`) for Codex.** MCP tool calls that need
  approval already raise `PermissionRequest`, so the hook covers them.
- **`notify` in `config.toml`.** The older `notify` program is still called
  at the end of a turn (`hooks/src/legacy_notify.rs`), with the payload as a
  command-line argument. It cannot block anything, and the `Stop` hook gives
  the same information, so it is not used.
- **Writing the hook's trust record for the user.** It would make the
  install one step shorter, and it would defeat the review Codex asks for.
- **Writing hooks into `config.toml`.** `hooks.json` is the format Codex
  shares with Claude Code and needs no TOML editing. If a user keeps hooks in
  `config.toml`, Codex shows a warning; `detect` reports that case.

## To verify

Each of these needs a real Codex with a signed-in account, or the published
documentation. What could be run without an account is under
[Checked with a real Codex binary, without an account](#checked-with-a-real-codex-binary-without-an-account),
and what was run with a script in the place of the model is under
[Run with a real Codex binary and a scripted model](#run-with-a-real-codex-binary-and-a-scripted-model).

1. **To verify:** what the published documentation says about hooks and the
   app-server, and what it promises about their stability. Only the source
   was read.
2. **To verify:** the hook is called at all: `PermissionRequest` for a
   command that needs approval in the terminal UI, in `codex exec`, under an
   IDE front end, and inside a sub-agent; `PreToolUse` with
   `permission_mode: "bypassPermissions"` when the approval policy is
   `never`.
3. **To verify:** how the user reviews and approves a new hook in Codex (the
   screen or command), what Codex shows while a hook is not yet approved, and
   whether an `exec` run says that it skipped one. Checked without an
   account: a new handler is listed as `untrusted` by `hooks/list`, and a
   `trusted_hash` in `config.toml` makes it `trusted`. Not checked: that an
   untrusted handler is skipped in a turn, and what the user is shown.
4. **To verify:** an `allow` from the hook runs the action with no prompt, a
   `deny` message reaches the model in a form it acts on, and printing
   nothing leads to the normal prompt.
5. **To verify:** `"timeout": 600` is honoured for the full ten minutes, and
   what the terminal UI shows while the hook waits. Whether the user can
   cancel the wait.
6. **To verify:** how the `Bash` hook's `command` looks for the different
   shell tools Codex has (a plain command line is assumed), and the names
   Codex gives MCP tools in hook input.
7. **To verify:** `updatedInput` from `PreToolUse` must be a JSON object.
   The adapter refuses anything else.
8. **To verify:** the meaning of `review_only` in `PreToolUse` input.
9. **To verify:** with an automatic reviewer configured ("guardian"), an
   `ask` from Latch goes to that reviewer and not to the user. The adapter
   treats both as "Codex decides".
10. **To verify:** `Stop` fires at the end of every turn, also in `exec`,
    and not when the user interrupts.
11. **To verify:** the hook command is run with a shell that understands the
    POSIX quoting the installer uses. **To verify (Windows):** everything.
    The Windows code is only compiled and linted for that target, never
    run. In particular: that Codex on Windows takes `commandWindows` and
    runs it with `cmd.exe /C` as the source says, that the quoted path
    survives that, and that the hook's standard input reaches `latch.exe`.
12. Checked with 0.179.0: `codex --version` prints `codex-cli 0.179.0` as
    the first line of standard output, and a warning, when there is one,
    goes to standard error. **To verify:** the same for other versions and
    for builds that are not from npm.
13. **To verify (proxy):** front ends that start `codex app-server` over
    standard input and output can be pointed at another command, and keep
    working behind the proxy. Checked without an account: the handshake and
    a `hooks/list` request pass through the proxy to a real app-server and
    back unchanged. Not checked: any real front end, and any turn.
14. **To verify (proxy):** front ends other than the terminal UI dismiss
    their approval prompt when they receive `serverRequest/resolved` for a
    request they did not answer themselves. The source shows the server
    sends it and the terminal UI acts on it; other front ends were not
    looked at.
15. **To verify (proxy):** `cancel` interrupts the turn, and `decline` lets
    it go on, as the schema's descriptions say.
16. **To verify (proxy):** `item/fileChange/requestApproval` does not carry
    the changes. The proxy sends the gate with the reason only. Whether the
    changes can be taken from the `item/started` notification of the same
    item was not looked at.
17. **To verify (proxy):** which Codex versions send `execCommandApproval`
    and `applyPatchApproval`, and whether they send `serverRequest/resolved`
    afterwards. The proxy's handling of those two is built from the schema
    alone.
18. **To verify:** the `latch` binary keeps unwinding panics. With
    `panic = "abort"` a bug would end the hook with a signal, which Codex
    reports as a failed hook; the action would still go to Codex's prompt.

## Sample payloads

Nothing in `tests/fixtures/codex/` was captured from a running Codex. Every
file was written by hand. The files in `appserver/`, except
`future_message.json`, were then checked against the JSON Schema that Codex
0.179.0 generates, and all are valid. The files in `hooks/` could not be
checked that way.

"From the schema" means every field name and value type is in the generated
schema or type named, at the commit above. The values are invented, and the
combination of optional fields is a guess.

### `hooks/`: hook input

| File | Event | Status |
|:--|:--|:--|
| `permission_request_bash.json` | `PermissionRequest`, `Bash` | From the schema (`permission-request.command.input`); `tool_input` keys from `approvals.rs` |
| `permission_request_apply_patch.json` | `PermissionRequest`, `apply_patch` | From the schema; patch format from `apply-patch/src/parser.rs` |
| `permission_request_mcp_subagent.json` | `PermissionRequest`, an MCP tool, inside a sub-agent | From the schema; the tool name's form is assumed |
| `pre_tool_use_bash.json` | `PreToolUse`, default mode | From the schema (`pre-tool-use.command.input`) |
| `pre_tool_use_bash_bypass.json` | `PreToolUse`, `bypassPermissions` | From the schema |
| `stop.json` | `Stop` | From the schema (`stop.command.input`) |
| `subagent_stop.json` | `SubagentStop` | From the schema (`subagent-stop.command.input`) |
| `session_start.json` | `SessionStart`, which the adapter ignores | Assumed: only the common fields were checked |

### `appserver/`: app-server messages

| File | Message | Status |
|:--|:--|:--|
| `command_approval.json` | `item/commandExecution/requestApproval` | From the schema (`CommandExecutionRequestApprovalParams.json`) |
| `command_approval_human.json` | the same, `kind: "humanCommand"` | From the schema |
| `file_change_approval.json` | `item/fileChange/requestApproval` | From the schema (`FileChangeRequestApprovalParams.ts`) |
| `exec_command_approval_v1.json` | `execCommandApproval` | From the schema (`ExecCommandApprovalParams.ts`) |
| `apply_patch_approval_v1.json` | `applyPatchApproval` | From the schema (`ApplyPatchApprovalParams.ts`, `FileChange.ts`) |
| `turn_completed.json` | `turn/completed` | From the schema (`TurnCompletedNotification.json`); `items` left empty |
| `initialize.json`, `initialize_response.json` | the handshake | From the schema (`InitializeParams.ts`, `InitializeResponse.ts`) |
| `permissions_approval.json` | `item/permissions/requestApproval`, which the proxy passes on untouched | From the schema (`PermissionsRequestApprovalParams.json`) |
| `future_message.json` | a request with a method and fields that do not exist | Invented, to test that unknown traffic passes through |

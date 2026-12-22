# ACP adapter (`latch acp-wrap`): what is verified and what is not

This file records where each fact used by `src/acp/` comes from, which design
was chosen, and what still has to be checked against a real editor and a real
agent.

**Read this first.** "Verified" below means "the protocol's own repository
says so, in the file and at the commit given". Nothing in this adapter has
been run against a real editor or a real agent: none was available when it
was written. The tests drive the code with the protocol documentation's
example messages, hand-written messages, a scripted stand-in agent, and a
stand-in daemon. Everything that needs a real editor or agent is listed under
[To verify](#to-verify).

The Agent Client Protocol (ACP) is how a code editor talks to a coding agent
that runs as a child process. `latch acp-wrap -- <agent command>` is started
by the editor in the agent's place and sits between the two.

## Sources

| Short name | What | Commit or version | Read on |
|:--|:--|:--|:--|
| spec | `agentclientprotocol/agent-client-protocol` on GitHub: `docs/protocol/v1/`, `docs/protocol/v2/`, `docs/rfds/`, `docs/get-started/` | `5ae7a2a51d74f0856c2d4264db21bd23ef3c93fd` | 2026-12-22 |
| schema | the same repository: `schema/v1/schema.json`, `schema/v2/schema.json` and their `schema.unstable.json` | same commit; published as the crate `agent-client-protocol-schema` 1.26.1 | 2026-12-22 |
| zed | `zed-industries/zed` on GitHub: `crates/agent_servers/src/acp/v1.rs`, `crates/acp_thread/src/acp_thread.rs`, `docs/src/ai/external-agents.md` | `f8d55a03a6e2e625a8e26b69aee45035e07a6e0f` | 2026-12-22 |

The protocol's web site (`agentclientprotocol.com`) could not be reached from
the machine this was written on. Its pages are built from `docs/` in the spec
repository, which is what was read. Zed is the only editor whose source was
read. What other editors do is not known.

## Verified in the sources

### Transport and framing

| Fact | Source |
|:--|:--|
| ACP is JSON-RPC 2.0, UTF-8. Messages carry `"jsonrpc": "2.0"`. | spec, `v1/transports.mdx`, `v1/overview.mdx` |
| The defined transport is the agent's standard input and output. The editor starts the agent as a child process. Each message is one line; a message must not contain a line break. The agent may write logs to standard error. Neither side may write anything else to the two streams. | spec, `v1/transports.mdx` |
| A transport over HTTP is a proposal (RFD), not part of the protocol. | spec, `docs/rfds/streamable-http-websocket-transport.mdx` |
| Request ids are a string or a whole number. Each side chooses the ids of its own requests. | schema, `RequestId` |

### Versions and `initialize`

| Fact | Source |
|:--|:--|
| The version is one whole number. The editor sends the latest version it supports in `initialize`; the agent answers with the same number, or with the latest it supports. | spec, `v1/initialization.mdx` |
| Version 1 is stable. Version 2 exists and is called a Preview: "ready to build on, and it is not frozen". | spec, `v2/migration.mdx` |
| Version 1: the request has `clientInfo` (`name`, `title`, `version`); the response has `protocolVersion`, `agentCapabilities`, and an optional `agentInfo` of the same shape. | spec, `v1/initialization.mdx`; schema |
| Version 2: the same information is in `info` in both the request and the response, and capabilities are in `capabilities`. | spec, `v2/initialization.mdx` |
| `clientInfo` and `agentInfo` are what each side says about itself and should not be used for security decisions. | spec, `v1/security.mdx` |

### Permission requests

| Fact | Source |
|:--|:--|
| The agent asks with a request, `session/request_permission`. | spec, `v1/tool-calls.mdx` |
| Version 1 params: `sessionId`, `toolCall`, `options`. `toolCall` has the shape of a tool call update: only `toolCallId` is required; `title`, `kind`, `status`, `name`, `content`, `locations`, `rawInput`, `rawOutput` are optional. The specification's own example carries `toolCallId` and nothing else. | spec, `v1/tool-calls.mdx`; schema, `RequestPermissionRequest`, `ToolCallUpdate` |
| Each option has `optionId`, `name` and `kind`. The kinds are `allow_once`, `allow_always`, `reject_once`, `reject_always`. | spec, `v1/tool-calls.mdx`; schema, `PermissionOptionKind` |
| The response is `{"outcome": {"outcome": "selected", "optionId": "..."}}` or `{"outcome": {"outcome": "cancelled"}}`. It has no field for text. | schema, `RequestPermissionResponse`, `RequestPermissionOutcome` |
| Version 2 params: `sessionId`, `title` (required), `description`, `subject`, `options` (at least one). `subject` is `{"type": "tool_call", "toolCall": {...}}`, or `{"type": "command", "command", "cwd", ...}`, or absent. Option kinds added later start with `_` when they are custom. In version 2, `cancelled` also covers "declined", and the agent must not go ahead after it. | spec, `v2/tool-calls.mdx`; schema v2 |
| An editor may answer a permission request by itself from the user's settings, without showing a prompt. | spec, `v1/tool-calls.mdx` ("Clients MAY automatically allow or reject permission requests according to the user settings") |
| Automatic approval should not rely on the title or the option names alone; in version 2, a request without a subject, or with one the editor does not know, should not be approved automatically unless the user allows everything. | spec, `v2/tool-calls.mdx`, "Security" |

### Tool calls

| Fact | Source |
|:--|:--|
| Tool calls are reported with `session/update` notifications whose `update.sessionUpdate` is `tool_call` (new) or `tool_call_update` (change). | spec, `v1/tool-calls.mdx` |
| Kinds: `read`, `edit`, `delete`, `move`, `search`, `execute`, `think`, `fetch`, `switch_mode`, `other`. Statuses: `pending`, `in_progress`, `completed`, `failed`. | schema, `ToolKind`, `ToolCallStatus` |
| `rawInput` is "raw input parameters sent to the tool". Its shape is the agent's own. | schema |
| Version 1 diff content: `{"type": "diff", "path", "oldText", "newText"}`. Version 2 diff content: `{"type": "diff", "changes": [{"operation", "path", "oldPath"?}], "patch": {"format": "git_patch", "text"}?}`. | spec, `v1/tool-calls.mdx`, `v2/tool-calls.mdx` |

### The end of a turn

| Fact | Source |
|:--|:--|
| Version 1: a turn is the request `session/prompt`. It ends when the agent answers that request with `stopReason`: `end_turn`, `max_tokens`, `max_turn_requests`, `refusal` or `cancelled`. | spec, `v1/prompt-turn.mdx` |
| Version 2: the response to `session/prompt` only carries `messageId`. Foreground work is reported with a `session/update` whose `sessionUpdate` is `state_update` and whose `state` is `running`, `requires_action`, `idle` or `unknown`. `idle` carries the `stopReason`, which can also be `error`. An `idle` update may be sent again as a snapshot. | spec, `v2/prompt-lifecycle.mdx`, `v2/migration.mdx` |

### Cancellation

| Fact | Source |
|:--|:--|
| The editor stops a turn with the notification `session/cancel` (`sessionId`). It must then answer every pending permission request of that turn with the `cancelled` outcome. | spec, `v1/prompt-turn.mdx`, `v1/tool-calls.mdx` |
| Either side may send the notification `$/cancel_request` (`requestId`) to say that it no longer needs the answer to one of its own requests. Acting on it is optional. A receiver that acts on it still answers the request, with a result or with error `-32800`. | spec, `v1/cancellation.mdx`; schema v1 (the method is in the stable schema) |
| Version 2 says about permission requests: when the agent cancels one with `$/cancel_request`, the editor should dismiss the prompt and answer with the `cancelled` outcome. | spec, `v2/tool-calls.mdx` |
| `session/close` also stops the work of a session. | schema v1 |

### Who speaks it

Listed in the spec repository (`docs/get-started/clients.mdx`,
`docs/get-started/agents.mdx`) at that commit. None was tried.

- Editors: Zed, JetBrains IDEs (AI Assistant), Neovim (agentic.nvim,
  avante.nvim, CodeCompanion), Emacs (agent-shell), and others.
- Agents, with the command that starts them in ACP mode: the Claude Agent SDK
  through the `claude-agent-acp` adapter, Codex through a `codex-acp` adapter,
  Gemini CLI (`gemini --acp`), GitHub Copilot CLI (`copilot --acp --stdio`),
  OpenCode (`opencode acp`), Augment (`auggie --acp`), and many more.

### What Zed does (read in its source, not observed)

| Fact | Source |
|:--|:--|
| A custom agent is configured in `settings.json` under `agent_servers`, with `"type": "custom"`, `command`, `args` and `env`. | zed, `docs/src/ai/external-agents.md` |
| For a version 1 agent, Zed watches for `$/cancel_request` on a permission request. When it comes, Zed resolves its prompt as cancelled, marks the tool call as cancelled locally, and answers the request with error `-32800`. For a version 2 agent it answers with the `cancelled` outcome. | zed, `v1.rs` (`handle_request_permission`), `acp_thread.rs` (`cancel_permission_request`) |
| That local "cancelled" mark is cleared by the next status the agent reports for the tool call. | zed, `acp_thread.rs` (`apply_reported_status`) |
| A tool call update for an id Zed has not seen creates the tool call. | zed, `acp_thread.rs` (`upsert_tool_call_patch`) |

## The design, and why

```text
editor  <-- lines of JSON -->  latch acp-wrap  <-- lines of JSON -->  agent
                                     |
                                   latchd  --> phone
```

`acp-wrap` starts the agent command, connects the editor's pipes to it, and
passes every line through as the bytes it read. It never rewrites a line.
Lines that are not JSON, methods it does not know, and lines too long to look
at (over 4 MiB) pass like any other. The agent's standard error is not
touched. The exit code is the agent's.

It acts on one message: `session/request_permission` from the agent.

### What the daemon is asked

For each permission request, one `gate` operation:

| Field | Value |
|:--|:--|
| `agent.adapter` | `A4` |
| `agent.harness` | The agent's name from its `initialize` response (`agentInfo.name`, or `info.name` in version 2), reduced to safe characters. `acp` until it is known. The caller can fix it in `ProxyEnv::harness`. |
| `agent.version` | The agent's version from the same place. |
| `agent.session_id` | The ACP `sessionId` of the request. |
| `agent.launched_by` | The editor's name from the `initialize` request. |
| `agent.repo_name`, `agent.worktree` | From the session's directory: `cwd` of `session/new`, `session/load` or `session/resume`. |
| `action.tool` | The tool call's `name` when the agent gives one. Otherwise a name for its `kind` that the policy rules know: `execute` gives `shell`, `read` gives `read`, `edit` gives `edit`, `delete` gives `delete`, `move` gives `move_file`, `search`, `fetch`, `think` and `switch_mode` give themselves, anything else gives `other`. |
| `action.command` | Version 2: the `command` of a command subject. Version 1: for kind `execute`, `rawInput.command` when it is a string or a list of strings. Never the title. |
| `action.args` | The `rawInput` object as it is, so that rules find commands and paths where they look for them, plus one key, `_acp`, with `toolCallId`, `kind`, `title`, `description`, `locations`, `diffs`, and `rawInput` when it is not an object. |
| `action.cwd` | The command subject's `cwd`, or the session's directory. |
| `diff` | Counts from the diff content: files, added and removed lines. An estimate. |
| `capabilities` | `can_block` and `can_cancel`. See below. |

Reading `rawInput.command` as the command line is a convention of the agents
whose tool input is known to the author, not part of the protocol. An agent
that names the field differently gets no `command`, and the policy sees the
whole `rawInput` in `args` instead.

### What ACP lets Latch do

| Capability | Value | Why |
|:--|:--|:--|
| `can_block` | true | Latch selects a `reject_once` option, or answers `cancelled`. |
| `can_steer` | **false** | The answer selects an option. It has no field for text, so words from the user cannot reach the agent. A denial with a reason is delivered as a plain rejection. |
| `can_edit_args` | false | The answer cannot change the tool call. An approval that comes with changed arguments is treated as a denial, because running the unchanged action would not be what was approved. |
| `can_cancel` | true | When the user stops the run on the phone, the agent is sent `session/cancel` for the session, and then `cancelled` for every open permission request of it. The editor's prompts for those are taken back with `$/cancel_request`. The editor learns of the stop from the agent, when the turn ends. |

### How a verdict becomes an answer

- `allow`: the first option of kind `allow_once`. If the agent offers none,
  Latch does not answer and the editor's prompt decides.
- `deny`: the first option of kind `reject_once`. If the agent offers none,
  the `cancelled` outcome, after which the agent must not go ahead.
- `ask`, no daemon, an error, the deadline: no answer from Latch. The editor's
  prompt decides.
- Latch never selects `allow_always` or `reject_always`. Those change what
  the agent does later without asking, which a single approval on a phone
  does not mean.

### Who answers first

The request goes to the daemon and, after a short hold, to the editor.

1. **Latch decides during the hold.** The agent gets Latch's answer. The
   editor is never sent the request, so it shows no prompt. It is sent a
   `session/update` with `sessionUpdate: "tool_call_update"` carrying what the
   request said about the tool call, so that it knows as much as it would
   have.
2. **The hold ends, or the daemon says `ask` or cannot be reached.** The
   request is passed to the editor unchanged. Both are now asked.
3. **Latch decides after that.** The agent gets Latch's answer. The editor is
   sent `$/cancel_request` for the request, which is how the protocol lets a
   requester take a request back. Whatever the editor then answers to that
   request, a result or an error, is dropped, so the agent gets one answer.
4. **The editor answers first.** Its answer passes through, and the question
   to the daemon is withdrawn so the phone stops showing it.

The hold is 250 ms (`ProxyEnv::early_answer_window`; zero turns it off).
During it the proxy does not read further output of the agent, so the order
of messages is kept. An agent that waits for the answer writes nothing in
that time anyway.

**Is there a way to make the editor's prompt go away?** Yes, but an optional
one: `$/cancel_request`. The protocol does not oblige an editor to act on it.
Zed does, at the commit read. An editor that ignores it keeps showing a
prompt for an action that was already decided; when the user then clicks,
that answer is dropped. This is the least confusing behaviour available:
nothing else in the protocol can close a prompt, and answering the editor's
request for it is not possible.

### When a rule may answer without the editor

A rule that says `allow` answers the agent at once and the editor shows no
prompt. That is what a rule is for, it is what the other adapters do, and the
protocol itself lets an editor answer from the user's settings. Two limits
keep it safe and unsurprising:

- **A rule never approves what it cannot see.** The specification's own
  example of a permission request has a tool call id and nothing else. If a
  request has no `rawInput`, no command, no file location and no diff, an
  `allow` that comes from a rule (`decided_by: policy`) is not used: the
  editor's prompt decides. A person's approval on the phone or the desktop is
  used, because that person was shown the same little and chose. A rule's
  `deny` is always used.
- **Only `allow_once` is selected**, never `allow_always`.

The editor still sees every tool call: the agent reports them with
`session/update`, and Latch adds the update described above.

### Withdrawing a question

One function does this: `withdraw` in `src/bridge/daemon.rs`. Today it
closes the connection the `gate` is waiting on. The daemon withdraws the
event of a `gate` whose caller went away (see the head of
`latch-daemon/src/server.rs`), so the phone stops showing it. When the local
protocol has an explicit `withdraw` operation, that call goes into this
function. See [Wanted from the local protocol](#wanted-from-the-local-protocol).

Because a blocked `latch_client::Client::call` cannot be interrupted from
another thread, the `gate` call of this adapter is written directly on the
socket with the request and response types of `latch-proto`.

### Cancelled turns

When the editor sends `session/cancel` or `session/close`, Latch ends its part
in every open permission request of that session and withdraws the questions.
An approval that arrives later must not start anything. Requests the editor
already has are answered by the editor, as the protocol tells it to. A request
still held back is answered `cancelled` by the proxy, right after the cancel
notification has been passed on, because the editor does not know about it.

When the agent takes a permission request back with `$/cancel_request`, the
question is withdrawn and the notification is passed on.

### The end of a turn

The daemon is told with `notify` and `run_complete`:

- Version 1: when the agent answers a `session/prompt` request. `end_turn`
  is `completed`, `cancelled` is `cancelled`, any other reason and an error
  response are `failed` with a short message.
- Version 2: at the first `idle` state update after `running` or
  `requires_action`.

### Failing open

No daemon, a daemon that is slow, answers with an error, sends something that
cannot be read, or closes the connection: the request goes to the editor and
nothing else changes. A permission request that cannot be read, or that comes
when 32 are already waiting, is left to the editor. A panic while looking at
a line passes the line on. Under a protocol version higher than 2 the proxy
only passes traffic through.

### Hand-written messages, not the schema crate

There is an official Rust crate for the message types,
`agent-client-protocol-schema` (1.26.1 on 2026-12-22), and an SDK,
`agent-client-protocol`. Neither is used:

- The proxy must pass bytes through unchanged. It reads a handful of
  messages and writes three small ones. Typed round trips are exactly what it must not
  do.
- It must keep working when a field is added or a kind is new. The lenient
  shapes in `src/acp/protocol.rs` ignore what they do not know.
- The crate brings `schemars`, `serde_with` and more, and is released almost
  weekly. Version 2 is behind an unstable feature flag in it.

The cost is that the shapes here can drift from the protocol. The fixtures
taken from the specification guard the parts that are used.

## Alternatives that were rejected

- **The proxy-chain proposal** (`docs/rfds/proxy-chains.mdx`:
  `proxy/initialize`, `proxy/successor`, a "conductor"). It is the protocol's
  own idea of a component between editor and agent, but it is an unstable
  proposal and needs an editor or conductor that supports it.
- **Passing every request to the editor first and only racing.** Then a rule
  could never spare the user a prompt, and on an editor that ignores
  `$/cancel_request` every decision by rule would leave a stale prompt.
- **Not passing the request to the editor at all while Latch is asked.** The
  user at the keyboard would wait for a phone that may be in another room.
- **Steering by sending a `session/prompt` in the user's name.** It would
  start a new turn with words the editor never showed. `can_steer` is false
  instead.
- **Selecting `allow_always` for a rule that always allows.** The rule lives
  in Latch. Telling the agent to stop asking would take later actions out of
  Latch's sight.
- **Changing the request before passing it on** (for example, removing
  options). Every line is passed unchanged, so that a fault in Latch can only
  remove Latch.

## Known limits

- Only actions the agent asks permission for are seen. An agent running in a
  mode that does not ask sends no `session/request_permission`, and nothing in
  the protocol tells the proxy so. `bypass_mode` is always reported `false`.
- Words from the user do not reach the agent (see `can_steer`).
- The harness name is what the agent says about itself.
- If an agent reuses a request id for a new permission request right after
  Latch answered the old one, and the editor's late answer to the old one is
  still on its way, that answer is taken for the new request. Ids are counted
  up by every implementation known to the author.
- What the proxy remembers about a request id (that it is a prompt whose
  answer ends a turn, that Latch answered it) is dropped when a new request
  with the same id is seen from the same side. An answer to the new request
  is then read for what it is, and passed on.
- One odd field does not cost the message. A title, a description, a list
  of options, a working directory or a version of the wrong type is treated
  as missing, and the permission request is still sent to `latchd`. The
  session id and the tool call of a permission request are not treated that
  way: when they cannot be read, the request is left to the editor.
- ACP's `elicitation/create` (the agent asks the user for information) is not
  a permission request and passes through.
- Version 2 is a preview. What is handled is what the documentation said at
  the commit above.

## Using it

The command line belongs to the `latch` binary, not to this crate. The
library entry point is `acp::run_acp_wrap(stdin, stdout, command, &env)`.

In Zed, following its documentation for custom agents (not tried):

```json
{
  "agent_servers": {
    "my-agent (Latch)": {
      "type": "custom",
      "command": "latch",
      "args": ["acp-wrap", "--", "my-agent", "--acp"],
      "env": {}
    }
  }
}
```

## Wanted from the local protocol

- The `withdraw` operation takes an `event_id`, which the adapter learns only
  from the `gate` outcome: exactly what it does not have while the gate is
  pending. So the bridge withdraws by closing the connection the `gate` is
  on, which the protocol documents. A key chosen by the caller in `gate`
  would let `withdraw` be used here.
- `latch_client::Client` has no way to give up a call from another thread.
  With one, the socket code in `src/bridge/daemon.rs` can go.

## To verify

With a real editor and a real agent:

1. A permission request passes through unchanged and the editor's prompt
   works as without Latch, with and without `latchd` running.
2. Approve on the phone while the editor shows its prompt: the agent goes
   ahead, the prompt closes, and the tool call does not stay marked as
   cancelled. Read in Zed's source; not observed. Other editors are unknown.
3. An editor that ignores `$/cancel_request`: what the stale prompt looks
   like, and that clicking it does no harm.
4. A rule allows within the hold: the editor shows the tool call running
   without a prompt, and the synthetic `tool_call_update` does not show up
   twice or out of order.
5. A rule or the phone denies: what the agent does after `reject_once`, and
   after the `cancelled` outcome when it offers no `reject_once`.
6. Which agents put a command under `rawInput.command`, and as a string or a
   list. Which send `name`. Which send no `rawInput` at all (those are never
   approved by a rule).
7. The 250 ms hold is not felt when the user is at the keyboard and `latchd`
   answers `ask`. The daemon answers `ask` at once, so the hold should end at
   once.
8. `session/cancel` while a request waits: the editor answers `cancelled`,
   the phone's card disappears.
9. Closing the editor's connection ends the agent, and the agent's exit code
   reaches the editor.
10. The daemon notices the closed connection on macOS. Its own notes say
    this was checked on Linux only.
11. A version 2 editor and agent: the request shapes, and the `state_update`
    that ends a turn.
12. Windows: the adapter is compiled and linted for it and was never run
    there. The question to the daemon goes through `latch_client` on
    Windows, which cannot be interrupted: a question that is taken back is
    marked and its late answer is not used, but the daemon is not told
    until its own wait ends, so the phone can keep showing it.

## Sample messages

`tests/fixtures/acp/` holds the messages the tests use.
`tests/fixtures/acp/README.md` says for each file whether it is an example
from the specification (with the commit) or was written by hand. None was
captured from a running editor or agent.

# MCP adapter (`latch mcp-gate`): what is verified and what is not

This file records where each fact used by `src/mcp/` comes from, which design
was chosen, and what still has to be checked against a real MCP client and a
real MCP server.

**Read this first.** "Verified" below means "the protocol's own repository
says so, in the file and at the commit given". Nothing in this adapter has
been run against a real MCP client or a real MCP server: none was available
when it was written. The tests drive the code with the specification's
example messages, hand-written messages, a scripted stand-in server, and a
stand-in daemon. Everything that needs a real client or server is listed
under [To verify](#to-verify).

The Model Context Protocol (MCP) is how an application that runs a model (the
client) uses tools offered by a separate program (the server).
`latch mcp-gate -- <server command>` is started by the client in the server's
place, starts the server, and asks `latchd` before a tool call reaches it.

## Sources

One source was used: the repository `modelcontextprotocol/modelcontextprotocol`
on GitHub at commit `fb2bcf7ed6be7c262d60b4323690b08d08b8c1ad`, read on
2026-12-22. "spec" below is `docs/specification/<revision>/` in it, and
"schema" is `schema/<revision>/schema.ts`.

The protocol's web site (`modelcontextprotocol.io`) could not be reached from
the machine this was written on. Its specification pages are built from the
files that were read.

No source of any MCP client was read. How clients write their server
configuration is therefore **not verified**; see
[Wrapping a server by hand](#wrapping-a-server-by-hand).

## Verified in the sources

### Revisions

| Fact | Source |
|:--|:--|
| The revisions are named by date: 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25, 2026-07-28. The newest at that commit is 2026-07-28. There is also a `draft`. | spec directory names; spec `2026-07-28/changelog.mdx` |
| Up to 2025-11-25 a connection starts with an `initialize` request. Its params carry `clientInfo`, its result carries `serverInfo`, both with `name` and `version`. | spec `2025-11-25/basic/lifecycle.mdx` |
| 2026-07-28 has no `initialize`. Every request carries `_meta` with `io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities` and optionally `io.modelcontextprotocol/clientInfo`. A result may carry `_meta["io.modelcontextprotocol/serverInfo"]`. A client can ask what the server supports with `server/discover`. | spec `2026-07-28/basic/index.mdx`, `2026-07-28/server/discover.mdx`; schema 2026-07-28 |
| In 2026-07-28 every result has a `resultType`: `complete`, or `input_required`. | spec `2026-07-28/basic/index.mdx` |
| In 2026-07-28 a server that needs something from the user (elicitation) or from the client no longer sends a request. It answers with an `input_required` result, and the client sends the original request again, under a new id, with `inputResponses` and `requestState`. | spec `2026-07-28/basic/patterns/mrtr.mdx`, `2026-07-28/client/elicitation.mdx` |
| Up to 2025-11-25, elicitation is a request from the server to the client, `elicitation/create`. | spec `2025-11-25/client/elicitation.mdx` |

### Transport

| Fact | Source |
|:--|:--|
| Two standard transports: standard input and output of a server the client starts as a child process ("stdio"), and Streamable HTTP. | spec `2026-07-28/basic/transports/` |
| On stdio each JSON-RPC message is one line and must not contain a line break. The server may write logs to standard error. Neither side may write anything else to the two streams. | spec `2026-07-28/basic/transports/stdio.mdx` |
| In 2026-07-28 the server must not write JSON-RPC requests to its standard output. | same |
| To shut down, the client closes the server's standard input, waits, and then stops the process. | spec `2025-11-25/basic/lifecycle.mdx` |
| JSON-RPC batches (several messages in one array) were added in 2025-03-26 and removed in 2025-06-18. | spec `2025-03-26/changelog.mdx`, `2025-06-18/changelog.mdx` |
| A request id is a string or a number, never null. | schema, `RequestId` |

### Tools

| Fact | Source |
|:--|:--|
| `tools/list` returns `tools`, each with `name`, `inputSchema` and optional `title`, `description`, `outputSchema`, `annotations`. The list is paged: the request may carry `cursor`, the result may carry `nextCursor`. | spec `2025-11-25/server/tools.mdx`, `server/utilities/pagination.mdx` |
| `annotations` has `title` and four hints: `readOnlyHint` (false when absent), `destructiveHint` (true when absent), `idempotentHint` (false when absent), `openWorldHint` (true when absent). | schema, `ToolAnnotations` |
| "Clients MUST consider tool annotations to be untrusted unless they come from trusted servers." | spec `2026-07-28/server/tools.mdx` |
| `tools/call` has params `name` and an optional object `arguments`. | schema, `CallToolRequestParams` |
| The result has `content` (a list of blocks, for example `{"type": "text", "text": "..."}`), an optional `structuredContent`, and an optional `isError`. | schema, `CallToolResult` |
| There are two kinds of failure. A protocol error is a JSON-RPC error and means the request itself was wrong. A tool execution error is a normal result with `isError: true`; clients give it to the model so that it can change course. | spec `2026-07-28/server/tools.mdx`, "Error Handling" |
| The server tells the client that its tools changed with `notifications/tools/list_changed`. | spec `2025-11-25/server/tools.mdx` |
| The server's name in `serverInfo` should not be relied on to tell servers apart. | spec `2026-07-28/server/tools.mdx` |

### Cancellation, progress, timeouts

| Fact | Source |
|:--|:--|
| A request is cancelled with the notification `notifications/cancelled` (`requestId`, optional `reason`). On stdio the client must send it to cancel. | spec `2026-07-28/basic/patterns/cancellation.mdx`, `basic/transports/stdio.mdx` |
| The receiver should stop the work and send no response. The sender should ignore a response that still arrives. A cancellation for an unknown or finished request may be ignored. | spec `2026-07-28/basic/patterns/cancellation.mdx` |
| Senders should have a timeout for every request and cancel when it passes. A progress notification may reset it. | same, "Timeouts" |
| Progress is reported with `notifications/progress` for a `progressToken` the request carried in `_meta`. | spec `2026-07-28/basic/patterns/progress.mdx` |

## The design, and why

```text
client  <-- lines of JSON -->  latch mcp-gate  <-- lines of JSON -->  server
                                     |
                                   latchd  --> phone
```

`mcp-gate` starts the server command and connects the client's pipes to it.
Every line except a `tools/call` request is passed on as the bytes that were
read, in the order they were read, in both directions. That is what keeps
everything else working without the gate knowing it: the handshake and
capabilities of any revision, notifications, progress, pagination, resources,
prompts, requests from the server, and methods that do not exist yet. The
server's standard error is not touched. The exit code is the server's.

### What happens to a tool call

A `tools/call` request is held back. The gate asks the daemon on a separate
thread and goes on passing other traffic, so a slow decision delays only its
own call, and answers come back in any order.

| The daemon says | The gate |
|:--|:--|
| `allow` | sends the request to the server, as the bytes that were read. |
| `allow` with changed arguments | sends the request with `params.arguments` replaced. The line is written again from its parsed form, so the order of its keys may change. |
| `deny` | does not send it. Answers the client with a result that has `isError: true` and the reason as text. |
| `ask` | sends the request. See below. |
| nothing: not running, an error, too slow | sends the request (fails open). |

A refusal looks like this to the client:

```json
{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"User feedback via Latch: use the staging database"}],"isError":true}}
```

It is a tool result marked as an error, not a JSON-RPC error, because that is
the kind of failure the specification says a client gives to the model. The
text says who decided: a rule ("Blocked by the user's Latch policy: ..."), the
user ("The user denied this action via Latch."), or the user's own words
("User feedback via Latch: ..."), which is how steering text reaches the
model. When the request names a protocol revision in `_meta` (2026-07-28 and
later), the result also carries `"resultType": "complete"`.

**Why `ask` runs the call.** `ask` means "let the usual prompt decide". The
gate has no prompt. If the client has one of its own for MCP tools, it showed
it before it sent the call. So by the time the gate sees the call, the usual
prompt has already said yes, or there is none.

### `--fail-closed`

By default the gate never breaks a tool because Latch is missing. With
`--fail-closed` (`GateEnv::fail_closed`) it is the other way around: **a call
runs only when the daemon answered `allow`.**

| Situation | Default | `--fail-closed` |
|:--|:--|:--|
| `ask` | call is sent | refused with an error result |
| No daemon, daemon error, deadline (10 minutes) | call is sent | refused with an error result |
| More than 32 calls waiting, or a second call with the id of a waiting one | call is sent without asking | refused with an error result |
| A `tools/call` whose params cannot be read (no `name`, `arguments` not an object, a key given twice) | passed on without asking | refused with JSON-RPC error `-32602` |
| A line that is not one readable message: not JSON, a batch, an unreadable `id`, a key of the envelope given twice | passed on | refused with JSON-RPC error `-32700` or `-32600` and `"id": null` |
| A line longer than 4 MiB | passed on without being looked at | thrown away, refused with `-32600` and `"id": null` |
| A `tools/call` sent as a notification (no id) | passed on | dropped |

Note what the first row means: with `--fail-closed`, a user who is at the
keyboard, for whom the daemon would normally answer `ask`, gets every call
refused unless a rule allows it or the daemon is set to send everything to the
phone. This reading of "fail closed" was chosen because the other one ("`ask`
still runs") leaves a call running that nobody approved, which is what the
switch is there to prevent. It should be reviewed with the daemon's rules in
mind.

Everything that is not a tool call passes in both modes.

### What the daemon is asked

For each call, one `gate` operation:

| Field | Value |
|:--|:--|
| `agent.adapter` | `A4` |
| `agent.harness` | The client's name: `clientInfo.name` from `initialize`, or from the request's `_meta` in 2026-07-28, reduced to safe characters. `mcp` until it is known. `GateEnv::harness` fixes it. |
| `agent.session_id` | Made up once per run of the gate (`mcp-<process id>-<start time>`), or `GateEnv::session_id`. MCP has no session on stdio. |
| `agent.repo_name`, `agent.worktree`, `action.cwd` | From the directory the gate was started in. Clients usually start servers in the project directory, but not always. |
| `action.tool` | `mcp__<server>__<tool>`. |
| `action.args` | The call's `arguments` as they are, so that rules find commands and paths where they look for them, plus one key, `_mcp`. |
| `capabilities` | `can_block`, `can_steer`, `can_edit_args`. Not `can_cancel`: MCP has no message that stops the client's turn. |

**The server's name.** It is the one given on the command line (`--name`,
`GateEnv::server_name`). Without it, it is the first name the server gives
about itself (`serverInfo.name`), and `unknown` before that. Characters other
than letters, digits, `_` and `-` become `_`. A rule that names a server
should not depend on what that server says about itself, so `--name` should
always be given. The form `mcp__<server>__<tool>` is the one Claude Code uses
for MCP tools; the Claude Code adapter of this crate sends the same form.

**The hints.** `_mcp` looks like this:

```json
{"server": "files", "tool": "delete_file", "listed": true,
 "annotations": {"destructiveHint": true, "readOnlyHint": false}}
```

`annotations` are the hints from the server's last `tools/list` result, only
the ones it gave. `listed` is `false` when the tool was not in that list, and
absent when no list has passed yet. The first page of a list replaces what
was known, later pages add to it.

The hints are the server's own claims, and the specification says not to
trust them. Nothing in this adapter treats a call as safer because of them:
every call is asked about, whatever the hints say. They are passed on so that
a person sees them and a rule can use them to be stricter (for example: "a
tool that claims `destructiveHint`, or claims nothing, goes to the phone").
A rule that relaxes on `readOnlyHint: true` trusts the server; that is the
rule writer's choice. The policy crate does not read `_mcp` today.

### Cancellation

A `notifications/cancelled` for a call that is waiting for a decision ends
the wait: the question to the daemon is withdrawn, the call is never sent, no
response is written, and the server sees neither message. A cancellation for
anything else passes through. A cancellation that arrives after the call was
sent reaches the server after the call.

Withdrawing uses the same function as the ACP adapter; see `docs/acp.md`,
"Withdrawing a question".

### Limits

- Lines longer than 4 MiB (`GateEnv::max_inspect_bytes`) are not kept in
  memory. From the server they are copied through in pieces.
- At most 32 calls wait at once (`GateEnv::max_pending_calls`). Each holds its
  request line, so the gate holds at most about 128 MiB of requests.
- Hints are kept for at most 4096 tools.
- What the gate remembers about a request id from the client (for example
  that it is a `tools/list` whose answer carries hints) is dropped when the
  client sends a new request with the same id, so the answer to the new
  request is not read as something else.
- An odd `_meta` in a tool call is treated as missing and the call is still
  sent for a decision. Hints are stricter on purpose: an `annotations`
  object with one hint of the wrong type is ignored as a whole, which
  leaves the tool with the cautious defaults.
- A call waits at most 10 minutes (`GateEnv::gate_deadline`).

### Ends

When the server closes its output, the gate ends. When the client closes its
side, the server's input is closed, waiting calls are dropped and their
questions withdrawn, and what the server still writes is passed on for up to
5 seconds. The server then has 10 seconds to exit before it is stopped.

## What is out of scope, and what is not done

- **Streamable HTTP.** A server reached over HTTP is not started by the client
  as a command, so there is nothing to wrap. Gating it would need an HTTP
  proxy with its own handling of sessions, streams and authorization. Not
  built.
- **Elicitation.** The gate does not answer or change elicitation. Up to
  2025-11-25 it is a request from the server that passes through. In
  2026-07-28 it is part of a result, which also passes through.
- **Calls that are sent again.** In 2026-07-28 a client answers an
  `input_required` result by sending the same `tools/call` again under a new
  id. The gate sees a new call and asks again, so the user may be asked twice
  for one action.
- **Tasks.** A 2025-11-25 call that asks to run as a task gets a plain error
  result when refused, not a task.
- **Keeping the client waiting.** Clients have timeouts for requests, often
  around a minute. A call that waits for a phone longer than that is cancelled
  by the client; the gate then drops it and withdraws the question. The gate
  sends no progress notifications of its own to stretch the timeout.
- **Other requests.** Reading a resource or getting a prompt is not asked
  about. Only tool calls change things.
- **`mcp::install`.** There is no helper that edits a client's configuration,
  because there is no one format and none was verified. See below.

## Things to know

- **Do not gate twice.** If the client is a harness that already has a Latch
  hook (Claude Code, Codex), its hook asks about MCP tool calls too. Wrapping
  the server as well asks twice. Use `mcp-gate` for clients that have no hook.
- **What the gate protects against.** It checks what the model asks a server
  to do. It does not defend against a client or server that is itself
  hostile: without `--fail-closed`, a message the gate cannot read passes
  through, and a server can claim any name or hints.
- **Standard output belongs to the protocol.** The gate writes nothing to it
  but protocol lines. Its own diagnostics go to the Latch log, without tool
  arguments.

## Wrapping a server by hand

**Documentation-derived and not verified.** The file names and shapes below
are written from the author's memory of each product's documentation. No
client's source or current documentation could be read while this was
written. Check them against the product before relying on them.

The change is always the same: where the configuration names the command that
starts the server, put `latch mcp-gate --name <server> --` in front of it.

A configuration with `command` and `args` (Claude Code's `.mcp.json`, Claude
Desktop's `claude_desktop_config.json`, Cursor's `mcp.json`, all under
`mcpServers`; VS Code's `mcp.json` under `servers`):

```json
{
  "mcpServers": {
    "files": {
      "command": "latch",
      "args": ["mcp-gate", "--name", "files", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/work/project"]
    }
  }
}
```

A configuration in TOML (Codex's `config.toml`):

```toml
[mcp_servers.files]
command = "latch"
args = ["mcp-gate", "--name", "files", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/work/project"]
```

Environment variables set for the server in the configuration are inherited
by the server, because the gate passes its environment on.

The command line belongs to the `latch` binary, not to this crate. The
library entry point is `mcp::run_mcp_gate(stdin, stdout, command, &env)`;
`--name` is `GateEnv::server_name` and `--fail-closed` is
`GateEnv::fail_closed`.

## Alternatives that were rejected

- **Answering a refused call with a JSON-RPC error.** Clients treat that as a
  broken request and may not show it to the model, so the model would not
  learn why, or that it should try something else.
- **Being an MCP server of its own that calls the real server as a client.**
  The gate would have to understand, and keep up with, every part of every
  revision. Passing bytes through keeps a fault in Latch from changing
  anything but tool calls.
- **Lowering risk from `readOnlyHint`.** The server writes its own hints.
- **Hiding tools from `tools/list`.** A denied tool would vanish for the
  model with no explanation, and the list would have to be rewritten.
- **Answering a cancelled call with an error.** The specification says a
  cancelled request gets no response.
- **Sending progress notifications while waiting** to stop the client's
  timeout. It would put words in the server's mouth, and only works when the
  request carried a progress token.

## Wanted from the rest of Latch

- A place for hints in the `gate` action (for example `ActionInput.hints`), so
  that the policy crate can read MCP annotations to raise risk, never to lower
  it, without parsing `args._mcp`.
- See also "Wanted from the local protocol" in `docs/acp.md`.

## To verify

With a real MCP client and a real MCP server:

1. Wrap one server in one client's configuration: the client lists the tools
   and calls them as before, with and without `latchd` running.
2. Deny a call: the client shows the error text to the model, and the model
   reacts to it. Check that the client does not treat the result as a broken
   server.
3. Deny with words from the phone: the words reach the model.
4. Approve with changed arguments: the server gets the changed arguments.
5. Let a call wait for the phone longer than the client's request timeout:
   what the client does, that the gate sees `notifications/cancelled`, and
   that the phone's card disappears.
6. Start a client in a directory other than the project: what repository the
   event shows.
7. The tool name `mcp__<server>__<tool>` matches what Claude Code shows for
   the same server when `--name` is the name in its configuration, including
   for names with characters other than letters, digits, `_` and `-`.
8. A server and client that speak 2026-07-28: no `initialize`, `_meta` on
   every request, `resultType` on the refusal, and a call that is sent again
   after `input_required`.
9. A client that still sends batches (2025-03-26): they pass through without
   being asked about, and are refused with `--fail-closed`.
10. `--fail-closed` with the daemon's real rules: whether refusing on `ask`
    is workable when the user is at the keyboard.
11. The configuration shapes under "Wrapping a server by hand".
12. The daemon notices the closed connection on macOS. Its own notes say
    this was checked on Linux only.
13. Windows: the adapter is compiled and linted for it and was never run
    there. The question to the daemon goes through `latch_client` on
    Windows, which cannot be interrupted: when the client cancels a call,
    the daemon is not told until its own wait ends.

## Sample messages

`tests/fixtures/mcp/` holds the messages the tests use.
`tests/fixtures/mcp/README.md` says for each file whether it is an example
from the specification (with the revision and commit) or was written by hand.
None was captured from a running client or server.

# ACP sample messages

None of these files was captured from a running editor or agent.

"Spec" means the message is an example from the protocol's own
documentation in `agentclientprotocol/agent-client-protocol`, at commit
`5ae7a2a51d74f0856c2d4264db21bd23ef3c93fd` (read 2026-12-22), under
`docs/protocol/`. The example project directory of the documentation was
replaced by `/work/project` in all of them. "Assumed" means the message was written by
hand: its shape follows the JSON Schema (`schema/v1/schema.json`,
`schema/v2/schema.json`) at the same commit, and its content is made up.

Protocol version 1 (stable):

| File | Origin |
|:--|:--|
| `initialize.json` | Spec, `v1/initialization.mdx`. |
| `initialize_response.json` | Spec, `v1/initialization.mdx`. |
| `session_new.json` | Spec, `v1/session-setup.mdx`. |
| `session_new_response.json` | Spec, `v1/session-setup.mdx`. |
| `session_prompt.json` | Spec, `v1/prompt-turn.mdx`, with the second content block left out. |
| `session_prompt_response.json` | Spec, `v1/prompt-turn.mdx`. |
| `tool_call.json` | Spec, `v1/prompt-turn.mdx`. |
| `request_permission.json` | Spec, `v1/tool-calls.mdx`. It says nothing about the action but the tool call's id. |
| `request_permission_execute.json` | Assumed. A request as an agent that describes its action might send it: `kind`, `title`, `status`, and `rawInput` with a `command` string. The key `command` inside `rawInput` is a convention, not part of the protocol. |
| `request_permission_edit.json` | Assumed. An edit with `locations`, a `diff` content block and `rawInput`. Its id is a string. |
| `session_cancel.json` | Spec, `v1/prompt-turn.mdx`. |
| `future_message.json` | Made up: a method that does not exist, to test that unknown messages pass. |

Protocol version 2 (a preview at that commit, not frozen):

| File | Origin |
|:--|:--|
| `initialize_v2.json` | Spec, `v2/initialization.mdx`. |
| `initialize_response_v2.json` | Spec, `v2/initialization.mdx`. |
| `request_permission_v2_command.json` | Put together from two spec examples in `v2/tool-calls.mdx`: the envelope of the full request and the params of the `command` subject example. |
| `session_prompt_response_v2.json` | Spec, `v2/prompt-lifecycle.mdx`. |
| `state_update_running_v2.json` | Spec, `v2/prompt-lifecycle.mdx`. |
| `state_update_idle_v2.json` | Put together from the spec's `idle` update in `v2/prompt-lifecycle.mdx` and the envelope of the `running` example, with a shorter `background` list. |

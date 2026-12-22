# MCP sample messages

None of these files was captured from a running MCP client or server.

"Spec" means the message is an example from the protocol's own
documentation in `modelcontextprotocol/modelcontextprotocol`, at commit
`fb2bcf7ed6be7c262d60b4323690b08d08b8c1ad` (read 2026-12-22), under
`docs/specification/<revision>/`. "Assumed" means the message was written
by hand: its shape follows `schema/<revision>/schema.ts` at the same commit,
and its content is made up.

Revision 2025-11-25:

| File | Origin |
|:--|:--|
| `initialize.json` | Spec, `basic/lifecycle.mdx`, with the `tasks` capability and some optional fields of `clientInfo` left out. |
| `initialize_response.json` | Spec, `basic/lifecycle.mdx`, with the `tasks` capability and some optional fields of `serverInfo` left out. |
| `initialized.json` | Spec, `basic/lifecycle.mdx`. |
| `tools_list.json` | Spec, `server/tools.mdx`, without the cursor. |
| `tools_list_response.json` | The first tool is the spec's example from `server/tools.mdx` without `icons` and `execution`. Its `annotations`, and the two other tools, are assumed. |
| `tools_list_page2.json` | Spec, `server/tools.mdx`, with the cursor of the first page. |
| `tools_list_page2_response.json` | Assumed. |
| `tools_call.json` | Spec, `server/tools.mdx`, with another id. |
| `tools_call_response.json` | Spec, `server/tools.mdx`, with another id. |
| `tools_call_delete.json` | Assumed. A call with a string id and a progress token. |
| `cancelled.json` | Spec, `basic/utilities/cancellation.mdx`, with the id of `tools_call.json`. |
| `elicitation_create.json` | Spec, `client/elicitation.mdx`. A request from the server to the client. |
| `future_message.json` | Made up: a method that does not exist, to test that unknown messages pass. |

Revision 2026-07-28:

| File | Origin |
|:--|:--|
| `discover_2026.json` | Spec, `server/discover.mdx`. |
| `discover_2026_response.json` | Spec, `server/discover.mdx`. |
| `tools_call_2026.json` | Assumed: the spec's `tools/call` example with the `_meta` of the `server/discover` example added, as the revision requires for every request. |

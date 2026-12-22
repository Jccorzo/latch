<!-- expected -->
Latch sits on the connection between {{name}} and the agent. For ACP it answers the agent's permission requests; for MCP it stands in front of the servers whose tools need approval. Actions that do not go over that connection are not expected to reach Latch.
<!-- setup -->
1. Install Latch and run `latch init`.
2. Run `latch pair` and scan the code with your phone.
3. For ACP, change the agent command in the settings of {{name}} to `latch acp-wrap -- <agent command>`. For MCP, add `latch mcp-gate` as a server.
4. Start {{name}} again.
5. Run `latch away on`, ask the agent to run a harmless command, and look for the request on your phone.

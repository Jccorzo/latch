<!-- expected -->
Latch sits on the connection between {{name}} and the agent. For ACP it answers the agent's permission requests; for MCP it stands in front of the servers whose tools need approval. Actions that do not go over that connection are not expected to reach Latch.
<!-- setup -->
Neither the ACP proxy nor the MCP gate can be started yet, so there is nothing to set up.
<!-- planned -->
- For ACP, the agent command in the settings of {{name}} becomes `latch acp-wrap -- <agent command>`.
- For MCP, the command that starts a server becomes `latch mcp-gate --name <server> -- <server command>`.

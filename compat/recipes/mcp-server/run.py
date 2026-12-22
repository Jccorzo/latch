#!/usr/bin/env python3
"""Runs the lab's scenarios against an MCP server behind `latch mcp-gate`.

No agent and no model takes part: `client.py` makes one tool call. See
recipe.toml and --help.
"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "_lib"))
from recipe import PROBE, Tool, main  # noqa: E402


class McpServer(Tool):
    id = "mcp-server"
    name = "MCP filesystem server"
    adapter = "A4"
    program = "mcp-server-filesystem"
    latch_command = ("mcp-gate", "--", "true")
    generic = True
    model = "none"
    checks = ("approve-runs", "deny-blocks", "daemon-stopped", "timeout-falls-back", "edit-args", "relay-unreachable")
    # The server has no configuration. It may only write to the directory it is given.
    config_env = {"XDG_CONFIG_HOME": ".config"}
    gated = False

    def version_command(self, program):
        return [sys.executable, HERE / "client.py", "version", program, "."]

    def install(self, lab):
        self.gated = True

    def command(self, lab, prompt, bypass):
        gate = [lab.bin / "latch", "mcp-gate", "--name", "files", "--"] if self.gated else []
        return [sys.executable, HERE / "client.py", "write", lab.project / PROBE, *gate, lab.program, lab.project]


if __name__ == "__main__":
    sys.exit(main(McpServer()))

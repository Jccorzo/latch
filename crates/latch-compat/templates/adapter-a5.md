<!-- expected -->
Approvals come from the hooks of the agents that run in the panes of {{name}}. A bridge adds the desktop alerts of {{name}} itself: while you are away, an alert is sent on to the phone.
<!-- setup -->
1. Build and install Latch from source, as `docs/install.md` says.
2. Connect the agents that run in the panes, not {{name}} itself. Claude Code: run `latch init`. Codex: add `latch hook codex` to its `hooks.json`. OpenCode, Pi and omp: run the installers in `integrations/`.
3. Start `latchd`, run `latch pair` and scan the code. There is no released phone app; `latch-testphone` answers from a terminal.
4. Open a new pane in {{name}} and start the agent there.
5. Run `latch away on`, ask the agent to run a harmless command, and look for the request.
<!-- planned -->
- The bridge that sends on the alerts of {{name}} itself.

<!-- expected -->
The agent calls a Latch hook before it uses a tool. The hook waits for the answer and passes it back, and the text of a reply is given to the model as the reason. If Latch gives no answer, the agent is expected to ask in its own way. This relies on {{name}} starting an agent that has hooks and loads the user's normal hook settings.
<!-- setup -->
1. Build and install Latch from source, as `docs/install.md` says.
2. Connect the agent. Claude Code: run `latch init`. Codex: add `latch hook codex` to its `hooks.json`. OpenCode: run the installer in `integrations/opencode`. Other agents cannot be connected yet.
3. Start `latchd`, run `latch pair` and scan the code. There is no released phone app; `latch-testphone` answers from a terminal.
4. Start {{name}} again, so that new sessions read the hooks.
5. Run `latch away on`, ask the agent to run a harmless command, and look for the request.
<!-- planned -->
- `latch init` sets up the other agents as well. The hooks for Gemini CLI, Qwen Code, Copilot CLI, Crush, Goose, Factory Droid and Cursor are written as library code; no command runs them.

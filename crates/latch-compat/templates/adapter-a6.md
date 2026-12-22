<!-- expected -->
Latch runs the command-line tool inside a terminal it controls and looks for questions on the screen. This is the least exact of the adapters, because a screen can be misread. A question it does not know is sent to the phone as "the agent is waiting" and is never answered automatically.
<!-- setup -->
1. Build and install Latch from source, as `docs/install.md` says.
2. Start `latchd`, run `latch pair` and scan the code. There is no released phone app; `latch-testphone` answers from a terminal.
3. Start the tool through Latch: `latch-pty-run --name <name> -- <command>`. With `--type-answers`, Latch types your answer to a question it knows.
4. Run `latch away on`, ask the agent to run a harmless command, and look for the request.
<!-- planned -->
- `latch run` takes the place of `latch-pty-run`.

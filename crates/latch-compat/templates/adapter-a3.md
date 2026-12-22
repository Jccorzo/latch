<!-- expected -->
An extension for Pi and omp receives each tool call before it runs. It can hold the call, stop it, or run it with arguments you changed on the phone. This relies on {{name}} loading the user's Pi or omp extensions.
<!-- setup -->
1. Build and install Latch from source, as `docs/install.md` says.
2. Build the extension in `integrations/pi` and run `node dist/install.js` there. For omp, add `--harness omp`.
3. Start `latchd`, run `latch pair` and scan the code. There is no released phone app; `latch-testphone` answers from a terminal.
4. Start {{name}} again, so that new sessions load the extension.
5. Run `latch away on`, ask the agent to run a harmless command, and look for the request.
<!-- planned -->
- `latch init` installs the extension.

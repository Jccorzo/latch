<!-- expected -->
Latch sits between Codex and the program that drives it, and answers the approval requests that Codex sends over its app-server protocol. This relies on {{name}} starting the `codex` it finds on PATH. If it brings its own copy of Codex, Latch is not expected to see the requests.
<!-- setup -->
1. Install Latch and run `latch init`.
2. Run `latch shim install`, so that programs that start `codex` from PATH go through Latch.
3. Run `latch pair` and scan the code with your phone.
4. Start {{name}} from a terminal that has the new PATH. An app opened from the macOS Finder or Dock may not see it; `latch doctor` reports that.
5. Run `latch away on`, ask Codex to run a harmless command, and look for the request on your phone.

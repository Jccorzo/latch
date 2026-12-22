<!-- expected -->
Latch sits between Codex and the program that drives it, and answers the approval requests that Codex sends over its app-server protocol. This relies on {{name}} starting the `codex` it finds on PATH. If it brings its own copy of Codex, Latch is not expected to see the requests.
<!-- setup -->
The proxy cannot be started yet. Where {{name}} loads the user's Codex settings, the hooks of Codex are the way that exists today: add `latch hook codex` to its `hooks.json`.
<!-- planned -->
- `latch codex-server` starts the proxy.
- `latch shim` makes programs that start `codex` from PATH go through Latch. An app opened from the macOS Finder or Dock may not see that PATH.

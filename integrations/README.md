# Harness integrations in TypeScript

| Directory | What it is |
|---|---|
| [`latch-client-js`](latch-client-js/README.md) | Client for the daemon's local socket, and the parts all plugins share |
| [`opencode`](opencode/README.md) | Plugin for OpenCode 1 and 2 |
| [`pi`](pi/README.md) | Extension for Pi and for omp |
| [`latch-crypto-web`](latch-crypto-web/README.md) | The protocol and cryptography for a web app, as WebAssembly with TypeScript types. Not part of the workspace below: its build needs a Rust toolchain, and it has its own lock file |

The three packages are one npm workspace with one lock file. Building and
testing needs Node 22.18 or newer, because the tests are TypeScript files that
Node runs directly. The built files run on Node 18 and newer and on Bun.

```sh
cd integrations
npm ci --ignore-scripts
npm run build
npm run check   # type-check, also against the harnesses' published types
npm test
```

`check` and `test` use the built files, so run `build` first. The install is
large, about 1 GB, because the type definitions of OpenCode, Pi and omp only
come with the whole packages.

Some tests start the real `latchd`. They look for the debug build
(`cargo build -p latch-daemon`) or for `$LATCHD_BIN`, and are skipped when there
is none. Set `LATCH_REQUIRE_DAEMON=1` to make a missing binary a failure. On
Windows every test that needs the local socket is skipped.

## Why the plugins contain the client

`@latch/client` is bundled into each plugin. A plugin is then one file with no
dependencies, and installing it is copying that file: no package manager, no
network and no `node_modules` in the user's configuration. The cost is that a
change to the client needs new plugin files, which `latch init` can write.

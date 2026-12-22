# Latch on npm (not published)

A package that downloads the `latch` and `latchd` programs from a GitHub
release when it is installed. It contains no Rust code and has no
dependencies.

**This package is not published.** `package.json` says `"private": true`, so
`npm publish` refuses it, and the name is a placeholder. The owner chooses the
name.

- `release.json` names the release and holds the SHA-256 of each archive. In
  the repository it is empty. `packaging/render.py` fills it in from the
  `SHA256SUMS` of a release, so a published package accepts exactly the
  archives it was made for, whatever the download server sends.
- `lib/postinstall.js` downloads the archive for this machine, checks it, and
  unpacks the two programs into `vendor/`.
- Package managers can be set to skip install scripts, and some do so by
  default. So `bin/latch.js` and `bin/latchd.js` download the programs
  themselves when they are missing.
- `latch init` writes the path of the real program in `vendor/` into the
  agent's settings, not the path of the JavaScript file, so a hook does not
  start Node. That path belongs to one Node installation: with a version
  manager such as nvm, run `latch init` again after changing Node.
- Before `npm uninstall`, remove Latch's hooks as `docs/install.md` describes.

`LATCH_NPM_BASE_URL` replaces `https://github.com/<repository>/releases`, for
tests. Behind a proxy, Node 24 and newer read `HTTPS_PROXY` when
`NODE_USE_ENV_PROXY=1` is set.

`npm test` runs the package against a made-up release on a local server.

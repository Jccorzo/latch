//! Adapters between coding-agent harnesses and the Latch daemon.
//!
//! An adapter turns what a harness reports (a tool call about to run, a
//! notification, the end of a run) into the local protocol in
//! [`latch_proto::local`], sends it to `latchd`, and turns the daemon's
//! answer back into the format the harness expects.
//!
//! This crate is a library. The `latch` command calls into it: for example
//! `latch hook claude` is [`claude::run_hook`] with the process's standard
//! input and output.
//!
//! The first rule for every adapter is that the harness must never hang or
//! break because of Latch. When anything goes wrong the adapter behaves as if
//! Latch were not installed: a hook prints nothing and exits with 0, a
//! bridge passes the traffic on untouched.
//!
//! # The adapters
//!
//! There are two kinds. A **command hook** is a program the harness starts
//! at fixed points of a session, with the event as JSON on standard input;
//! `latch hook <name>` is that program. A **protocol bridge** is a process
//! that sits between two programs that speak JSON-RPC over a pipe, passes
//! every line on, and answers some requests itself.
//!
//! "Approve" in the table means: an `allow` from Latch makes the harness
//! run the action without showing its own prompt. Where it says no, an
//! `allow` only means "Latch does not object" and the harness still applies
//! its own checks.
//!
//! "How far verified" has four levels. **Real run**: the adapter was run
//! with the real program, in the version named. **Scripted model**: the
//! real program called the adapter in runs where a script stood in for the
//! model; the recipe under `compat/recipes/` records what was seen. That
//! tests the hook and the program's side of it, not what a model does.
//! **Read**: the program's documentation or source code was read, and
//! nothing was run. **Third-party notes**: neither was available; the
//! adapter is built from someone else's description. Each adapter has a
//! file in this crate's `docs/` directory that lists, statement by
//! statement, what is verified and what is still an assumption.
//!
//! | Harness | Module | Kind | Block | Steer | Edit arguments | Approve | How far verified |
//! |:--|:--|:--|:--|:--|:--|:--|:--|
//! | Claude Code | [`claude`] | command hook | yes | yes | yes | yes | Real run: 2.1.355 on Linux, with the real daemon and a test phone. Not macOS, not Windows |
//! | Codex, hooks | [`codex`] | command hook | yes | yes | only in bypass mode | yes | Scripted model: `codex exec` 0.179.0 called the hook, and the lab's automated scenarios passed once (`compat/recipes/openai-codex`). The step where a person approves the hooks inside Codex was skipped with a flag. Not run: a real model, the terminal UI. The rest was read (source) |
//! | Codex, app-server | [`codex::appserver`] | protocol bridge | yes | only for the two older requests | no | yes | Read (source and generated schema). Real run of 0.179.0 without an account: the handshake through the proxy. No approval request was seen |
//! | Gemini CLI | [`gemini`] | command hook | yes | yes | yes | no | Scripted model: 0.74.1, with a test build, because `latch hook` has no command for it. The rest was read (documentation and source) |
//! | Qwen Code | [`qwen`] | command hook | yes | yes | yes | yes | Scripted model: 0.31.0, with a test build. Its permission dialog was not reached. The rest was read (documentation) |
//! | GitHub Copilot CLI | [`copilot`] | command hook | yes | yes | yes | yes | Scripted model: 1.0.129, with a test build. The rest was read (documentation and changelog) |
//! | Crush | [`crush`] | command hook | yes | yes | yes, merged into the call | yes | Scripted model: 1.1.0, with a test build. The rest was read (documentation and source) |
//! | Goose | [`goose`] | command hook | yes | yes | no | no | Scripted model: 1.64.0, with a test build. The rest was read (documentation and source) |
//! | Factory Droid | [`droid`] | command hook | yes | yes | yes | yes | Read (documentation). Never run: Droid needs an account |
//! | Cursor | [`cursor`] | command hook | yes | yes | no | not relied on | Third-party notes |
//! | Any ACP agent under an editor | [`acp`] | protocol bridge | yes | no | no | yes, when the agent offers an "allow once" option | Read (specification and sources) |
//! | Any MCP server under a client | [`mcp`] | protocol bridge | yes | yes | yes | no: the gate sits behind the client's own prompt | Read (specification and sources). Run in front of one real server with a script as the client, with a test build; never with a real client |
//!
//! When the user stops a run on the phone, the daemon says so in the answer to
//! the run's next `gate` (`stop_run`). Claude Code, the Codex app-server
//! proxy, Gemini CLI, Qwen Code, Crush, Factory Droid and the ACP bridge then
//! end the turn; the vendors' way to do it was read and not run. The other
//! adapters can only refuse that one call, and say so with `can_cancel: false`.
//!
//! # What the adapters share
//!
//! - [`daemon`]: the one place that builds a `gate` and a `notify` request
//!   and reads the replies, through [`latch_client::Client`].
//! - [`hookkit`]: the runner every command hook uses (read the input, ask
//!   under a deadline, print one line, fail open), and for the seven newer
//!   hook adapters a table-driven installer and detection. Claude Code and
//!   Codex have installers of their own, because their settings files have
//!   rules of their own.
//! - `bridge` (private): what the three protocol bridges share. Lines read
//!   with bounded memory, telling requests from responses, starting the
//!   wrapped command, and a question to the daemon that can be taken back.
//! - [`failopen`]: run work under a deadline, catching panics.
//! - [`hooklog`]: the diagnostics log file. Adapters never print diagnostics
//!   to standard output, because the harness reads it.
//! - [`repo`]: repository name and branch for a directory, read from `.git`
//!   without running git.
//! - [`system`]: the home directory, finding a program on `PATH`, and
//!   running a program for its version, the same way on every system.
//! - [`ordered_json`], [`settings_file`], [`shellwords`]: editing a harness's
//!   JSON settings file without disturbing what the user wrote.
//! - `lenient` (private): reading an optional field so that a value of the
//!   wrong type costs that field and not the whole message.

pub mod acp;
pub(crate) mod bridge;
pub mod claude;
pub mod codex;
pub mod copilot;
pub mod crush;
pub mod cursor;
pub mod daemon;
pub mod droid;
pub mod failopen;
pub mod gemini;
pub mod goose;
pub mod hookkit;
pub mod hooklog;
mod lenient;
pub mod mcp;
pub mod ordered_json;
pub mod qwen;
pub mod repo;
pub mod settings_file;
pub mod shellwords;
pub mod skim;
pub mod system;

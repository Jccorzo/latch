//! Adapters between coding-agent harnesses and the Latch daemon.
//!
//! An adapter turns what a harness reports (a tool call about to run, a
//! notification, the end of a run) into the local protocol in
//! [`latch_proto::local`], sends it to `latchd` through
//! [`latch_client::Client`], and turns the daemon's answer back into the
//! format the harness expects.
//!
//! This crate is a library. The `latch` command calls into it: for example
//! `latch hook claude` is [`claude::run_hook`] with the process's standard
//! input and output.
//!
//! The first rule for every adapter is that the harness must never hang or
//! break because of Latch. When anything goes wrong the adapter behaves as if
//! Latch were not installed. [`failopen`] holds the shared pieces for that.
//!
//! Modules that are not specific to one harness:
//!
//! - [`failopen`]: run work under a deadline, catching panics.
//! - [`hooklog`]: the diagnostics log file. Adapters never print diagnostics
//!   to standard output, because the harness reads it.
//! - [`repo`]: repository name and branch for a directory, read from `.git`
//!   without running git.
//! - [`ordered_json`], [`settings_file`], [`shellwords`]: editing a harness's
//!   JSON settings file safely.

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
pub mod system;

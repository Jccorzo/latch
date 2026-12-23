//! A conformance suite for Latch relays.
//!
//! [`run`] plays a workstation and a phone against a relay and checks, case
//! by case, that the relay behaves as [`latch_proto::relay`] and
//! [`latch_proto::phone`] say. Nothing is mocked: the suite pairs with the
//! real handshake from `latch-crypto`, sends real envelopes, and returns
//! decisions signed with a software P-256 key that the workstation side then
//! verifies with `latch_crypto::decision::check`.
//!
//! A relay is correct when every case passes. The command-line form is
//! `latch-conformance --relay http://127.0.0.1:8787`.
//!
//! The suite creates workstations and devices with new random identifiers on
//! every run and leaves them behind; it has no way to delete them. Run it
//! against a development or staging relay.
//!
//! What the suite cannot check from outside: that a relay really keeps no
//! envelope key, and that it sends push notifications. It checks that
//! ciphertext comes out exactly as it went in.
//!
//! The suite sends at most three pushes per workstation, apart from the
//! quota case and the case that fills more than one answer, which works
//! with what the relay takes. So a relay must allow a new workstation at
//! least three.
//!
//! `https://` relays need the `tls` feature (on by default). This
//! repository's tests run the suite over TLS against the reference relay
//! behind a local proxy with a certificate made for the test. To verify: it
//! has not been run against a relay with a publicly trusted certificate.
//!
//! The [`actors`] module is public so that other crates' tests can drive a
//! relay with the same workstation and phone.

#![warn(missing_docs)]

pub mod actors;
mod cases;
pub mod net;

use std::fmt;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::net::{Net, Url};

/// How one case ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The relay did what the protocol asks.
    Pass,
    /// It did not. The report says why.
    Fail,
    /// The case does not apply to this relay, for example the quota case
    /// when the relay advertises no limit.
    Skipped,
}

/// The result of one case.
#[derive(Debug, Clone, Serialize)]
pub struct CaseReport {
    /// Stable name, such as `decision.round_trip`.
    pub name: String,
    /// One line saying what the case checks.
    pub summary: String,
    /// Pass, fail or skipped.
    pub outcome: Outcome,
    /// For a pass, what was observed. For a failure or a skip, the reason.
    pub detail: String,
    /// How long the case took.
    pub duration_ms: u64,
}

/// The result of a whole run.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// The relay URL the suite was given.
    pub relay: String,
    /// One entry per case, in the order they ran.
    pub cases: Vec<CaseReport>,
}

impl Report {
    /// True when nothing failed and at least one case ran.
    pub fn passed(&self) -> bool {
        !self.cases.is_empty() && self.cases.iter().all(|c| c.outcome != Outcome::Fail)
    }

    /// The cases that failed.
    pub fn failures(&self) -> Vec<&CaseReport> {
        self.cases.iter().filter(|c| c.outcome == Outcome::Fail).collect()
    }

    fn count(&self, outcome: Outcome) -> usize {
        self.cases.iter().filter(|c| c.outcome == outcome).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Relay conformance: {}", self.relay)?;
        let width = self.cases.iter().map(|c| c.name.len()).max().unwrap_or(0);
        for case in &self.cases {
            let mark = match case.outcome {
                Outcome::Pass => "PASS",
                Outcome::Fail => "FAIL",
                Outcome::Skipped => "SKIP",
            };
            writeln!(f, "{mark}  {:width$}  {}", case.name, case.detail)?;
        }
        write!(
            f,
            "{} passed, {} failed, {} skipped",
            self.count(Outcome::Pass),
            self.count(Outcome::Fail),
            self.count(Outcome::Skipped)
        )
    }
}

/// Settings for a run.
#[derive(Debug, Clone)]
pub struct Options {
    /// Longest wait for any single connect, request or frame.
    pub timeout: Duration,
    /// When not empty, only cases whose name is listed or starts with a
    /// listed prefix are run.
    pub only: Vec<String>,
    /// PEM text with further certificate authorities to trust, for a relay
    /// whose certificate does not chain to a public one.
    pub extra_roots_pem: Option<Vec<u8>>,
}

impl Default for Options {
    fn default() -> Self {
        Options { timeout: Duration::from_secs(10), only: Vec::new(), extra_roots_pem: None }
    }
}

/// The name and one-line summary of every case, in the order they run.
pub fn case_list() -> Vec<(&'static str, &'static str)> {
    cases::CASES.iter().map(|c| (c.name, c.summary)).collect()
}

/// Runs every case against the relay at `base_url`, such as
/// `http://127.0.0.1:8787`.
pub async fn run(base_url: &str) -> Report {
    run_with(base_url, &Options::default()).await
}

/// As [`run`], with settings.
pub async fn run_with(base_url: &str, options: &Options) -> Report {
    let mut report = Report { relay: base_url.to_owned(), cases: Vec::new() };
    let setup_failed = |detail: String| CaseReport {
        name: "setup".to_owned(),
        summary: "The relay can be reached".to_owned(),
        outcome: Outcome::Fail,
        detail,
        duration_ms: 0,
    };
    let relay = match Url::parse(base_url) {
        Ok(url) if url.path_and_query == "/" => url,
        Ok(_) => {
            report.cases.push(setup_failed("the relay URL must not have a path".to_owned()));
            return report;
        }
        Err(e) => {
            report.cases.push(setup_failed(e));
            return report;
        }
    };
    let net = match Net::new(options.timeout, options.extra_roots_pem.as_deref()) {
        Ok(net) => net,
        Err(e) => {
            report.cases.push(setup_failed(e));
            return report;
        }
    };
    // If the relay cannot be reached at all, say so once.
    match actors::open_socket(&net, &relay, &latch_proto::ids::new_id("wks_")).await {
        Ok((socket, _)) => socket.close().await,
        Err(e) => {
            report.cases.push(setup_failed(e));
            return report;
        }
    }

    for case in cases::CASES {
        let wanted = options.only.is_empty() || options.only.iter().any(|only| case.name.starts_with(only.as_str()));
        if !wanted {
            continue;
        }
        let context = cases::Context { net: net.clone(), relay: relay.clone() };
        let started = Instant::now();
        // A task of its own, so that a panic in one case is that case's
        // failure and not the end of the run.
        let task = tokio::spawn(tokio::time::timeout(cases::CASE_TIMEOUT, (case.run)(context)));
        let (outcome, detail) = match task.await {
            Ok(Ok(Ok(detail))) => (Outcome::Pass, detail),
            Ok(Ok(Err(cases::Stop::Fail(reason)))) => (Outcome::Fail, reason),
            Ok(Ok(Err(cases::Stop::Skip(reason)))) => (Outcome::Skipped, reason),
            Ok(Err(_)) => (Outcome::Fail, format!("the case did not finish in {:?}", cases::CASE_TIMEOUT)),
            Err(e) => (Outcome::Fail, format!("the case panicked: {e}")),
        };
        report.cases.push(CaseReport {
            name: case.name.to_owned(),
            summary: case.summary.to_owned(),
            outcome,
            detail,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }
    report
}

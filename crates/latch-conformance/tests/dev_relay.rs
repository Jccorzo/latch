//! Runs the whole suite against the reference relay, in process.

use latch_conformance::{case_list, run, run_with, Options, Outcome};
use latch_dev_relay::{Config, Relay};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dev_relay_passes_every_case() {
    let relay = Relay::spawn(Config::default()).await.expect("relay starts");
    let report = run(&relay.base_url).await;
    println!("{report}");
    assert_eq!(report.cases.len(), case_list().len(), "every case ran");
    for case in &report.cases {
        // Without a push limit there is nothing for the quota case to check.
        let expected = if case.name == "quota.limit" { Outcome::Skipped } else { Outcome::Pass };
        assert_eq!(case.outcome, expected, "{}: {}", case.name, case.detail);
    }
    assert!(report.passed());
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dev_relay_passes_every_case_with_a_push_limit() {
    let relay = Relay::spawn(Config { pushes_limit: Some(4), ..Config::default() }).await.expect("relay starts");
    let report = run(&relay.base_url).await;
    println!("{report}");
    assert_eq!(report.cases.len(), case_list().len(), "every case ran");
    for case in &report.cases {
        assert_eq!(case.outcome, Outcome::Pass, "{}: {}", case.name, case.detail);
    }
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_selects_cases_by_prefix() {
    let relay = Relay::spawn(Config::default()).await.expect("relay starts");
    let options = Options { only: vec!["blob.".to_owned(), "ws.challenge_and_hello".to_owned()], ..Options::default() };
    let report = run_with(&relay.base_url, &options).await;
    let names: Vec<&str> = report.cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["ws.challenge_and_hello", "blob.round_trip", "blob.refusals"]);
    assert!(report.passed(), "{report}");
    relay.shutdown().await;
}

#[tokio::test]
async fn an_unreachable_relay_is_one_clear_failure() {
    // Bind a port and close it again, so that nothing listens there.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    drop(listener);
    let report = run(&format!("http://{address}")).await;
    assert!(!report.passed());
    assert_eq!(report.cases.len(), 1);
    assert_eq!(report.cases[0].name, "setup");
    assert_eq!(report.cases[0].outcome, Outcome::Fail);

    for bad in ["not a url", "http://127.0.0.1:1/some/path"] {
        let report = run(bad).await;
        assert!(!report.passed(), "{bad}");
        assert_eq!(report.cases[0].name, "setup");
    }
}

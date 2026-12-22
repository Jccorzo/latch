//! Runs the suite over `https://` and `wss://`.
//!
//! The reference relay speaks plain HTTP, so this test puts a small
//! TLS-terminating proxy in front of it, with a certificate made on the
//! spot, and tells the relay its public URL.

#![cfg(feature = "tls")]

use std::sync::Arc;

use latch_conformance::{case_list, run_with, Options, Outcome};
use latch_dev_relay::{Config, Relay};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::TlsAcceptor;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_suite_passes_over_tls() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let certificate = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .expect("server certificate");
    let acceptor = TlsAcceptor::from(Arc::new(server));

    // The proxy's port must be known before the relay starts, because the
    // relay is told its public URL.
    let front = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let public_url = format!("https://localhost:{}", front.local_addr().expect("address").port());
    let relay =
        Relay::spawn(Config { public_url: Some(public_url.clone()), ..Config::default() }).await.expect("relay starts");
    let backend = relay.local_addr;
    let proxy = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = front.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let Ok(mut plain) = TcpStream::connect(backend).await else { return };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    });

    // Without the certificate the relay is not trusted, and the suite says
    // so once instead of failing every case.
    let untrusted = run_with(&public_url, &Options::default()).await;
    assert_eq!(untrusted.cases.len(), 1);
    assert_eq!(untrusted.cases[0].name, "setup");
    assert!(untrusted.cases[0].detail.contains("TLS"), "{}", untrusted.cases[0].detail);

    let options = Options { extra_roots_pem: Some(certified.cert.pem().into_bytes()), ..Options::default() };
    let report = run_with(&public_url, &options).await;
    println!("{report}");
    assert_eq!(report.cases.len(), case_list().len());
    for case in &report.cases {
        let expected = if case.name == "quota.limit" { Outcome::Skipped } else { Outcome::Pass };
        assert_eq!(case.outcome, expected, "{}: {}", case.name, case.detail);
    }
    proxy.abort();
    relay.shutdown().await;
}

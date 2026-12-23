//! `latch-dev-relay`: runs the in-memory reference relay.

use std::net::SocketAddr;
use std::process::ExitCode;

use latch_dev_relay::{Config, Relay};

const USAGE: &str = "\
Usage: latch-dev-relay [options]

An in-memory Latch relay for development and tests. It keeps nothing on
disk, has no accounts, and sends no push notifications: it prints what it
would have pushed.

Options:
  --listen ADDR        Address to listen on (default 127.0.0.1:8787)
  --pushes-limit N     Refuse event.send with quota_exceeded after N pushes
                       per workstation
  --public-url URL     URL clients use to reach this relay when a proxy is
                       in front, such as https://relay.example
  --feature NAME       Entitlement name to report in hello_ack (repeatable)
  --no-new-frames      Behave like a relay from before decision.ack, message.send
                       and results: name none of these features, refuse the frames
  --quiet              Do not print log lines
  -h, --help           Show this help
  -V, --version        Show the version
";

enum Parsed {
    Run(Box<Config>),
    Help,
    Version,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut config =
        Config { listen: "127.0.0.1:8787".parse().expect("valid address"), log_to_stderr: true, ..Config::default() };
    let mut args = args;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--listen" => {
                let text = value("--listen")?;
                config.listen =
                    text.parse::<SocketAddr>().map_err(|_| format!("--listen: {text:?} is not an address and port"))?;
            }
            "--pushes-limit" => {
                let text = value("--pushes-limit")?;
                config.pushes_limit =
                    Some(text.parse::<u32>().map_err(|_| format!("--pushes-limit: {text:?} is not a number"))?);
            }
            "--public-url" => config.public_url = Some(value("--public-url")?),
            "--feature" => config.features.push(value("--feature")?),
            "--no-new-frames" => config.new_frames = false,
            "--quiet" => config.log_to_stderr = false,
            "-h" | "--help" => return Ok(Parsed::Help),
            "-V" | "--version" => return Ok(Parsed::Version),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Parsed::Run(Box::new(config)))
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match parse(std::env::args().skip(1)) {
        Ok(Parsed::Run(config)) => *config,
        Ok(Parsed::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("latch-dev-relay {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("latch-dev-relay: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let relay = match Relay::spawn(config).await {
        Ok(relay) => relay,
        Err(e) => {
            eprintln!("latch-dev-relay: cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("latch-dev-relay listening on {} (WebSocket {})", relay.base_url, relay.ws_url());
    if tokio::signal::ctrl_c().await.is_err() {
        eprintln!("latch-dev-relay: cannot wait for Ctrl-C; running until killed");
        std::future::pending::<()>().await;
    }
    relay.shutdown().await;
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> impl Iterator<Item = String> {
        list.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn defaults_and_flags() {
        let Ok(Parsed::Run(config)) = parse(args(&[])) else { panic!("expected a config") };
        assert_eq!(config.listen.to_string(), "127.0.0.1:8787");
        assert_eq!(config.pushes_limit, None);

        let Ok(Parsed::Run(config)) =
            parse(args(&["--listen", "127.0.0.1:9", "--pushes-limit", "3", "--feature", "a", "--feature", "b"]))
        else {
            panic!("expected a config")
        };
        assert_eq!(config.listen.to_string(), "127.0.0.1:9");
        assert_eq!(config.pushes_limit, Some(3));
        assert_eq!(config.features, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn bad_arguments_are_reported() {
        assert!(parse(args(&["--listen"])).is_err());
        assert!(parse(args(&["--listen", "nowhere"])).is_err());
        assert!(parse(args(&["--pushes-limit", "many"])).is_err());
        assert!(parse(args(&["--frobnicate"])).is_err());
        assert!(matches!(parse(args(&["--help"])), Ok(Parsed::Help)));
    }
}

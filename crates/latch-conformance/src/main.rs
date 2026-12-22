//! `latch-conformance`: checks a relay against the protocol.

use std::process::ExitCode;
use std::time::Duration;

use latch_conformance::{case_list, run_with, Options};

const USAGE: &str = "\
Usage: latch-conformance --relay URL [options]

Plays a workstation and a phone against a Latch relay and checks that the
relay follows the protocol. Exits 0 when every case passes, 1 when any
fails, 2 when the arguments are wrong.

The suite registers new workstations and devices on the relay and leaves
them there. Use a development or staging relay.

Options:
  --relay URL        Base URL of the relay, such as http://127.0.0.1:8787
  --only NAME        Run only cases whose name starts with NAME (repeatable)
  --timeout SECONDS  Longest wait for one request or frame (default 10)
  --ca-file FILE     PEM file with extra certificate authorities to trust
  --json             Print the report as JSON
  --list             List the cases and exit
  -h, --help         Show this help
  -V, --version      Show the version
";

struct Args {
    relay: Option<String>,
    options: Options,
    ca_file: Option<String>,
    json: bool,
    list: bool,
    help: bool,
    version: bool,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        relay: None,
        options: Options::default(),
        ca_file: None,
        json: false,
        list: false,
        help: false,
        version: false,
    };
    let mut args = args;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--relay" => parsed.relay = Some(value("--relay")?),
            "--only" => parsed.options.only.push(value("--only")?),
            "--timeout" => {
                let text = value("--timeout")?;
                let seconds: u64 = text.parse().map_err(|_| format!("--timeout: {text:?} is not a number"))?;
                if seconds == 0 {
                    return Err("--timeout must be at least 1".to_owned());
                }
                parsed.options.timeout = Duration::from_secs(seconds);
            }
            "--ca-file" => parsed.ca_file = Some(value("--ca-file")?),
            "--json" => parsed.json = true,
            "--list" => parsed.list = true,
            "-h" | "--help" => parsed.help = true,
            "-V" | "--version" => parsed.version = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(parsed)
}

#[tokio::main]
async fn main() -> ExitCode {
    let usage_error = |message: String| {
        eprintln!("latch-conformance: {message}\n\n{USAGE}");
        ExitCode::from(2)
    };
    let mut args = match parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(message) => return usage_error(message),
    };
    if args.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.version {
        println!("latch-conformance {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.list {
        for (name, summary) in case_list() {
            println!("{name:36} {summary}");
        }
        return ExitCode::SUCCESS;
    }
    let Some(relay) = args.relay.take() else {
        return usage_error("--relay is required".to_owned());
    };
    if let Some(path) = &args.ca_file {
        match std::fs::read(path) {
            Ok(pem) => args.options.extra_roots_pem = Some(pem),
            Err(e) => return usage_error(format!("--ca-file: cannot read {path}: {e}")),
        }
    }

    let report = run_with(&relay, &args.options).await;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).expect("reports serialise"));
    } else {
        println!("{report}");
    }
    if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> impl Iterator<Item = String> {
        list.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn arguments_are_parsed() {
        let parsed = parse(args(&["--relay", "http://127.0.0.1:1", "--only", "ws.", "--only", "blob.", "--json"]))
            .map_err(|e| panic!("{e}"))
            .unwrap();
        assert_eq!(parsed.relay.as_deref(), Some("http://127.0.0.1:1"));
        assert_eq!(parsed.options.only, ["ws.", "blob."]);
        assert!(parsed.json && !parsed.list);
        assert_eq!(parse(args(&["--timeout", "3"])).ok().map(|a| a.options.timeout), Some(Duration::from_secs(3)));
    }

    #[test]
    fn bad_arguments_are_reported() {
        assert!(parse(args(&["--relay"])).is_err());
        assert!(parse(args(&["--timeout", "0"])).is_err());
        assert!(parse(args(&["--timeout", "soon"])).is_err());
        assert!(parse(args(&["--frobnicate"])).is_err());
    }
}

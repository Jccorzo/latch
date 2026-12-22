//! Synthetic secrets of every kind, built at run time, must be fully removed.
//!
//! No fixture is written out here: source control hosts refuse pushes with
//! anything that looks like a credential. A fixed seed keeps runs identical.

use std::collections::BTreeMap;

use latch_scrub::{scrub, Options};

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const URLSAFE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX: &str = "0123456789abcdef";
const DIGITS: &str = "0123456789";

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
    fn chars(&mut self, set: &str, n: usize) -> String {
        (0..n).map(|_| set.as_bytes()[self.below(set.len())] as char).collect()
    }
    /// The kind of password people choose: a word, digits, sometimes a symbol.
    fn password(&mut self) -> String {
        let word = self.pick(&["swordfish", "Dragon", "monkey", "Winter", "blue-harbor", "trustno", "Kangaroo"]);
        let digits = self.below(9000) + 100;
        format!("{word}{digits}{}", self.pick(&["", "!", "#x", "$q", "@z", "%"]))
    }
}

/// A secret, and how it looks without a name where that is not just the value.
struct Fixture {
    detector: &'static str,
    secret: String,
    bare: String,
}

type Make = fn(&mut Rng) -> String;

/// Tokens whose own format gives them away. The prefix is split from the rest.
const TOKENS: &[(&str, Make)] = &[
    ("aws_access_key", |r| r.pick(&["AKIA", "ASIA"]).to_string() + &r.chars(UPPER, 16)),
    ("google_api_key", |r| ["AI", "za"].concat() + &r.chars(URLSAFE, 35)),
    ("google_oauth_secret", |r| ["GOC", "SPX-"].concat() + &r.chars(URLSAFE, 28)),
    ("google_oauth_token", |r| ["ya", "29."].concat() + &r.chars(URLSAFE, 120)),
    ("azure_client_secret", |r| r.chars(ALNUM, 3) + "8Q" + "~" + &r.chars(URLSAFE, 34)),
    ("digitalocean_token", |r| ["dop", "_v1_"].concat() + &r.chars(HEX, 64)),
    ("databricks_token", |r| ["da", "pi"].concat() + &r.chars(HEX, 32)),
    ("github_token", |r| format!("gh{}_{}", r.pick(&["p", "o", "u", "s", "r"]), r.chars(ALNUM, 36))),
    ("github_fine_grained", |r| ["github", "_pat_"].concat() + &r.chars(ALNUM, 22) + "_" + &r.chars(ALNUM, 59)),
    ("gitlab_token", |r| format!("gl{}-{}", r.pick(&["pat", "dt", "rt", "ptt"]), r.chars(URLSAFE, 20))),
    ("slack_token", |r| {
        format!(
            "xox{}-{}-{}-{}",
            r.pick(&["b", "p", "a"]),
            r.chars(DIGITS, 12),
            r.chars(DIGITS, 12),
            r.chars(ALNUM, 24)
        )
    }),
    ("slack_webhook", |r| {
        format!("hooks.slack.{}/T{}/B{}/{}", "com/services", r.chars(UPPER, 9), r.chars(UPPER, 9), r.chars(ALNUM, 24))
    }),
    ("discord_token", |r| {
        "M".to_string() + &r.chars(URLSAFE, 24) + "." + &r.chars(URLSAFE, 6) + "." + &r.chars(URLSAFE, 38)
    }),
    ("telegram_token", |r| r.chars("123456789", 9) + ":AA" + &r.chars(URLSAFE, 33)),
    ("stripe_key", |r| format!("{}k_{}_{}", r.pick(&["s", "r"]), r.pick(&["live", "test"]), r.chars(ALNUM, 24))),
    ("stripe_webhook", |r| ["wh", "sec_"].concat() + &r.chars(ALNUM, 32)),
    ("shopify_token", |r| ["shp", "at_"].concat() + &r.chars(HEX, 32)),
    ("sendgrid_key", |r| "SG".to_string() + "." + &r.chars(URLSAFE, 22) + "." + &r.chars(URLSAFE, 43)),
    ("twilio_key", |r| "S".to_string() + "K" + &r.chars(HEX, 32)),
    ("mailgun_key", |r| "key".to_string() + "-" + &r.chars(HEX, 32)),
    ("npm_token", |r| ["np", "m_"].concat() + &r.chars(ALNUM, 36)),
    ("pypi_token", |r| ["py", "pi-"].concat() + &r.chars(URLSAFE, 150)),
    ("docker_token", |r| ["dckr", "_pat_"].concat() + &r.chars(URLSAFE, 27)),
    ("openai_key", |r| ["s", "k-"].concat() + &r.chars(ALNUM, 48)),
    ("openai_project_key", |r| ["sk", "-proj-"].concat() + &r.chars(URLSAFE, 120)),
    ("anthropic_key", |r| ["sk", "-ant-", "api03-"].concat() + &r.chars(URLSAFE, 93) + "AA"),
    ("huggingface_token", |r| ["h", "f_"].concat() + &r.chars(ALNUM, 34)),
    ("vault_token", |r| ["hv", "s."].concat() + &r.chars(URLSAFE, 90)),
    ("tailscale_key", |r| ["ts", "key-auth-"].concat() + &r.chars(ALNUM, 12) + "-" + &r.chars(ALNUM, 32)),
    ("openssh_key_body", |r| ["b3BlbnNzaC1r", "ZXktdjE"].concat() + &r.chars(BASE64, 300)),
    ("jwt", |r| {
        let sig = r.chars(URLSAFE, 43);
        format!("ey{}.ey{}.{sig}", "J".to_string() + &r.chars(ALNUM, 34), "J".to_string() + &r.chars(ALNUM, 70))
    }),
];

const PER_KIND: usize = 12;

fn fixtures() -> Vec<Fixture> {
    let mut r = Rng(0x5EED);
    let mut out = Vec::new();
    for &(detector, make) in TOKENS {
        for _ in 0..PER_KIND {
            let secret = make(&mut r);
            out.push(Fixture { detector, bare: secret.clone(), secret });
        }
    }
    // These have no format of their own. "Bare" is the smallest text that gives them away.
    for _ in 0..PER_KIND * 2 {
        let secret = r.chars(BASE64, 40);
        let id = r.pick(&["AKIA", "ASIA"]).to_string() + &r.chars(UPPER, 16);
        out.push(Fixture { detector: "aws_secret_key", bare: format!("{id} {secret}"), secret });

        let secret = r.chars(ALNUM, 40);
        out.push(Fixture { detector: "bearer_header", bare: format!("Authorization: Bearer {secret}"), secret });

        let secret = r.chars(ALNUM, 24) + "==";
        out.push(Fixture { detector: "basic_header", bare: format!("Authorization: Basic {secret}"), secret });

        let secret = r.password().replace(['#', '%', '@'], "-");
        let scheme = r.pick(&["postgres", "mysql", "mongodb+srv", "redis", "amqp", "https"]);
        out.push(Fixture { detector: "url_password", bare: format!("{scheme}://app:{secret}@db.internal/x"), secret });

        let secret = r.chars(BASE64, 86) + "==";
        let bare = format!("DefaultEndpointsProtocol=https;AccountName=a;AccountKey={secret};EndpointSuffix=x");
        out.push(Fixture { detector: "connection_string", bare, secret });

        let secret = r.password();
        let name = r.pick(&["PASSWORD", "DB_PASSWORD", "SMTP_PASS", "JWT_SECRET", "ADMIN_PASSPHRASE", "PGPASSWORD"]);
        out.push(Fixture { detector: "named_password", bare: format!("{name}={secret}"), secret });

        let set = r.pick(&[HEX, ALNUM, URLSAFE]);
        let secret = r.chars(set, 32);
        let name = r.pick(&["API_KEY", "client_secret", "ACCESS_TOKEN", "private_key", "ENCRYPTION_KEY", "AUTH_TOKEN"]);
        out.push(Fixture { detector: "named_key", bare: format!("{name}={secret}"), secret });

        let n = 32 + r.below(33);
        let secret = r.chars(ALNUM, n);
        out.push(Fixture { detector: "high_entropy", bare: format!("connect(\"{secret}\")"), secret });
    }
    out
}

/// A value under a name, in the syntaxes the detectors must read.
fn assignments(f: &Fixture, r: &mut Rng) -> Vec<String> {
    let s = &f.secret;
    // A name that does not help, for secrets that must be found by their own look.
    let neutral =
        f.detector != "aws_secret_key" && TOKENS.iter().any(|(d, _)| *d == f.detector) || f.detector == "high_entropy";
    let (upper, lower) = if neutral {
        ("SETTING", "setting")
    } else if f.detector == "aws_secret_key" {
        ("AWS_SECRET_ACCESS_KEY", "aws_secret_access_key")
    } else {
        (
            r.pick(&["DB_PASSWORD", "API_SECRET", "SERVICE_TOKEN"]),
            r.pick(&["password", "client_secret", "access_token"]),
        )
    };
    vec![
        format!("{upper}={s}"),
        format!("export {upper}=\"{s}\""),
        format!("{upper}='{s}' ./deploy --now"),
        format!("  {lower}: {s}"),
        format!("  {lower}: \"{s}\"  # note"),
        format!("  \"{lower}\": \"{s}\","),
        format!("{{\"a\":1,\"{lower}\":\"{s}\",\"b\":2}}"),
        format!("{lower} = \"{s}\""),
        format!("curl -d '{{\"{lower}\":\"{s}\"}}' https://example.com"),
        format!("sh -c \"curl -d '{{\\\"{lower}\\\":\\\"{s}\\\"}}' https://example.com\""),
        format!("const {lower} = '{s}';"),
        format!("tool --{} {s} --verbose", lower.replace('_', "-")),
        format!("tool --{}={s}", lower.replace('_', "-")),
    ]
}

fn in_diff(line: &str, prefix: char) -> String {
    format!(
        "diff --git a/conf b/conf\nindex 83db48f..bf2a1c9 100644\n--- a/conf\n+++ b/conf\n\
         @@ -1,3 +1,3 @@ section\n before\n{prefix}{line}\n after\n"
    )
}

/// The secret is gone when no eight-character piece of it is left (or, for a short one, the whole).
fn leaks(out: &str, secret: &str) -> bool {
    let w = secret.len().min(8);
    (0..=secret.len() - w).any(|i| out.contains(&secret[i..i + w]))
}

/// Same lines, same prefixes, same hunk headers.
fn assert_same_shape(before: &str, after: &str) {
    assert_eq!(before.split('\n').count(), after.split('\n').count(), "{after}");
    for (a, b) in before.split('\n').zip(after.split('\n')) {
        if !before.contains("\n@@ ") {
            continue;
        }
        assert_eq!(a.chars().next(), b.chars().next(), "prefix changed: {b}");
        if a.starts_with("@@") {
            assert_eq!(a, b);
        }
    }
}

#[test]
fn no_generated_secret_survives() {
    let options = Options::default();
    let fixtures = fixtures();
    assert!(fixtures.len() >= 500, "{}", fixtures.len());
    let mut r = Rng(1);
    let mut score: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut missed = Vec::new();
    for f in &fixtures {
        let mut texts = vec![f.bare.clone()];
        texts.extend(assignments(f, &mut r));
        for i in 0..texts.len() {
            texts.push(in_diff(&texts[i], ['+', '-', ' '][i % 3]));
        }
        for text in texts {
            let out = scrub(&text, &options).unwrap();
            let entry = score.entry(f.detector).or_default();
            entry.1 += 1;
            if leaks(&out.text, &f.secret) {
                missed.push(format!("{}: {}", f.detector, out.text));
            } else {
                entry.0 += 1;
            }
            assert_same_shape(&text, &out.text);
            assert!(!format!("{:?}", out.findings).contains(&f.secret));
            for finding in &out.findings {
                let line = text[..finding.range.start].matches('\n').count() + 1;
                assert_eq!(finding.line, line);
                assert!(!text[finding.range.clone()].contains('\n'));
            }
            let again = scrub(&out.text, &options).unwrap();
            assert_eq!(again.text, out.text, "scrubbing twice changes nothing more");
        }
    }
    let (found, total) = score.values().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    println!("{} secrets, {found} of {total} placements removed", fixtures.len());
    for (d, (found, total)) in &score {
        println!("  {d}: {found}/{total}");
    }
    assert!(missed.is_empty(), "{} missed:\n{}", missed.len(), missed.join("\n"));
}

fn pem(r: &mut Rng, label: &str, lines: usize) -> (String, Vec<String>) {
    let body: Vec<String> =
        (0..lines).map(|i| if i + 1 == lines { r.chars(BASE64, 30) + "==" } else { r.chars(BASE64, 64) }).collect();
    (format!("-----BEGIN {label}-----\n{}\n-----END {label}-----", body.join("\n")), body)
}

#[test]
fn private_key_blocks_are_removed_with_one_marker_per_line() {
    let mut r = Rng(2);
    for kind in ["RSA ", "EC ", "OPENSSH ", "", "ENCRYPTED "] {
        for lines in [1, 3, 27] {
            let (block, body) = pem(&mut r, &format!("{kind}PRIVATE {}", "KEY"), lines);
            let n = lines + 2;
            let yaml = format!(
                "tls:\n  key: |\n{}\nnext: 1",
                block.lines().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n")
            );
            let diff = |p: &str| {
                let b: String = block.lines().map(|l| format!("{p}{l}\n")).collect();
                format!("--- a/k\n+++ b/k\n@@ -1,{n} +1,{n} @@\n{b}")
            };
            let js: String = block.lines().map(|l| format!("  '{l}\\n' +\n")).collect();
            let escaped = format!("KEY=\"{}\\n\"\nnext", block.replace('\n', "\\n"));
            for text in
                [block.clone(), block.replace('\n', "\r\n"), yaml, diff("+"), diff("-"), diff(" "), js, escaped.clone()]
            {
                let out = scrub(&text, &Options::default()).unwrap();
                assert!(body.iter().all(|b| !leaks(&out.text, b)), "{}", out.text);
                assert_same_shape(&text, &out.text);
                let expected = if text == escaped { 1 } else { n };
                assert_eq!(out.text.matches("[REDACTED:private_key]").count(), expected, "{}", out.text);
            }
            // A hunk that ends inside the block.
            let cut: String = diff("+").lines().take(3 + 1 + lines).map(|l| format!("{l}\n")).collect();
            let out = scrub(&cut, &Options::default()).unwrap();
            assert!(body.iter().all(|b| !leaks(&out.text, b)), "{}", out.text);
        }
    }
}

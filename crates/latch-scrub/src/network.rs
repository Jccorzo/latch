//! Credentials in `Authorization` headers, URLs, command flags and SQL.

use std::sync::LazyLock;

use regex::Regex;

use crate::layout::Line;
use crate::value::{average_chunk, is_expression, is_placeholder, is_strong};
use crate::Span;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid pattern")
}

/// `Authorization: Bearer x`, also as a map entry or a function argument.
static AUTHORIZATION: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r#"(?i)authorization\\*["'`]?\]?\s{0,4}(?:[:=,]|=>)\s{0,4}(?:[bf]?\\*["'`])?"#,
        r#"(?:(bearer|basic|token|apikey|api-key|digest|negotiate|bot)\s+)?([^\s"'`<>,;\\]+)"#
    ))
});
static BEARER: LazyLock<Regex> = LazyLock::new(|| re(r#"(?i)\b(bearer|basic)(?:\s+|%20)([a-z0-9._~+/\-]{16,}=*)"#));

/// Text that no one writes as part of a sentence: digits, or capitals inside a word.
fn is_token_like(v: &str) -> bool {
    is_strong(v) || v.len() >= 24 || v.bytes().skip(1).any(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

pub(crate) fn authorization(line: &str, offset: usize, out: &mut Vec<Span>) {
    for c in AUTHORIZATION.captures_iter(line) {
        let value = c.get(2).expect("group 2 always takes part");
        let v = value.as_str();
        let named = c.get(1).is_some();
        let secret = if named {
            v.len() >= 6 && is_token_like(v)
        } else {
            v.len() >= 12 && is_strong(v) && average_chunk(v) < 4.5
        };
        if secret && !is_placeholder(v) && !is_expression(v) {
            out.push(Span::new("authorization_header", offset + value.start()..offset + value.end(), 1));
        }
    }
    for c in BEARER.captures_iter(line) {
        let value = c.get(2).expect("group 2 always takes part");
        let v = value.as_str();
        // Basic credentials are plain base64; anything else after the word is a name in a sentence.
        let basic = c[1].eq_ignore_ascii_case("basic");
        if is_strong(v) && !is_placeholder(v) && average_chunk(v) < 4.0 && !(basic && v.contains(['_', '-', '.', '~']))
        {
            out.push(Span::new("authorization_header", offset + value.start()..offset + value.end(), 1));
        }
    }
}

/// Longest `user:password@host` looked at, so that a line of nothing but `://` stays cheap.
const MAX_AUTHORITY: usize = 1024;

/// The password in `scheme://user:password@host`, or a lone token in `scheme://token@host`.
pub(crate) fn url(line: &str, offset: usize, out: &mut Vec<Span>) {
    let bytes = line.as_bytes();
    let mut at = 0;
    while let Some(i) = line[at..].find("://") {
        let start = at + i + 3;
        at = start;
        if start < 4 || !bytes[start - 4].is_ascii_alphanumeric() {
            continue;
        }
        let limit = bytes.len().min(start + MAX_AUTHORITY);
        let stop = |b: u8| b.is_ascii_whitespace() || b"\"'`<>|\\".contains(&b);
        let end = start + bytes[start..limit].iter().position(|&b| stop(b)).unwrap_or(limit - start);
        let run = &bytes[start..end];
        let host_end = run.iter().position(|b| b"/?#".contains(b)).unwrap_or(run.len());
        let colon = run[..host_end].iter().position(|&b| b == b':');
        let mut sign = run[..host_end].iter().rposition(|&b| b == b'@');
        if let (None, Some(c)) = (sign, colon) {
            // A password with an unescaped `/`. `host:8080/a@b` has a port there instead.
            if !run[c + 1..host_end].iter().all(u8::is_ascii_digit) {
                sign = run.iter().rposition(|&b| b == b'@');
            }
        }
        let Some(sign) = sign else { continue };
        let from = match colon {
            Some(c) if c < sign => c + 1,
            _ => 0,
        };
        // Both ends are next to ASCII bytes, so they are character boundaries.
        let value = &line[start + from..start + sign];
        let secret = if from > 0 { !value.is_empty() } else { is_strong(value) && average_chunk(value) < 3.2 };
        if secret && !is_placeholder(value) && !value.starts_with('{') {
            out.push(Span::new("url_credentials", offset + start + from..offset + start + sign, 1));
            at = start + sign;
        }
    }
}

/// Commands that take a password in a short flag, and similar fixed phrases.
static PHRASES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        // curl -u user:password. The second part must look like a password when `curl` is not on the line.
        re(r#"(?:^|\s)(?:-u|--user|--proxy-user)[ =]?["']?[^\s:"'/]+:([^\s"']+)"#),
        re(r#"\bsshpass\s+-p\s*["']?([^\s"']+)"#),
        re(r#"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\s[^\n|;&]*?-p["']?([^\s"']+)"#),
        re(r#"\blogin\s[^\n|;&]*?\s-p[ =]["']?([^\s"']+)"#),
        re(r#"\bredis-cli\s[^\n|;&]*?-a\s+["']?([^\s"']+)"#),
        // .netrc
        re(r"\blogin\s+\S+\s+password\s+(\S+)"),
        // SQL
        re(r"(?i)\b(?:identified\s+by|password)\s+'([^']+)'"),
    ]
});

pub(crate) fn phrases(line: &str, offset: usize, out: &mut Vec<Span>) {
    for (i, r) in PHRASES.iter().enumerate() {
        for c in r.captures_iter(line) {
            let m = c.get(1).expect("group 1 always takes part");
            let v = m.as_str();
            let numeric = v.bytes().all(|b| b.is_ascii_digit() || b == b':');
            let sure = i != 0 || (!numeric && (line.contains("curl") || is_strong(v)));
            if sure && v.len() >= 4 && !is_placeholder(v) {
                out.push(Span::new("password", offset + m.start()..offset + m.end(), 1));
            }
        }
    }
}

/// `ENV NAME value` in a Dockerfile, `aws configure set name value`, `set name value`.
static PAIR: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)\b(?:env|setx?)\s+(?:-[a-z]+\s+)?([a-z0-9_.:/\-]{3,80})\s+["']?([^\s"'\-][^\s"']*)"#));

pub(crate) fn pairs(line: &str, offset: usize, out: &mut Vec<Span>) {
    for c in PAIR.captures_iter(line) {
        let value = c.get(2).expect("group 2 always takes part");
        if let Some(kind) = crate::assign::pair(&c[1], value.as_str()) {
            out.push(Span::new(kind, offset + value.start()..offset + value.end(), 2));
        }
    }
}

pub(crate) fn detect(text: &str, lines: &[Line], out: &mut Vec<Span>) {
    for l in lines {
        let line = &text[l.body.clone()];
        authorization(line, l.body.start, out);
        url(line, l.body.start, out);
        phrases(line, l.body.start, out);
        pairs(line, l.body.start, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(f: fn(&str, usize, &mut Vec<Span>), line: &str) -> Vec<String> {
        let mut out = Vec::new();
        f(line, 0, &mut out);
        out.iter().map(|s| line[s.range.clone()].to_string()).collect::<Vec<_>>()
    }

    #[test]
    fn headers() {
        let first = |l: &str| run(authorization, l).first().cloned();
        assert_eq!(first("Authorization: Bearer ab12cd34ef").as_deref(), Some("ab12cd34ef"));
        assert_eq!(first(r#"curl -H "Authorization: Basic dXNlcjpwYXNz" u"#).as_deref(), Some("dXNlcjpwYXNz"));
        assert_eq!(first(r#"{"Authorization": "token ab12cd34ef"}"#).as_deref(), Some("ab12cd34ef"));
        for l in [
            "Authorization: Bearer ${TOKEN}",
            "Authorization: Bearer <token>",
            "Authorization: Bearer token",
            r#"headers["Authorization"] = "Bearer " + token"#,
            "use bearer authentication for requests",
            "Authorization: required",
        ] {
            assert_eq!(first(l), None, "{l}");
        }
    }

    #[test]
    fn urls() {
        assert_eq!(run(url, "postgres://app:s3cr@et@db:5432/x"), ["s3cr@et"]);
        assert_eq!(run(url, "postgres://app:s3/cret@db:5432/x"), ["s3/cret"]);
        assert_eq!(run(url, "redis://:hunter2@h and amqp://u:pw@h"), ["hunter2", "pw"]);
        for l in [
            "http://localhost:8080/path@v1",
            "https://example.com/@scope/pkg",
            "https://user:${PASS}@host",
            "https://user:password@host",
            "ssh://git@github.com/a/b",
            "https://$USER:$PASS@host",
        ] {
            assert!(run(url, l).is_empty(), "{l}");
        }
    }

    #[test]
    fn name_and_value_as_two_words() {
        assert_eq!(run(pairs, "ENV DB_PASSWORD hunter2"), ["hunter2"]);
        assert_eq!(run(pairs, "aws configure set aws_secret_access_key abc123DEF456"), ["abc123DEF456"]);
        assert_eq!(run(pairs, "npm config set //r/:_authToken abc123DEF456"), ["abc123DEF456"]);
        for l in ["set password for user", "ENV TOKEN $TOKEN", "set token_count 12", "git config user.name Someone"] {
            assert!(run(pairs, l).is_empty(), "{l}");
        }
    }

    #[test]
    fn command_flags() {
        assert_eq!(run(phrases, "curl -u admin:swordfish https://h"), ["swordfish"]);
        assert_eq!(run(phrases, "sshpass -p hunter2 ssh h"), ["hunter2"]);
        assert_eq!(run(phrases, "mysql -u root -phunter2 db"), ["hunter2"]);
        assert_eq!(run(phrases, "docker login -u me -p hunter2 reg"), ["hunter2"]);
        assert_eq!(run(phrases, "ALTER USER a WITH PASSWORD 'hunter2';"), ["hunter2"]);
        assert!(run(phrases, "docker run -u 1000:1000 img").is_empty());
        assert!(run(phrases, "mkdir -p src/lib").is_empty());
    }
}

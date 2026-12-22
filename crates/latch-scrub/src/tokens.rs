//! Tokens with a format of their own, found wherever they appear.

use std::sync::LazyLock;

use regex::Regex;

use crate::value::is_filler;
use crate::Span;

/// What must follow a match for it to count.
#[derive(Clone, Copy, PartialEq)]
enum End {
    /// Fixed length: more letters or digits mean it is something else.
    Exact,
    /// Any length: the match grows over the rest of the token.
    Grow,
}

use End::{Exact, Grow};

/// Kind, pattern and end rule. Lengths have an upper bound so that a rejected
/// match can be retried one byte later at a bounded cost; `Grow` then covers
/// longer tokens. Order matters: where two match, the earlier names the finding.
const FORMATS: &[(&str, &str, End)] = &[
    // Cloud providers.
    ("aws_access_key", r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}", Exact),
    ("google_api_key", r"AIza[A-Za-z0-9_\-]{35}", Grow),
    ("google_oauth_secret", r"GOCSPX-[A-Za-z0-9_\-]{20,64}", Grow),
    ("google_oauth_token", r"ya29\.[A-Za-z0-9_\-]{20,200}", Grow),
    ("google_refresh_token", r"1//0[A-Za-z0-9_\-]{30,200}", Grow),
    ("azure_client_secret", r"[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.\-]{31,34}", Grow),
    ("digitalocean_token", r"do[opr]_v1_[a-f0-9]{64}", Exact),
    ("alibaba_access_key", r"LTAI[A-Za-z0-9]{12,20}", Exact),
    ("databricks_token", r"dapi[a-f0-9]{32}", Exact),
    // Source hosting.
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{30,255}", Grow),
    ("github_token", r"github_pat_[A-Za-z0-9_]{30,255}", Grow),
    ("gitlab_token", r"gl(?:pat|dt|rt|rtr|cbt|ptt|ft|imt|agent|oas|soat|ffct)-[A-Za-z0-9_\-]{20,255}", Grow),
    ("atlassian_token", r"ATATT3[A-Za-z0-9_\-=]{40,255}", Grow),
    // Chat.
    ("slack_token", r"xox[abeoprs](?:\.xox[bp])?-[A-Za-z0-9\-]{10,255}", Grow),
    ("slack_token", r"xapp-[0-9]-[A-Za-z0-9\-]{10,255}", Grow),
    ("slack_webhook", r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/\-]{20,255}", Grow),
    ("discord_webhook", r"discord(?:app)?\.com/api/webhooks/[0-9]{10,25}/[A-Za-z0-9_\-]{30,100}", Grow),
    ("discord_token", r"[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,45}", Grow),
    ("telegram_token", r"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}", Exact),
    // Payments and mail.
    ("stripe_key", r"[sr]k_(?:live|test|prod)_[A-Za-z0-9]{10,255}", Grow),
    ("stripe_webhook_secret", r"whsec_[A-Za-z0-9+/]{20,100}", Grow),
    ("square_token", r"sq0(?:atp|csp)-[A-Za-z0-9_\-]{20,60}", Grow),
    ("shopify_token", r"shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}", Exact),
    ("sendgrid_key", r"SG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{16,64}", Grow),
    ("twilio_key", r"SK[a-f0-9]{32}", Exact),
    ("mailgun_key", r"key-[a-f0-9]{32}", Exact),
    ("mailchimp_key", r"[a-f0-9]{32}-us[0-9]{1,2}", Exact),
    // Package registries.
    ("npm_token", r"npm_[A-Za-z0-9]{36}", Grow),
    ("pypi_token", r"pypi-[A-Za-z0-9_\-]{50,255}", Grow),
    ("rubygems_key", r"rubygems_[a-f0-9]{48}", Exact),
    ("docker_token", r"dckr_[po]at_[A-Za-z0-9_\-]{20,100}", Grow),
    // Model providers. The more specific prefixes come first.
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,255}", Grow),
    ("openrouter_key", r"sk-or-v1-[a-f0-9]{40,64}", Grow),
    ("openai_key", r"sk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_\-]{20,255}", Grow),
    ("openai_key", r"sk-[A-Za-z0-9]{32,64}", Grow),
    ("huggingface_token", r"hf_[A-Za-z0-9]{30,60}", Grow),
    ("groq_key", r"gsk_[A-Za-z0-9]{40,60}", Grow),
    ("replicate_token", r"r8_[A-Za-z0-9]{37}", Grow),
    ("xai_key", r"xai-[A-Za-z0-9]{60,100}", Grow),
    // Infrastructure.
    ("vault_token", r"hv[sbr]\.[A-Za-z0-9_\-]{24,255}", Grow),
    ("terraform_token", r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{40,100}", Grow),
    ("tailscale_key", r"tskey-[a-z]{3,12}-[A-Za-z0-9\-]{16,100}", Grow),
    ("doppler_token", r"dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9_\-.]{30,100}", Grow),
    ("planetscale_token", r"pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_\-.=]{30,100}", Grow),
    ("supabase_key", r"sbp_[a-f0-9]{40}", Exact),
    ("supabase_key", r"sb_secret_[A-Za-z0-9_\-]{20,100}", Grow),
    ("grafana_token", r"gl(?:sa|c)_[A-Za-z0-9_+/=]{32,255}", Grow),
    ("sentry_token", r"sntry[su]_[A-Za-z0-9_+/=]{40,255}", Grow),
    ("newrelic_key", r"NRAK-[A-Z0-9]{27}", Exact),
    ("postman_key", r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}", Exact),
    ("linear_key", r"lin_api_[A-Za-z0-9]{32,60}", Grow),
    ("notion_token", r"ntn_[A-Za-z0-9]{40,60}", Grow),
    ("age_secret_key", r"AGE-SECRET-KEY-1[0-9A-Z]{58}", Exact),
    // The start of every OpenSSH private key, for keys stored without their header.
    // RSA, elliptic curve and Ed25519 private keys likewise, by the encoding of their first fields.
    ("private_key", r"MII[B-K][A-Za-z0-9+/]{2}IBA(?:AK[BC]|DANBgkqhkiG9w0BAQEFAAS)[A-Za-z0-9+/=]{20,255}", Grow),
    ("private_key", r"M[A-Za-z0-9+/]{2,3}CAQAw(?:EwYHKoZIzj0C|BQYDK2Vw)[A-Za-z0-9+/=]{20,255}", Grow),
    ("private_key", r"b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=]{20,255}", Grow),
];

struct Format {
    kind: &'static str,
    regex: Regex,
    end: End,
}

static COMPILED: LazyLock<Vec<Format>> = LazyLock::new(|| {
    FORMATS.iter().map(|&(kind, p, end)| Format { kind, regex: Regex::new(p).expect("valid pattern"), end }).collect()
});

/// Signed tokens have two or three parts here; encrypted ones have five.
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*)?",
        r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
    ))
    .expect("valid pattern")
});

static AWS_SECRET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{40,}").expect("valid pattern"));

/// True when a token may start at `at`. The byte before must not continue a
/// word, unless it ends an escape such as `\n` or `%3D`.
fn starts_token(bytes: &[u8], at: usize) -> bool {
    if at == 0 || !bytes[at - 1].is_ascii_alphanumeric() {
        return true;
    }
    let escape = at >= 2 && bytes[at - 2] == b'\\' && b"nrtbf".contains(&bytes[at - 1]);
    let percent =
        at >= 3 && bytes[at - 3] == b'%' && bytes[at - 2].is_ascii_hexdigit() && bytes[at - 1].is_ascii_hexdigit();
    let ansi = at >= 3 && bytes[at - 1] == b'm' && bytes[at - 2].is_ascii_digit();
    escape || percent || ansi
}

pub(crate) fn detect(text: &str, out: &mut Vec<Span>) {
    let bytes = text.as_bytes();
    for f in COMPILED.iter() {
        let mut at = 0;
        while let Some(m) = f.regex.find_at(text, at) {
            let mut end = m.end();
            if f.end == Grow {
                end += grow(&bytes[end..]);
            }
            let ends = f.end == Grow || !bytes.get(end).is_some_and(u8::is_ascii_alphanumeric);
            if !starts_token(bytes, m.start()) || !ends {
                at = m.start() + 1;
                continue;
            }
            let token = &text[m.start()..end];
            if !is_stand_in(token) {
                out.push(Span::new(f.kind, m.start()..end, 0));
            }
            at = end;
        }
    }
    out.extend(JWT.find_iter(text).map(|m| Span::new("jwt", m.range(), 0)));
}

/// Length of the rest of the token. A dot counts only when the token goes on after it.
fn grow(rest: &[u8]) -> usize {
    let part = |b: u8| b.is_ascii_alphanumeric() || b"_-/+=".contains(&b);
    let mut n = 0;
    while n < rest.len()
        && (part(rest[n]) || (rest[n] == b'.' && rest.get(n + 1).is_some_and(u8::is_ascii_alphanumeric)))
    {
        n += 1;
    }
    n
}

/// The well-known documentation keys end in EXAMPLE; others are filled with `x`.
fn is_stand_in(token: &str) -> bool {
    token.ends_with("EXAMPLE") || token.ends_with("EXAMPLEKEY") || is_filler(token)
}

/// An AWS secret key has no prefix. It is recognised without a key name only
/// within two lines of an access key id, where the two are normally kept together.
pub(crate) fn detect_aws_secret(text: &str, lines: &[crate::layout::Line], out: &mut Vec<Span>) {
    let mut ids: Vec<usize> = out.iter().filter(|s| s.kind == "aws_access_key").map(|s| s.range.start).collect();
    ids.sort_unstable();
    let mut next = 0;
    for id in ids {
        let line = lines.partition_point(|l| l.body.end < id);
        let first = line.saturating_sub(2).max(next);
        let last = (line + 3).min(lines.len());
        next = next.max(last);
        for l in lines.get(first..last).unwrap_or_default() {
            for m in AWS_SECRET.find_iter(&text[l.body.clone()]) {
                let v = m.as_str();
                if v.len() == 40 && !crate::value::is_hex(v) && crate::value::average_chunk(v) < 3.0 {
                    out.push(Span::new("aws_secret_key", l.body.start + m.start()..l.body.start + m.end(), 0));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(&str, &str)> {
        let mut out = Vec::new();
        detect(text, &mut out);
        out.iter()
            .map(|s| {
                (FORMATS.iter().map(|f| f.0).chain(["jwt"]).find(|k| *k == s.kind).unwrap(), &text[s.range.clone()])
            })
            .collect()
    }

    fn body(n: usize) -> String {
        "k7Qz2".chars().cycle().take(n).collect()
    }

    #[test]
    fn finds_a_token_between_other_text() {
        let t = format!("{}_{}", "ghp", body(36));
        assert_eq!(found(&format!("a {t}, b")), [("github_token", t.as_str())]);
        assert_eq!(found(&format!(r"a\n{t}")), [("github_token", t.as_str())], "after an escape");
        assert_eq!(found(&format!("x{t}")), [], "inside a word");
    }

    #[test]
    fn a_long_token_is_covered_to_its_end() {
        let t = format!("{}-{}-{}", "sk", "ant", body(900));
        assert_eq!(found(&t), [("anthropic_key", t.as_str())]);
    }

    #[test]
    fn a_fixed_length_key_inside_a_longer_run_is_not_a_key() {
        let t = format!("{}{}", "AKIA", "Q2W3E4R5T6Y7U8I9");
        assert_eq!(found(&t), [("aws_access_key", t.as_str())]);
        assert_eq!(found(&format!("{t}ZZ")), []);
    }

    #[test]
    fn documentation_keys_stay() {
        assert_eq!(found(&["AKIA", "IOSFODNN7", "EXAMPLE"].concat()), []);
        assert_eq!(found(&format!("{}_{}", "ghp", "x".repeat(36))), []);
    }

    #[test]
    fn json_web_tokens() {
        let t = format!("{}{}.{}{}.{}", "ey", "JhbGciOiJIUzI1NiJ9", "ey", "JzdWIiOiIxIn0", body(43));
        assert_eq!(found(&format!("jwt {t};")), [("jwt", t.as_str())]);
    }
}

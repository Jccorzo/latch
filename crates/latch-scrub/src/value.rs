//! Decides whether a string looks like a secret, a placeholder or ordinary code.

use std::sync::LazyLock;

use regex::Regex;

/// Words that only name a secret, or stand in for one.
const VOCABULARY: &[&str] = &[
    "a",
    "access",
    "an",
    "any",
    "api",
    "app",
    "argument",
    "auth",
    "authorization",
    "base64",
    "basic",
    "bearer",
    "bool",
    "boolean",
    "buffer",
    "bytes",
    "char",
    "client",
    "confirm",
    "confirmation",
    "credential",
    "credentials",
    "csrf",
    "current",
    "database",
    "db",
    "default",
    "disabled",
    "empty",
    "enabled",
    "encrypted",
    "false",
    "field",
    "file",
    "flag",
    "for",
    "from",
    "header",
    "here",
    "hidden",
    "id",
    "inherit",
    "input",
    "int",
    "integer",
    "invalid",
    "is",
    "jwt",
    "key",
    "keys",
    "max",
    "min",
    "missing",
    "must",
    "my",
    "name",
    "new",
    "nil",
    "none",
    "null",
    "number",
    "oauth",
    "oauth2",
    "object",
    "old",
    "option",
    "optional",
    "or",
    "param",
    "parameter",
    "pass",
    "passphrase",
    "passwd",
    "password",
    "private",
    "public",
    "pwd",
    "read",
    "redacted",
    "refresh",
    "required",
    "secret",
    "secrets",
    "self",
    "session",
    "str",
    "string",
    "text",
    "the",
    "this",
    "to",
    "token",
    "tokens",
    "true",
    "type",
    "undefined",
    "unknown",
    "unset",
    "user",
    "username",
    "value",
    "varchar",
    "void",
    "with",
    "write",
    "xsrf",
    "your",
    "set",
    "env",
    "stdin",
    "prompt",
    "as",
    "if",
    "not",
    "be",
    "will",
    "can",
    "on",
    "in",
    "and",
    "args",
    "arguments",
    "options",
    // Algorithm names, common next to keys and tokens.
    "aes",
    "argon2",
    "bcrypt",
    "ed25519",
    "es256",
    "hmac",
    "hs256",
    "hs512",
    "md5",
    "rs256",
    "rsa",
    "sha1",
    "sha256",
    "sha512",
];

/// Words that mark a value as a stand-in when it holds nothing random besides.
const STAND_INS: &[&str] = &[
    "changeme",
    "change-me",
    "change_me",
    "change-this",
    "change_this",
    "changethis",
    "dummy",
    "example",
    "fixme",
    "insert",
    "notreal",
    "not-a-real",
    "placeholder",
    "replace",
    "todo",
    "your-",
    "your_",
    "yourpassword",
    "yoursecret",
    "yourtoken",
    "redacted",
];

pub(crate) fn is_vocabulary(word: &str) -> bool {
    VOCABULARY.contains(&word)
}

/// Splits `someKey_name-2` into `some`, `key`, `name`, `2`, in lower case. Digits stay with their word.
pub(crate) fn words(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        let after_lower = i > 0 && (chars[i - 1].is_lowercase() || chars[i - 1].is_ascii_digit());
        let ends_acronym =
            i > 0 && chars[i - 1].is_uppercase() && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
        if c.is_uppercase() && (after_lower || ends_acronym) && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        current.extend(c.to_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Placeholders, variable references and words that name a secret without being one.
pub(crate) fn is_placeholder(value: &str) -> bool {
    let v = value.trim();
    let v = v.strip_suffix("\\n").unwrap_or(v);
    if v.is_empty() || is_reference(v) || v.contains("[REDACTED") && !has_secret_beside_marker(v) {
        return true;
    }
    if v.starts_with('<') && v.ends_with('>') || v.starts_with("{{") || v.starts_with("...") || v.starts_with('…') {
        return true;
    }
    if is_filler(v) || is_template(v) {
        return true;
    }
    // Nothing longer than this is only a name.
    let ws = if v.len() <= 64 { words(v) } else { Vec::new() };
    // Upper case is one word per underscore, so SOME_TOKEN is covered here too.
    if ws.iter().all(|w| is_vocabulary(w) || (w.len() <= 3 && w.bytes().all(|b| b.is_ascii_digit())))
        && ws.iter().any(|w| is_vocabulary(w))
    {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    STAND_INS.iter().any(|s| {
        lower.contains(s) && {
            let rest = lower.replacen(s, " ", 1);
            !rest.split(|c: char| !c.is_ascii_alphanumeric()).any(|r| r.len() >= 10 && has_letter_and_digit(r))
        }
    })
}

/// A value that is a reference to something held elsewhere: `$VAR`, `${VAR}`,
/// `$(command)`, `%VAR%`, `process.env.X`.
fn is_reference(v: &str) -> bool {
    if v.starts_with("${") || v.starts_with("$(") || v.starts_with("#{") || v.starts_with('`') {
        return true;
    }
    let ident = |s: &str| {
        !s.is_empty()
            && !s.as_bytes()[0].is_ascii_digit()
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b':')
    };
    if let Some(rest) = v.strip_prefix('$') {
        return ident(rest) || rest.len() <= 1;
    }
    if let Some(rest) = v.strip_prefix('%').and_then(|r| r.strip_suffix('%')) {
        return ident(rest);
    }
    ["process.env", "import.meta.env", "os.environ", "os.getenv", "std::env", "env::var", "ENV[", "env.", "secrets."]
        .iter()
        .any(|p| v.starts_with(p))
}

/// `{user}:{pass}` or `{0}-suffix`: nothing that looks like a secret outside the braces.
fn is_template(v: &str) -> bool {
    let mut outside = String::new();
    let mut rest = v;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((name, tail)) = after.split_once('}') else { return false };
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:?#".contains(&b)) {
            return false;
        }
        outside.push_str(before);
        rest = tail;
    }
    rest.len() < v.len() && {
        outside.push_str(rest);
        !is_strong(&outside)
    }
}

/// `xxxx`, `****`, `0000`: at least half of the value is one repeated character.
pub(crate) fn is_filler(v: &str) -> bool {
    let body = v.rsplit(['_', '-']).next().unwrap_or(v);
    let body = if body.len() * 2 >= v.len() { body } else { v };
    let (mut best, mut run, mut last) = (0, 0, '\0');
    for c in body.chars() {
        run = if c == last { run + 1 } else { 1 };
        last = c;
        best = best.max(run);
    }
    best >= 3 && best * 2 >= body.chars().count()
}

fn has_secret_beside_marker(v: &str) -> bool {
    let mut rest = v;
    let mut left = 0;
    while let Some(i) = rest.find("[REDACTED") {
        left += i;
        match rest[i..].find(']') {
            Some(end) => rest = &rest[i + end + 1..],
            None => return true,
        }
    }
    left + rest.len() >= 6
}

pub(crate) fn has_letter_and_digit(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_alphabetic()) && s.bytes().any(|b| b.is_ascii_digit())
}

/// Clearly not a plain word: letters with digits, unusual punctuation, or random.
pub(crate) fn is_strong(v: &str) -> bool {
    if v.len() < 6 || v.contains(char::is_whitespace) || is_url(v) || is_path(v) {
        return false;
    }
    let mixed = has_letter_and_digit(v);
    let symbols = v.bytes().filter(|b| b"!@#$%^&*+=?~".contains(b)).count();
    let letters = v.bytes().any(|b| b.is_ascii_alphabetic());
    mixed || (v.len() >= 8 && letters && symbols > 0) || looks_random(v)
}

pub(crate) fn is_url(v: &str) -> bool {
    v.find("://").is_some_and(|i| i > 0 && i < 16 && v[..i].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+'))
}

/// A file path. Random text with slashes, such as a base64 key, is not one.
pub(crate) fn is_path(v: &str) -> bool {
    let rooted = ["/", "./", "../", "~/", "file:"].iter().any(|p| v.starts_with(p));
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b);
    rooted && v.bytes().skip(1).all(ok) && !v.split('/').any(|s| s.len() >= 12 && average_chunk(s) < 2.8)
}

/// `a.b.c`, `Self::x`, `obj->field`, `call(...)`, `list[0]`: code, not a literal value.
pub(crate) fn is_expression(v: &str) -> bool {
    let v = v.trim_start_matches(['&', '*', '!', '$', '@']);
    let ident = |s: &str| {
        s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let head_len = v.bytes().take_while(|b| b.is_ascii_alphanumeric() || b"_.:->?".contains(b)).count();
    let (head, tail) = v.split_at(head_len);
    let parts: Vec<&str> = head.split(['.', ':', '>', '-', '?']).filter(|s| !s.is_empty()).collect();
    let code_head = !parts.is_empty() && parts.iter().all(|p| ident(p));
    // `name!(` is a macro call.
    if code_head && tail.strip_prefix('!').unwrap_or(tail).starts_with(['(', '[', '{', '<']) {
        return true;
    }
    let chained = head.contains('.') || head.contains("::") || head.contains("->");
    code_head && tail.is_empty() && chained && !parts.iter().any(|p| p.len() >= 12 && average_chunk(p) < 2.8)
}

pub(crate) fn is_hex(s: &str) -> bool {
    let s = s.strip_prefix("0x").unwrap_or(s);
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Average length of the pieces a reader would see as words or numbers. Names
/// score 4 or more, random text about 2.
pub(crate) fn average_chunk(s: &str) -> f64 {
    let (mut chunks, mut letters) = (0usize, 0usize);
    let mut last = 0u8;
    let mut upper_run = 0;
    for b in s.bytes() {
        let class = match b {
            b'a'..=b'z' => b'a',
            b'A'..=b'Z' => b'A',
            b'0'..=b'9' => b'0',
            _ => 0,
        };
        if class != 0 {
            letters += 1;
            let capitalised = class == b'a' && last == b'A' && upper_run == 1;
            if class != last && !capitalised {
                chunks += 1;
            }
        }
        upper_run = if class == b'A' { upper_run + 1 } else { 0 };
        last = class;
    }
    if chunks == 0 {
        f64::MAX
    } else {
        letters as f64 / chunks as f64
    }
}

fn shannon(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    s.bytes().for_each(|b| counts[b as usize] += 1);
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| f64::from(c) / n).map(|p| -p * p.log2()).sum()
}

static UUID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}").expect("valid pattern"));

/// Whether a string of 24 characters or more looks generated rather than written.
/// Hexadecimal text is never random here: it is far more often a hash or an id.
pub(crate) fn looks_random(s: &str) -> bool {
    let s = s.trim_end_matches('=');
    if s.len() < 24 || is_hex(s) {
        return false;
    }
    if !scores_random(s) {
        return false;
    }
    // An id or a hash inside a path says nothing about the rest of it.
    let without = UUID.replace_all(s, "");
    let is_id = |p: &str| p.len() >= 16 && is_hex(p);
    let rest: Vec<&str> = without.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !is_id(p)).collect();
    rest.iter().map(|p| p.len()).sum::<usize>() >= 24 && scores_random(&rest.join("-"))
}

fn scores_random(s: &str) -> bool {
    let longest = s.split(|c: char| !c.is_ascii_alphanumeric()).map(str::len).max().unwrap_or(0);
    let lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let digit = s.bytes().any(|b| b.is_ascii_digit());
    let separators = s.bytes().filter(|b| matches!(b, b'_' | b'-' | b'.')).count();
    if longest < 12 || (separators >= 4 && separators * 9 > s.len()) || shannon(s) < 3.6 {
        return false;
    }
    let limit = match (lower && upper, digit) {
        // Separators in a random string are rare; names are full of them.
        (true, true) if separators == 0 => 3.0,
        (true, true) => 2.8,
        (true, false) => 2.3,
        // One letter case: ULIDs and similar ids are shorter than this.
        (false, true) if s.len() >= 32 => 3.2,
        _ => return false,
    };
    average_chunk(s) <= limit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_words() {
        assert_eq!(words("dbPassword_v2"), ["db", "password", "v2"]);
        assert_eq!(words("AWSSecretKey"), ["aws", "secret", "key"]);
        assert_eq!(words("API_KEY"), ["api", "key"]);
    }

    #[test]
    fn placeholders() {
        for v in [
            "changeme",
            "xxxx",
            "XXXXXXXXXXXX",
            "<your-token>",
            "${VAR}",
            "$VAR",
            "$(cat f)",
            "process.env.X",
            "your-api-key-here",
            "********",
            "{{ .Values.token }}",
            "%TOKEN%",
            "null",
            "password",
            "accessToken",
            "MY_TOKEN",
            "[REDACTED:password]",
            "ghp_xxxxxxxxxxxxxxxxxxxx",
            "...",
        ] {
            assert!(is_placeholder(v), "{v}");
        }
        for v in ["hunter2", "swordfish", "password123", "$ecret!pass", "[REDACTED:x]s3cretvalue", "root"] {
            assert!(!is_placeholder(v), "{v}");
        }
    }

    #[test]
    fn expressions() {
        for v in ["user.token", "get_token()", "Self::KEY", "tokens[0]", "&self.secret", "Option<String>"] {
            assert!(is_expression(v), "{v}");
        }
        for v in ["hunter2", "correct-horse", "abc", "p4ss.w0rd!"] {
            assert!(!is_expression(v), "{v}");
        }
    }

    #[test]
    fn names_and_hashes_are_not_random() {
        for v in [
            "getUserAccountByIdentifierV2FromCache",
            "0123456789abcdef0123456789abcdef01234567",
            "123e4567-e89b-12d3-a456-426614174000",
            "src/components/Button2/ButtonGroupItem.tsx",
            "TestParseConfigReturnsErrorWhenFileIsMissing",
            "MAX_CONCURRENT_CONNECTIONS_PER_HOST_V2",
        ] {
            assert!(!looks_random(v), "{v}");
        }
    }

    #[test]
    fn paths_and_urls() {
        assert!(is_path("/run/secrets/db_password"));
        assert!(!is_path(&["/k9X", "qT2vB", "7LmN4", "pR8sW"].concat()));
        assert!(is_url("https://example.com/token"));
        assert!(!is_url("://x"));
    }
}

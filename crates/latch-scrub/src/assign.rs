//! Values given to a name that suggests a secret, in env, YAML, JSON, TOML,
//! XML, shell and source code, and the fallback for random-looking strings.
//!
//! Each line is read once from left to right. At each operator (`=`, `:`,
//! `=>`, a flag, ...) the name before it and the value after it are examined.
//! Values are judged on a bounded prefix and skipped once taken, so the work
//! stays linear in the input.

use crate::layout::Line;
use crate::value::{
    average_chunk, has_letter_and_digit, is_expression, is_path, is_placeholder, is_strong, is_url, is_vocabulary,
    looks_random, words,
};
use crate::Span;

/// Longest name read before an operator.
const MAX_KEY: usize = 128;
/// How much of a value is used to decide what it is.
const MAX_JUDGED: usize = 192;
/// Longest string the entropy fallback considers. Longer ones are encoded data.
const MAX_RANDOM: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Class {
    Password,
    Secret,
    Token,
}

/// What the name before an operator says about the value.
#[derive(Debug, Clone)]
struct Key {
    class: Class,
    kind: &'static str,
    /// `DB_PASSWORD`: a constant or an environment variable.
    upper: bool,
    /// More than the bare word, as in `access_token`. A lone `token` is often a parser's.
    qualified: bool,
}

/// Last words of names that are about a secret but do not hold one.
const NOT_VALUES: &[&str] = &[
    "algorithm",
    "alg",
    "arn",
    "at",
    "attempts",
    "button",
    "class",
    "count",
    "description",
    "dir",
    "endpoint",
    "error",
    "expires",
    "expiration",
    "expiry",
    "field",
    "file",
    "format",
    "generator",
    "header",
    "help",
    "hint",
    "host",
    "id",
    "ids",
    "index",
    "in",
    "input",
    "issuer",
    "kind",
    "label",
    "len",
    "length",
    "lifetime",
    "limit",
    "location",
    "manager",
    "message",
    "min",
    "max",
    "mode",
    "name",
    "names",
    "namespace",
    "parameter",
    "path",
    "pattern",
    "permissions",
    "placeholder",
    "policy",
    "prefix",
    "provider",
    "ref",
    "regex",
    "region",
    "required",
    "reset",
    "resolver",
    "rotation",
    "rules",
    "scope",
    "scopes",
    "service",
    "size",
    "source",
    "status",
    "store",
    "strength",
    "suffix",
    "text",
    "title",
    "ttl",
    "type",
    "types",
    "uri",
    "url",
    "usage",
    "validator",
    "version",
    "visible",
    "budget",
    "cost",
    "price",
];

/// Names whose random-looking value is public: checksums, ids and versions.
const PUBLIC_VALUES: &[&str] = &[
    "challenge",
    "checksum",
    "commit",
    "cursor",
    "digest",
    "etag",
    "fingerprint",
    "h1",
    "hash",
    "id",
    "ids",
    "integrity",
    "md5",
    "narhash",
    "rev",
    "revision",
    "sha",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "tree",
    "uuid",
    "version",
    "resolved",
    "data",
];

/// Prefixes of public identifiers that look random.
const PUBLIC_PREFIXES: &[&str] = &[
    "sha1-",
    "sha256-",
    "sha384-",
    "sha512-",
    "price_",
    "prod_",
    "cus_",
    "sub_",
    "evt_",
    "acct_",
    "pi_",
    "pm_",
    "in_",
    "ch_",
    "pk_live_",
    "pk_test_",
    "_ZN",
    "_R",
    "ssh-",
    "AAAAB3NzaC1",
    "AAAAC3NzaC1",
    "AAAAE2VjZHNh",
];

/// How images, fonts, PDF, gzip and zip files begin once encoded in base64.
const ENCODED_FILES: &[&str] = &[
    "iVBORw0KGgo",
    "/9j/",
    "R0lGOD",
    "UklGR",
    "PHN2Zy",
    "PD94bWwg",
    "JVBERi0",
    "AAABAA",
    "d09GM",
    "d09GR",
    "T1RUTw",
    "AAEAAA",
    "Qk0",
    "SUkq",
    "TU0AK",
    "H4sI",
    "UEsDB",
];

/// How certificates begin once encoded. Private keys can begin the same way,
/// so this says nothing about a value that has a telling name.
const ENCODED_CERTIFICATES: &[&str] = &["MIIB", "MIIC", "MIID", "MIIE", "MIIF", "MIIG", "MIIH", "LS0tLS1CRUdJTiBDRVJU"];

const SECRET_WORDS: &[(&str, Class, &str)] = &[
    ("password", Class::Password, "password"),
    ("passwd", Class::Password, "password"),
    ("passphrase", Class::Password, "password"),
    ("passcode", Class::Password, "password"),
    ("apikey", Class::Secret, "api_key"),
    ("accesskey", Class::Secret, "api_key"),
    ("authkey", Class::Secret, "api_key"),
    ("privatekey", Class::Secret, "private_key"),
    ("secretkey", Class::Secret, "secret"),
    ("signingkey", Class::Secret, "secret"),
    ("encryptionkey", Class::Secret, "secret"),
    ("credential", Class::Secret, "secret"),
    ("credentials", Class::Secret, "secret"),
    ("secret", Class::Secret, "secret"),
    ("token", Class::Token, "token"),
];

/// `<word> key` names that hold a secret.
const KEY_WORDS: &[(&str, &str)] = &[
    ("api", "api_key"),
    ("access", "api_key"),
    ("auth", "api_key"),
    ("service", "api_key"),
    ("app", "api_key"),
    ("application", "api_key"),
    ("subscription", "api_key"),
    ("account", "secret"),
    ("private", "private_key"),
    ("secret", "secret"),
    ("signing", "secret"),
    ("encryption", "secret"),
    ("decryption", "secret"),
    ("master", "secret"),
    ("shared", "secret"),
    ("session", "secret"),
    ("storage", "secret"),
    ("cookie", "secret"),
    ("hmac", "secret"),
    ("jwt", "secret"),
    ("license", "secret"),
    ("webhook", "secret"),
    ("deploy", "secret"),
];

fn classify_key(name: &str) -> Option<Key> {
    let name = name.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let mut ws = words(name);
    // DB_PASSWORD_2, API_KEY_PROD, TOKEN_VALUE hold the same thing as without the last word.
    let ignorable = |w: &str| {
        w.bytes().all(|b| b.is_ascii_digit())
            || matches!(w, "value" | "prod" | "production" | "dev" | "staging" | "test" | "live" | "base64" | "b64")
            || matches!(w, "current" | "previous" | "old" | "new" | "primary" | "secondary" | "raw" | "plain" | "hash")
    };
    while ws.len() > 1 && ws.last().is_some_and(|w| ignorable(w)) {
        ws.pop();
    }
    let last = ws.last()?.as_str();
    if NOT_VALUES.contains(&last) {
        return None;
    }
    let has_letters = name.bytes().any(|b| b.is_ascii_alphabetic());
    let upper = has_letters && !name.bytes().any(|b| b.is_ascii_lowercase());
    let qualified = ws.len() > 1;
    let key = |class, kind| Some(Key { class, kind, upper, qualified });

    if ws.iter().any(|w| w == "aws") && name.to_ascii_lowercase().contains("secret")
        || ws.ends_with(&["secret".into(), "access".into(), "key".into()])
        || last.ends_with("secretaccesskey")
    {
        return key(Class::Secret, "aws_secret_key");
    }
    if let Some((word, class, kind)) = SECRET_WORDS.iter().find(|(w, ..)| last.ends_with(w)) {
        // PGPASSWORD, dbpassword: the word is glued to another one.
        let glued = last.len() > word.len();
        return Some(Key { class: *class, kind, upper, qualified: qualified || glued });
    }
    if (last == "pass" || last == "pwd") && qualified || last == "pass" && upper {
        return key(Class::Password, "password");
    }
    // `_auth` in an npm configuration file, `"auth"` in a Docker one.
    if name.eq_ignore_ascii_case("auth") {
        return Some(Key { class: Class::Token, kind: "token", upper: false, qualified: false });
    }
    if last == "key" || last == "keys" && upper {
        let before = &ws[..ws.len() - 1];
        if let Some((_, kind)) = before.last().and_then(|w| KEY_WORDS.iter().find(|(k, _)| k == w)) {
            // `publicAccessKey` and `PUBLIC_API_KEY` are still access keys; `public key` is not in the list.
            return key(Class::Secret, kind);
        }
    }
    None
}

/// For commands that take a name and a value as two words: `ENV API_KEY x`.
pub(crate) fn pair(name: &str, value: &str) -> Option<&'static str> {
    let key = classify_key(name)?;
    let plain_word = value.bytes().all(|b| b.is_ascii_lowercase());
    (!is_placeholder(value) && (is_strong(value) || (key.upper && !plain_word && value.len() >= 6))).then_some(key.kind)
}

/// How the value is attached to its name.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    /// `KEY=value`, `--key=value`, `?key=value`, `--key value`.
    Tight,
    /// `key = value`.
    Spaced,
    /// `key: value`, `"key": value`, `"key" => value`.
    Colon,
    /// Comparison, function argument: only clear secrets count.
    Weak,
}

/// Where a value sits in the line and what surrounds it.
struct Value<'a> {
    text: &'a str,
    start: usize,
    end: usize,
    quoted: bool,
    /// Nothing but a comment follows on the line.
    whole: bool,
}

fn is_secret(key: &Key, v: &Value, op: Op) -> bool {
    let s = v.text;
    let marker_free = !is_placeholder(s) && !is_url(s);
    if !marker_free || s.contains("${") || s.contains("{{") || s.contains("$(") {
        // `${VAR:-default}` holds a real default.
        return s
            .strip_prefix("${")
            .and_then(|r| r.split_once(":-"))
            .is_some_and(|(_, d)| is_strong(d.trim_end_matches('}')) && !is_placeholder(d.trim_end_matches('}')));
    }
    if s.strip_prefix("0x").is_some_and(|h| h.len() <= 16 && h.bytes().all(|b| b.is_ascii_hexdigit() || b == b',')) {
        return false;
    }
    let numeric = s.bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b'_' || b == b',');
    if numeric {
        return key.class != Class::Token && s.len() >= 6 && s.bytes().all(|b| b.is_ascii_digit());
    }
    if is_path(s) && !(key.upper && key.class == Class::Password && !s[1..].contains('/')) {
        return false;
    }
    if key.class == Class::Token && !key.qualified && !key.upper && !is_strong(s) {
        return false;
    }
    if op == Op::Weak {
        return is_strong(s);
    }
    let min = if key.class == Class::Password && key.upper { 4 } else { 6 };
    if s.len() < min {
        return false;
    }
    let alphabetic = s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-');
    let ws = words(s);
    let names_a_secret = ws.len() > 1
        && ws.iter().any(|w| {
            is_vocabulary(w) && w.len() > 2
                || SECRET_WORDS.iter().any(|(k, ..)| {
                    let w =
                        if key.class == Class::Password { w } else { w.trim_end_matches(|c: char| c.is_ascii_digit()) };
                    w.ends_with(k)
                })
        });
    if v.quoted {
        if s.contains(char::is_whitespace) {
            return s.split_whitespace().any(|w| is_strong(w) && w.len() >= 8 && !is_expression(w))
                || (key.upper && key.class == Class::Password && !names_a_secret);
        }
        // `"auth.password.label"`, `"db-token"`: a name, unless an environment variable or a password holds it.
        let dotted =
            s.contains('.') && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphabetic()));
        let plain = alphabetic || is_identifier(s) && ws.iter().all(|w| !has_letter_and_digit(w)) && s.contains('_');
        let name = plain && names_a_secret && key.class != Class::Password;
        return key.upper || !(dotted || name);
    }
    if s.starts_with(['{', '[', '(', '|', '>', '<', '&', '*', '"', '\'', '\\']) && op != Op::Tight {
        return false;
    }
    if s.ends_with(')') && s.contains('(') || (is_expression(s) && !(key.upper && op == Op::Tight && !s.contains('(')))
    {
        return false;
    }
    // Letters only, but not in the shape of a name.
    let letters = s.bytes().all(|b| b.is_ascii_alphabetic());
    if letters && s.len() >= 20 && !names_a_secret && average_chunk(s) < 3.6 {
        return true;
    }
    // From here on the value is a bare word: a secret, or the name of a variable or a type.
    match op {
        Op::Tight if key.upper => true,
        Op::Tight => !alphabetic || (v.whole && !names_a_secret && !s.contains('_')),
        _ if s.starts_with(['!', '@', '%', '+', '-', '=']) && !has_letter_and_digit(s) => false,
        Op::Spaced => !alphabetic && !(names_a_secret && is_identifier(s)),
        _ if alphabetic => {
            let lower = s.bytes().all(|b| b.is_ascii_lowercase());
            v.whole && !names_a_secret && (key.upper || (lower && key.class == Class::Password))
        }
        _ => !(names_a_secret && is_identifier(s)),
    }
}

fn is_identifier(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !looks_random(s)
}

fn is_quote(b: u8) -> bool {
    matches!(b, b'"' | b'\'' | b'`')
}

/// Reads the name that ends at `end` (not included). Returns it with its
/// start and whether it was in quotes.
fn key_before(line: &str, mut end: usize) -> Option<(&str, usize, bool)> {
    let b = line.as_bytes();
    let back = |end: &mut usize, ok: &dyn Fn(u8) -> bool, max: usize| {
        let from = *end;
        while *end > 0 && from - *end < max && ok(b[*end - 1]) {
            *end -= 1;
        }
    };
    back(&mut end, &|c| c == b' ' || c == b'\t', 32);
    back(&mut end, &|c| matches!(c, b'?' | b'!' | b']' | b'['), 3);
    let before_quote = end;
    if end > 0 && is_quote(b[end - 1]) {
        end -= 1;
        back(&mut end, &|c| c == b'\\', 8);
    }
    let quoted = end < before_quote;
    let mut start = end;
    back(&mut start, &|c| c.is_ascii_alphanumeric() || b"_-.$".contains(&c), MAX_KEY);
    (start < end).then(|| (&line[start..end], start, quoted))
}

/// Length of the run at `at` that could be one random token.
fn random_run(b: &[u8], at: usize) -> usize {
    let n = b[at..].iter().take_while(|&&c| c.is_ascii_alphanumeric() || b"+/_-.~".contains(&c)).count();
    let pad = b[at + n..].iter().take(3).take_while(|&&c| c == b'=').count();
    // `password=x` is not padded text: the padding must be at the end.
    let ends = b.get(at + n + pad).is_none_or(|&c| c.is_ascii_whitespace() || b"\"'`,;)}]&<\\".contains(&c));
    if pad <= 2 && ends {
        n + pad
    } else {
        n
    }
}

/// State carried from one line to the next.
#[derive(Default)]
struct Carry {
    /// The previous line ended after `name:` or `name =`; a quoted value may follow.
    value_next: Option<Key>,
    /// The previous line was `name: DB_PASSWORD`; `value: x` may follow.
    named: Option<Key>,
    /// Inside a YAML block (`key: |`) that belongs to this name, at this indentation.
    block: Option<(Key, usize)>,
    /// The previous line held encoded file data that may go on in further strings.
    file_data: bool,
}

pub(crate) fn detect(text: &str, lines: &[Line], entropy: bool, out: &mut Vec<Span>) {
    let mut carry = Carry::default();
    for l in lines {
        if l.boundary {
            carry = Carry::default();
        }
        scan_line(&text[l.body.clone()], l.body.start, entropy, &mut carry, out);
    }
}

fn scan_line(line: &str, offset: usize, entropy: bool, carry: &mut Carry, out: &mut Vec<Span>) {
    let trimmed = line.trim();
    let indent = line.len() - line.trim_start().len();
    if let Some((key, level)) = &carry.block {
        if trimmed.is_empty() {
            return;
        }
        if indent > *level {
            if !is_placeholder(trimmed) {
                out.push(Span::new(key.kind, offset + indent..offset + indent + trimmed.len(), 2));
            }
            return;
        }
        carry.block = None;
    }
    let mut scan = Scan {
        line,
        offset,
        entropy: entropy && !(carry.file_data && is_only_data(trimmed)),
        named: carry.named.take(),
        next_named: None,
        quote: None,
        out,
    };
    let mut i = 0;
    if let Some(key) = carry.value_next.take() {
        if trimmed.starts_with(['"', '\'', '`']) {
            i = scan.value(&key, indent, Op::Colon).unwrap_or(0);
        }
    }
    scan.run(i);
    carry.named = scan.next_named.take();
    carry.file_data = holds_file_data(line) || (carry.file_data && is_only_data(trimmed));

    // What the end of the line says about the next one.
    let t = trimmed.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '+');
    if let Some(head) = t.strip_suffix(['|', '>']).map(str::trim_end).and_then(|h| h.strip_suffix(':')) {
        if let Some(key) = key_before(head, head.len()).and_then(|(k, ..)| classify_key(k)) {
            carry.block = Some((key, indent));
        }
    } else if trimmed.ends_with(['=', ':', '(']) {
        let head = trimmed.trim_end_matches(['=', ':', '(', ' ']);
        carry.value_next = key_before(head, head.len()).and_then(|(k, ..)| classify_key(k));
    }
}

fn holds_file_data(line: &str) -> bool {
    line.contains(";base64,")
        // Any PEM block but a private key: certificates, public keys, revocation lists.
        || (line.contains("-----BEGIN ") && !line.contains("PRIVATE KEY"))
        || line
            .split(['"', '\'', '`'])
            .any(|p| p.len() >= 32 && ENCODED_FILES.iter().chain(ENCODED_CERTIFICATES).any(|m| p.starts_with(m)))
}

/// Nothing on the line but one string of base64 text and what joins strings together.
fn is_only_data(trimmed: &str) -> bool {
    let s = crate::pem::strip_wrapping(trimmed);
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

struct Scan<'a, 'o> {
    line: &'a str,
    offset: usize,
    entropy: bool,
    named: Option<Key>,
    next_named: Option<Key>,
    /// The quote the current position is inside of.
    quote: Option<u8>,
    out: &'o mut Vec<Span>,
}

impl Scan<'_, '_> {
    fn run(&mut self, mut i: usize) {
        let b = self.line.as_bytes();
        while i < b.len() {
            i = match b[i] {
                b'\\' => match b.get(i + 1) {
                    Some(&c) if is_quote(c) => self.random(i + 2, Some(c), None),
                    _ => i + 2,
                },
                b'=' | b':' => self.operator(i),
                b'>' => self.element(i),
                b',' | b'(' => self.argument(i),
                b'-' if b[i..].starts_with(b"--") && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) => self.flag(i),
                c if is_quote(c) => {
                    let apostrophe = c == b'\''
                        && i > 0
                        && b[i - 1].is_ascii_alphanumeric()
                        && b.get(i + 1).is_some_and(u8::is_ascii_alphabetic);
                    if apostrophe {
                        i + 1
                    } else if self.quote == Some(c) {
                        self.quote = None;
                        i + 1
                    } else {
                        let opened = self.quote.is_none();
                        if opened {
                            self.quote = Some(c);
                        }
                        self.random(i + 1, Some(c), None)
                    }
                }
                _ => i + 1,
            };
        }
    }

    fn skip_spaces(&self, mut i: usize) -> usize {
        let b = self.line.as_bytes();
        let from = i;
        while i < b.len() && i - from < 64 && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        i
    }

    /// `=`, `:`, `:=`, `=>`, `==`, `===` and their negations.
    fn operator(&mut self, i: usize) -> usize {
        let b = self.line.as_bytes();
        let rest = &b[i..];
        let len = if rest.starts_with(b"::") {
            return i + 2;
        } else if rest.starts_with(b"===") {
            3
        } else if [&b"=="[..], b"=>", b"=~", b":="].iter().any(|o| rest.starts_with(o)) {
            2
        } else {
            1
        };
        let compares = rest.starts_with(b"==") || rest.starts_with(b"=~") || (i > 0 && b"!<>~".contains(&b[i - 1]));
        let after = i + len;
        let start = self.skip_spaces(after);
        // `+=`, `!=`, `||=`, `?=`: the name is before both characters.
        let mut key_end = i;
        while key_end > 0 && i - key_end < 2 && b"+!|~<>".contains(&b[key_end - 1]) {
            key_end -= 1;
        }
        let Some((name, key_start, quoted_key)) = key_before(self.line, key_end) else {
            return self.random(start, None, None).max(after);
        };
        let spaced = b[key_end - 1].is_ascii_whitespace() || (start > after && b[i] == b'=');
        let op = match b[i] {
            _ if compares => Op::Weak,
            b':' if len == 1 => Op::Colon,
            _ if quoted_key || rest.starts_with(b"=>") => Op::Colon,
            _ if spaced => Op::Spaced,
            _ => Op::Tight,
        };
        let mut key = classify_key(name);
        if key.is_none() {
            // `var password string = "x"`: the name is before the type.
            if matches!(name, "string" | "String" | "str") && key_start > 0 && b[i] == b'=' {
                key = key_before(self.line, key_start).and_then(|(n, ..)| classify_key(n));
            }
            // `name: DB_PASSWORD` followed by `value: x`.
            match name.trim_start_matches('-') {
                "value" | "Value" => key = self.named.take().or_else(|| self.next_named.take()),
                "name" | "Name" | "key" | "Key" => {
                    let v = &self.line[start..];
                    let v = v.trim_start_matches(['"', '\'', '\\']);
                    let n = v.bytes().take(MAX_KEY).take_while(|c| c.is_ascii_alphanumeric() || b"_-.".contains(c));
                    self.next_named = classify_key(&v[..n.count()]);
                }
                _ => {}
            }
        }
        match key {
            Some(key) => {
                // `password: &str = "x"`: the value is after the type.
                let start = if op == Op::Colon { self.after_type(start) } else { start };
                let mut op = op;
                if b[i] == b'=' && key_start > 0 && matches!(b[key_start - 1], b'?' | b'&') {
                    // A URL or form parameter ends at the next one.
                    let stop = b[start..].iter().position(|c| b"&#\"'` \t<>\\".contains(c)).unwrap_or(b.len() - start);
                    let text = &self.line[start..start + stop];
                    let v = Value { text, start, end: start + stop, quoted: false, whole: false };
                    return self.take(&key, v, Op::Tight).unwrap_or(after);
                }
                if name.starts_with("--") && quoted_key {
                    op = Op::Tight;
                }
                self.value(&key, start, op).unwrap_or(after)
            }
            None => self.random(start, None, Some(name)).max(after),
        }
    }

    /// Skips a type annotation when a string is assigned after it.
    fn after_type(&self, start: usize) -> usize {
        let b = self.line.as_bytes();
        let ok = |c: u8| c.is_ascii_alphanumeric() || b"&'_<>[].|? ".contains(&c);
        let n = b[start..].iter().take(80).take_while(|&&c| ok(c)).count();
        if n > 0 && b.get(start + n) == Some(&b'=') {
            let v = self.skip_spaces(start + n + 1);
            if b.get(v).is_some_and(|&c| is_quote(c)) {
                return v;
            }
        }
        start
    }

    /// `<password>value</password>`
    fn element(&mut self, i: usize) -> usize {
        let b = self.line.as_bytes();
        let Some((name, start, false)) = key_before(self.line, i) else { return i + 1 };
        // `Vec<Token>` is a type.
        let generic = start >= 2 && (b[start - 2].is_ascii_alphanumeric() || b[start - 2] == b':');
        if start == 0 || generic || b[start - 1] != b'<' || i == 0 || b[i - 1].is_ascii_whitespace() {
            return i + 1;
        }
        let Some(key) = classify_key(name) else { return i + 1 };
        let end = i + 1 + b[i + 1..].iter().position(|&c| c == b'<').unwrap_or(b.len() - i - 1);
        let text = self.line[i + 1..end].trim();
        let start = i + 1 + (self.line[i + 1..end].len() - self.line[i + 1..end].trim_start().len());
        let v = Value { text, start, end: start + text.len(), quoted: true, whole: false };
        if !self.line[end..].starts_with("</") {
            return end.max(i + 1);
        }
        // The text runs up to the next `<`, so it is passed over in both cases.
        self.take(&key, v, Op::Colon).unwrap_or(end.max(i + 1))
    }

    /// `setenv("API_TOKEN", "value")`, `["--password", "value"]`, `setPassword("value")`.
    fn argument(&mut self, i: usize) -> usize {
        let b = self.line.as_bytes();
        let start = self.skip_spaces(i + 1);
        if !b.get(start).is_some_and(|&c| is_quote(c) || c == b'\\') {
            return i + 1;
        }
        let Some((name, _, quoted)) = key_before(self.line, i) else { return i + 1 };
        if quoted != (b[i] == b',') {
            return i + 1;
        }
        let Some(key) = classify_key(name) else { return i + 1 };
        let op = if name.starts_with("--") { Op::Tight } else { Op::Weak };
        // Before the value, the quotes of the name are closed.
        self.value(&key, start, op).unwrap_or(i + 1)
    }

    /// `--password value`. `--password=value` is left to the `=`.
    fn flag(&mut self, i: usize) -> usize {
        let b = self.line.as_bytes();
        let name = b[i + 2..].iter().take_while(|c| c.is_ascii_alphanumeric() || b"-_".contains(c)).count();
        let end = i + 2 + name;
        if name == 0 || !b.get(end).is_some_and(|&c| c == b' ' || c == b'\t') {
            return end.max(i + 2);
        }
        let start = self.skip_spaces(end);
        // Another flag, unless it is a random value that happens to begin with `-`.
        if b.get(start).is_none_or(|&c| c == b'-')
            && (b[start..].starts_with(b"--") || !looks_random(&self.line[start..start + random_run(b, start)]))
        {
            return start;
        }
        match classify_key(&self.line[i + 2..end]) {
            Some(key) => self.value(&key, start, Op::Tight).unwrap_or(start),
            None => self.random(start, None, Some(&self.line[i + 2..end])).max(start),
        }
    }

    /// Reads the value at `start` and redacts it when it is a secret. Returns
    /// where to go on, or `None` when the value was left alone.
    fn value(&mut self, key: &Key, start: usize, op: Op) -> Option<usize> {
        let b = self.line.as_bytes();
        let mut start = start;
        let mut op = op;
        // String prefixes (`b"`, `r#"`, `f'`, `@"`) and one wrapping call (`Secret::new("`).
        let word =
            b[start..].iter().take(64).take_while(|c| c.is_ascii_alphanumeric() || b"_:.@#&!".contains(c)).count();
        let next = b.get(start + word).copied().unwrap_or(0);
        let prefix = word <= 3 && b[start..start + word].iter().all(|c| b"bBrRfFuUL@#$".contains(c));
        if is_quote(next) && word > 0 && prefix && self.quote != Some(next) {
            start += word;
        } else if next == b'(' && word > 0 {
            let inner = self.skip_spaces(start + word + 1);
            if b.get(inner).is_some_and(|&c| is_quote(c)) {
                start = inner;
                op = Op::Weak;
            }
        }
        let slashes = b[start.min(b.len())..].iter().take_while(|&&c| c == b'\\').count();
        let open = start + slashes;
        if b.get(open).is_some_and(|&c| is_quote(c)) && (slashes > 0 || self.quote != Some(b[open])) {
            let q = b[open];
            let from = open + 1;
            let mut end = from;
            while end < b.len() && b[end] != q {
                // Inside a string that is itself escaped, the next quote ends the value.
                end += if b[end] == b'\\' && slashes == 0 { 2 } else { 1 };
            }
            let mut end = end.min(b.len());
            while slashes > 0 && end > from && b[end - 1] == b'\\' {
                end -= 1;
            }
            // A skipped byte after `\` can be the first of several.
            while !self.line.is_char_boundary(end) {
                end += 1;
            }
            let v = Value { text: &self.line[from..end], start: from, end, quoted: true, whole: false };
            let taken = self.take(key, v, op);
            if taken.is_some() && slashes == 0 && self.quote.is_none() {
                self.quote = Some(q);
            }
            return taken;
        }
        if op == Op::Weak {
            return None;
        }
        self.bare_value(key, start, op)
    }

    fn bare_value(&mut self, key: &Key, start: usize, op: Op) -> Option<usize> {
        let b = self.line.as_bytes();
        // Judge a bounded part first, so that long code after `token:` is not read again and again.
        let judged = self.bare_end(start, start + MAX_JUDGED);
        let mut end = judged;
        while end > start
            && (matches!(b[end - 1], b',' | b';' | b')' | b'}' | b']')
                || b[start..end].ends_with(b"):")
                || b[start..end].ends_with(b"){"))
        {
            // A bracket that was opened inside belongs to the value.
            let open = match b[end - 1] {
                b')' => b'(',
                b'}' => b'{',
                b']' => b'[',
                _ => 0,
            };
            if open != 0 && b[start..end].contains(&open) {
                break;
            }
            end -= 1;
        }
        let rest = self.line[end..].trim_start();
        if op == Op::Colon && rest.starts_with("= ") {
            return None; // `name: Type = ...`
        }
        let whole = rest.is_empty() || (rest.starts_with('#') && !self.line[end..].starts_with('#'));
        let v = Value { text: &self.line[start..end], start, end, quoted: false, whole };
        if judged == self.floor(start + MAX_JUDGED) {
            // The end is looked for only once the value is taken, or long code would be read again and again.
            if !self.accepts(key, &v, op) {
                return None;
            }
            let end = self.bare_end(start, b.len());
            return self.redact(key, start..end);
        }
        self.take(key, v, op)
    }

    fn floor(&self, mut i: usize) -> usize {
        i = i.min(self.line.len());
        while !self.line.is_char_boundary(i) {
            i -= 1;
        }
        i
    }

    /// End of an unquoted value: white space, the quote that encloses it, or `;` before another `name=`.
    fn bare_end(&self, start: usize, limit: usize) -> usize {
        let b = self.line.as_bytes();
        let limit = self.floor(limit);
        let mut i = start.min(limit);
        while i < limit {
            let c = b[i];
            if c.is_ascii_whitespace() || (Some(c) == self.quote && i >= start) {
                break;
            }
            if is_quote(c) {
                // `PASS=ab"c d"`: a quoted part belongs to the value when it is closed again.
                match b[i + 1..limit].iter().position(|&x| x == c) {
                    Some(n) if i > start => i += n + 2,
                    _ => break,
                }
                continue;
            }
            if c == b'\\' && b.get(i + 1).is_some_and(|&n| is_quote(n) || n == b'n' || n == b'r') {
                break;
            }
            if c == b';' {
                let name = b[i + 1..limit]
                    .iter()
                    .take(48)
                    .take_while(|&&n| n.is_ascii_alphanumeric() || n == b' ' || n == b'_');
                let after = i + 1 + name.count();
                if after >= b.len() || b[after] == b'=' {
                    break;
                }
            }
            i += 1;
        }
        self.floor(i)
    }

    fn accepts(&self, key: &Key, v: &Value, op: Op) -> bool {
        // Longer values are judged by their start.
        let end = self.floor(v.start + MAX_JUDGED).min(v.end).max(v.start);
        let judged = Value { text: &self.line[v.start..end], ..*v };
        !(v.quoted && v.text.len() > 256 && ENCODED_FILES.iter().any(|m| v.text.starts_with(m)))
            && is_secret(key, &judged, op)
    }

    fn take(&mut self, key: &Key, v: Value, op: Op) -> Option<usize> {
        if v.text.is_empty() || !self.accepts(key, &v, op) {
            return None;
        }
        self.redact(key, v.start..v.end)
    }

    fn redact(&mut self, key: &Key, range: std::ops::Range<usize>) -> Option<usize> {
        let end = range.end;
        self.out.push(Span::new(key.kind, self.offset + range.start..self.offset + end, 2));
        Some(end)
    }

    /// The entropy fallback for the text at `start`. After a quote, the string
    /// must consist of nothing else. Returns where to go on.
    fn random(&mut self, start: usize, quote: Option<u8>, name: Option<&str>) -> usize {
        let b = self.line.as_bytes();
        if !self.entropy || start >= b.len() {
            return start.min(b.len());
        }
        if quote.is_none() && b[start..].starts_with(b"//") {
            return start + random_run(b, start); // the rest of a URL
        }
        let mut from = start;
        let mut quote = quote;
        if quote.is_none() {
            // `name: "value"`: step over the quote, so that the name still counts.
            from += b[from..].iter().take(4).take_while(|&&c| c == b'\\').count();
            match b.get(from) {
                Some(&c) if is_quote(c) && (from > start || self.quote != Some(c)) => {
                    if from == start {
                        self.quote = self.quote.or(Some(c));
                    }
                    quote = Some(c);
                    from += 1;
                }
                _ => from = start,
            }
        }
        let n = random_run(b, from);
        let end = from + n;
        let run = &self.line[from..end];
        let run = if quote.is_none() { run.trim_end_matches('.') } else { run };
        let ends = match (quote, b.get(end)) {
            (_, None) => true,
            (Some(q), Some(&c)) => c == q || c == b'\\',
            (None, Some(&c)) => c.is_ascii_whitespace() || is_quote(c) || b",;)}]&<\\".contains(&c),
        };
        let public_name = name.is_some_and(|n| words(n).last().is_some_and(|w| PUBLIC_VALUES.contains(&w.as_str())));
        let public = public_name
            || PUBLIC_PREFIXES.iter().any(|p| run.starts_with(p))
            || ENCODED_FILES.iter().chain(ENCODED_CERTIFICATES).any(|p| run.starts_with(p));
        if ends && run.len() <= MAX_RANDOM && !public && looks_random(run) && !is_path(run) {
            self.out.push(Span::new("high_entropy", self.offset + from..self.offset + from + run.len(), 3));
        }
        end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        detect(text, &crate::layout::lines(text), true, &mut out);
        out.iter().map(|s| &text[s.range.clone()]).collect()
    }

    #[test]
    fn names() {
        for n in [
            "password",
            "DB_PASSWORD",
            "dbPassword",
            "PGPASSWORD",
            "MYSQL_PWD",
            "SMTP_PASS",
            "client_secret",
            "accessToken",
            "API_KEY",
            "api-key",
            "privateKey",
            "spring.datasource.password",
            "AWS_SECRET_ACCESS_KEY",
            "SecretAccessKey",
            "API_KEY_PROD",
            "DB_PASSWORD_2",
            "AccountKey",
            "_authToken",
            "X-Api-Key",
        ] {
            assert!(classify_key(n).is_some(), "{n}");
        }
        for n in [
            "PWD",
            "OLDPWD",
            "max_tokens",
            "token_count",
            "secretName",
            "password_file",
            "tokenUrl",
            "public_key",
            "key",
            "keyboard",
            "primary_key",
            "foreignKey",
            "AWS_ACCESS_KEY_ID",
            "passed",
            "compass",
            "token_type",
        ] {
            assert!(classify_key(n).is_none(), "{n}");
        }
    }

    #[test]
    fn values_after_a_secret_name() {
        for (text, secret) in [
            ("DB_PASSWORD=swordfish", "swordfish"),
            ("export API_TOKEN='abc123def'", "abc123def"),
            ("password: hunter2", "hunter2"),
            ("password: swordfish  # note", "swordfish"),
            ("\"password\": \"hunter2\",", "hunter2"),
            ("password = \"hunter\\\"2\"", "hunter\\\"2"),
            ("'client_secret' => 'swordfish',", "swordfish"),
            ("const API_KEY: &str = \"abc123def\";", "abc123def"),
            ("var password string = \"hunter2\"", "hunter2"),
            ("config[\"password\"] = \"hunter2\"", "hunter2"),
            ("tool --password hunter2 --x", "hunter2"),
            ("tool --token=abc123def", "abc123def"),
            ("kubectl create secret generic x --from-literal=password=hunter2", "hunter2"),
            ("args: [\"--password\", \"hunter2\"]", "hunter2"),
            ("os.Setenv(\"API_TOKEN\", \"abc123def\")", "abc123def"),
            ("<password>hunter2</password>", "hunter2"),
            ("Server=db;Password=hunter2;Timeout=3", "hunter2"),
            ("curl -d '{\"password\":\"hunter2\"}' u", "hunter2"),
            ("sh -c \"curl -d '{\\\"password\\\":\\\"hunter2\\\"}'\"", "hunter2"),
            ("curl 'https://h/p?token=abc123def&x=1'", "abc123def"),
            ("PASSWORD=ab\"c d\"ef next", "ab\"c d\"ef"),
            ("password: ${DB_PASSWORD:-hunter2}", "${DB_PASSWORD:-hunter2}"),
            ("if password == \"hunter2\" {", "hunter2"),
            ("- name: DB_PASSWORD\n  value: hunter2", "hunter2"),
            ("const token =\n  \"abc123def\";", "abc123def"),
            ("DB_PASSWORD=contraseña1", "contraseña1"),
        ] {
            assert_eq!(found(text), [secret], "{text}");
        }
    }

    #[test]
    fn yaml_block() {
        assert_eq!(found("secret: |\n  line one\n\n  two\nnext: 1"), ["line one", "two"]);
    }

    #[test]
    fn code_and_placeholders_stay() {
        for text in [
            "password: string;",
            "token: Option<String>,",
            "let token = get_token();",
            "token = self.token",
            "connect(password=password, token=tok)",
            "PASSWORD=${PASSWORD}",
            "TOKEN=$(cat /run/token)",
            "password = os.environ[\"DB_PASSWORD\"]",
            "secret: my-app-secret",
            "\"password\": \"Password\"",
            "max_tokens: 4096",
            "token == \"identifier\"",
            "PASSWORD=changeme",
            "API_KEY=<your-api-key>",
            "secretKeyRef:",
            "\"password\": \"Enter your password\"",
            "PASSWORD=",
            "password: true",
        ] {
            assert!(found(text).is_empty(), "{text}: {:?}", found(text));
        }
    }

    #[test]
    fn random_strings() {
        let r = ["vK3mQ9xT", "b7RzL2pW", "n8YcF4hJ"].concat();
        for text in
            [format!("sid={r}; Path=/"), format!("f(\"{r}\")"), format!("salt: \"{r}\""), format!("x --salt {r}")]
        {
            assert_eq!(found(&text), [r.as_str()], "{text}");
        }
        for text in [format!("integrity: sha512-{r}{r}=="), format!("h1:{r}{r}="), format!("see {r}")] {
            assert!(found(&text).is_empty(), "{text}");
        }
    }
}

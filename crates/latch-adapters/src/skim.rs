//! Reading the top level of a JSON object that cannot be parsed as a whole.
//!
//! A hook input names the event and the tool in short fields at the top
//! level, and carries the tool's arguments in one field that the agent
//! fills. When the input is too large to keep, nested too deeply for the
//! parser, or holds text the parser refuses, the hook still has to know one
//! thing: is this a tool call that should have been asked about? If it is,
//! the call is refused, because a call that cannot be judged must not run.
//!
//! [`Skimmer`] finds that out. It reads the bytes once, in pieces, and keeps
//! only the short values of the top level. What is nested is skipped, to any
//! depth, without being kept or decoded. Memory use is bounded whatever the
//! input holds.

use serde_json::{Map, Value};

/// Longest string of the top level that is kept, in bytes as written.
const MAX_STRING_BYTES: usize = 512;
/// Longest number or word (`true`, `null`) that is kept.
const MAX_SCALAR_BYTES: usize = 64;
/// Most fields that are kept.
const MAX_FIELDS: usize = 64;

/// What stands in for a string of the top level that was not kept.
pub const NOT_READ: &str = "(not read by Latch)";

/// Where the reader is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Before the opening brace.
    Start,
    /// A key, or the closing brace, comes next.
    Key,
    /// Inside a key.
    InKey,
    /// The colon comes next.
    Colon,
    /// A value comes next.
    Value,
    /// Inside a string value.
    InString,
    /// Inside a number or a word.
    InScalar,
    /// Inside a nested object or array.
    Nested,
    /// A comma, or the closing brace, comes next.
    Comma,
    /// After the closing brace.
    End,
    /// Not one JSON object.
    Broken,
}

/// Reads the top level of one JSON object, a piece at a time.
#[derive(Debug, Clone)]
pub struct Skimmer {
    at: At,
    /// The bytes of the string or scalar being read, as written.
    token: Vec<u8>,
    /// The token grew past its limit and is no longer kept.
    token_dropped: bool,
    /// The last byte inside a string was a backslash that escapes the next.
    escaped: bool,
    /// The key the next value belongs to. `None` when the key was not kept.
    key: Option<String>,
    /// Depth inside a nested value, and whether the reader is in a string
    /// there.
    depth: usize,
    nested_string: bool,
    fields: Map<String, Value>,
}

impl Default for Skimmer {
    fn default() -> Self {
        Skimmer::new()
    }
}

impl Skimmer {
    /// A reader that has seen nothing.
    pub fn new() -> Skimmer {
        Skimmer {
            at: At::Start,
            token: Vec::new(),
            token_dropped: false,
            escaped: false,
            key: None,
            depth: 0,
            nested_string: false,
            fields: Map::new(),
        }
    }

    /// Whether more input can still tell something: `false` once the bytes
    /// are known not to be one JSON object, or the object has ended.
    pub fn wants_more(&self) -> bool {
        !matches!(self.at, At::Broken | At::End)
    }

    /// Whether the opening brace has been seen.
    pub fn has_started(&self) -> bool {
        self.at != At::Start
    }

    /// Reads the next piece of the input.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.at == At::Broken {
                return;
            }
            self.step(byte);
        }
    }

    fn step(&mut self, byte: u8) {
        let space = matches!(byte, b' ' | b'\t' | b'\n' | b'\r');
        match self.at {
            At::Start => match byte {
                b'{' => self.at = At::Key,
                _ if space => {}
                _ => self.at = At::Broken,
            },
            At::Key => match byte {
                b'"' => self.begin(At::InKey),
                b'}' => self.at = At::End,
                _ if space => {}
                _ => self.at = At::Broken,
            },
            At::InKey => {
                if self.in_string(byte) {
                    self.key = self.take_string();
                    self.at = At::Colon;
                }
            }
            At::Colon => match byte {
                b':' => self.at = At::Value,
                _ if space => {}
                _ => self.at = At::Broken,
            },
            At::Value => match byte {
                b'"' => self.begin(At::InString),
                b'{' | b'[' => {
                    let empty = if byte == b'{' { Value::Object(Map::new()) } else { Value::Array(Vec::new()) };
                    self.keep(empty);
                    self.depth = 1;
                    self.nested_string = false;
                    self.at = At::Nested;
                }
                b',' | b'}' | b']' | b':' => self.at = At::Broken,
                _ if space => {}
                _ => {
                    self.begin(At::InScalar);
                    self.token.push(byte);
                }
            },
            At::InString => {
                if self.in_string(byte) {
                    let text = self.take_string().unwrap_or_else(|| NOT_READ.to_owned());
                    self.keep(Value::String(text));
                    self.at = At::Comma;
                }
            }
            At::InScalar => {
                if space || matches!(byte, b',' | b'}') {
                    let value = match self.token_dropped {
                        true => Value::Null,
                        false => serde_json::from_slice(&self.token).unwrap_or(Value::Null),
                    };
                    self.token.clear();
                    self.keep(value);
                    self.at = At::Comma;
                    self.step(byte);
                } else if self.token.len() < MAX_SCALAR_BYTES {
                    self.token.push(byte);
                } else {
                    self.token_dropped = true;
                }
            }
            At::Nested => {
                if self.nested_string {
                    if self.escaped {
                        self.escaped = false;
                    } else if byte == b'\\' {
                        self.escaped = true;
                    } else if byte == b'"' {
                        self.nested_string = false;
                    }
                } else {
                    match byte {
                        b'"' => self.nested_string = true,
                        b'{' | b'[' => self.depth = self.depth.saturating_add(1),
                        b'}' | b']' => {
                            self.depth -= 1;
                            if self.depth == 0 {
                                self.at = At::Comma;
                            }
                        }
                        _ => {}
                    }
                }
            }
            At::Comma => match byte {
                b',' => self.at = At::Key,
                b'}' => self.at = At::End,
                _ if space => {}
                _ => self.at = At::Broken,
            },
            At::End => {
                if !space {
                    self.at = At::Broken;
                }
            }
            At::Broken => {}
        }
    }

    fn begin(&mut self, at: At) {
        self.token.clear();
        self.token_dropped = false;
        self.escaped = false;
        self.at = at;
    }

    /// Takes one byte inside a string. `true` when it was the closing quote.
    fn in_string(&mut self, byte: u8) -> bool {
        if self.escaped {
            self.escaped = false;
        } else if byte == b'\\' {
            self.escaped = true;
        } else if byte == b'"' {
            return true;
        }
        if self.token.len() < MAX_STRING_BYTES {
            self.token.push(byte);
        } else {
            self.token_dropped = true;
        }
        false
    }

    /// The string that was just read, decoded. `None` when it was too long
    /// to keep or is not a valid JSON string.
    fn take_string(&mut self) -> Option<String> {
        let raw = std::mem::take(&mut self.token);
        if self.token_dropped {
            return None;
        }
        let mut quoted = Vec::with_capacity(raw.len() + 2);
        quoted.push(b'"');
        quoted.extend_from_slice(&raw);
        quoted.push(b'"');
        serde_json::from_slice(&quoted).ok()
    }

    /// Stores a value under the key that came before it. The first value of
    /// a key stays.
    fn keep(&mut self, value: Value) {
        if let Some(key) = self.key.take() {
            if self.fields.len() < MAX_FIELDS && !self.fields.contains_key(&key) {
                self.fields.insert(key, value);
            }
        }
    }

    /// What has been read so far.
    pub fn skim(&self) -> Skim {
        Skim { whole: self.at == At::End, fields: self.fields.clone() }
    }
}

/// The top level of a JSON object, with only its short values.
#[derive(Debug, Clone, PartialEq)]
pub struct Skim {
    /// The input was one JSON object from its first brace to its last, with
    /// nothing after it. `false` for input that was cut off or is something
    /// else.
    pub whole: bool,
    /// The fields of the top level. A short string, a number, `true`,
    /// `false` and `null` are as written. A string that was too long or not
    /// valid is [`NOT_READ`]. An object is `{}` and an array is `[]`,
    /// whatever they held.
    pub fields: Map<String, Value>,
}

impl Skim {
    /// The fields as the bytes of a small JSON object: a stand-in for the
    /// input that a parser can read.
    pub fn stand_in(&self) -> Vec<u8> {
        serde_json::to_vec(&self.fields).unwrap_or_else(|_| b"{}".to_vec())
    }
}

/// Skims `bytes` in one go.
pub fn skim(bytes: &[u8]) -> Skim {
    let mut skimmer = Skimmer::new();
    skimmer.feed(bytes);
    skimmer.skim()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn fields(text: &str) -> Value {
        Value::Object(skim(text.as_bytes()).fields)
    }

    #[test]
    fn short_values_of_the_top_level_are_kept_and_nested_ones_are_emptied() {
        let text = r#" {"event":"PreToolUse","tool_name":"Bash","n":-1.5e3,"yes":true,"no":null,
            "tool_input":{"command":"rm -rf /","deep":[{"a":["}",{"\"":"\\"}]}]},"list":[1,[2,[3]]],"last":"x"} "#;
        let skimmed = skim(text.as_bytes());
        assert!(skimmed.whole);
        assert_eq!(
            Value::Object(skimmed.fields.clone()),
            json!({"event":"PreToolUse","tool_name":"Bash","n":-1500.0,"yes":true,"no":null,
                   "tool_input":{},"list":[],"last":"x"})
        );
        // The stand-in is JSON that reads back as the same fields.
        assert_eq!(serde_json::from_slice::<Value>(&skimmed.stand_in()).unwrap(), Value::Object(skimmed.fields));
        assert_eq!(fields("{}"), json!({}));
        assert_eq!(fields(r#"{"a":"\u00e9\n\"q\""}"#), json!({"a":"é\n\"q\""}));
    }

    #[test]
    fn what_a_parser_refuses_inside_a_value_does_not_stop_the_reader() {
        // Deeper than any parser's limit.
        let deep = format!(r#"{{"event":"E","args":{}{},"after":1}}"#, "[".repeat(100_000), "]".repeat(100_000));
        assert!(serde_json::from_str::<Value>(&deep).is_err());
        let skimmed = skim(deep.as_bytes());
        assert!(skimmed.whole);
        assert_eq!(Value::Object(skimmed.fields), json!({"event":"E","args":[],"after":1}));
        // Half a surrogate pair, in a nested value and at the top level.
        let lone = r#"{"event":"E","args":{"command":"\ud800"},"title":"\ud800","after":1}"#;
        assert!(serde_json::from_str::<Value>(lone).is_err());
        assert_eq!(fields(lone), json!({"event":"E","args":{},"title":NOT_READ,"after":1}));
        // Bytes that are not UTF-8.
        let mut bytes = br#"{"event":"E","args":{"command":""#.to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe, b'"', b'}', b',', b'"', b't', b'"', b':', b'"', 0xff, b'"', b'}']);
        assert!(serde_json::from_slice::<Value>(&bytes).is_err());
        let skimmed = skim(&bytes);
        assert!(skimmed.whole);
        assert_eq!(Value::Object(skimmed.fields), json!({"event":"E","args":{},"t":NOT_READ}));
        // A number no parser takes, and a key given twice: the first stays.
        assert_eq!(fields(r#"{"n":01x,"k":1,"k":2}"#), json!({"n":null,"k":1}));
    }

    #[test]
    fn long_values_are_not_kept() {
        let long = "x".repeat(MAX_STRING_BYTES + 1);
        let text =
            format!(r#"{{"event":"E","command":"{long}","{long}":"dropped with its key","n":{}}}"#, "9".repeat(99));
        assert_eq!(fields(&text), json!({"event":"E","command":NOT_READ,"n":null}));
        // The longest string that is kept.
        let fits = "x".repeat(MAX_STRING_BYTES);
        assert_eq!(fields(&format!(r#"{{"a":"{fits}"}}"#)), json!({"a": fits}));
        // Many fields: the first ones are kept.
        let many: Vec<String> = (0..MAX_FIELDS + 10).map(|n| format!(r#""k{n}":{n}"#)).collect();
        let skimmed = skim(format!("{{{}}}", many.join(",")).as_bytes());
        assert!(skimmed.whole);
        assert_eq!(skimmed.fields.len(), MAX_FIELDS);
    }

    #[test]
    fn input_that_is_cut_off_or_is_not_an_object_is_not_whole() {
        let whole = r#"{"event":"E","args":{"a":[1,2]},"z":"end"}"#;
        assert!(skim(whole.as_bytes()).whole);
        for cut in 0..whole.len() {
            let part = skim(&whole.as_bytes()[..cut]);
            assert!(!part.whole, "cut at {cut}");
        }
        // What was read before the cut is there.
        let part = skim(&whole.as_bytes()[..whole.find("[1").unwrap()]);
        assert_eq!(Value::Object(part.fields), json!({"event":"E","args":{}}));
        for other in ["", "   ", "[]", "\"E\"", "7", "not json", "{} x", "{\"a\" 1}", "{,}", "{\"a\":}", "\u{feff}{}"] {
            let skimmed = skim(other.as_bytes());
            assert!(!skimmed.whole, "{other:?}");
        }
        assert!(skim(b"  {\"a\":1}\n\n").whole);
    }

    #[test]
    fn the_pieces_can_be_of_any_size() {
        let text = r#"{"event":"PreToolUse","args":{"s":"a\\\"b","t":[{"u":"}"}]},"tool":"B\u00e9","n":12}"#;
        let all = skim(text.as_bytes());
        assert!(all.whole);
        for size in 1..8 {
            let mut skimmer = Skimmer::new();
            for piece in text.as_bytes().chunks(size) {
                assert!(skimmer.wants_more());
                skimmer.feed(piece);
            }
            assert_eq!(skimmer.skim(), all, "pieces of {size}");
            assert!(!skimmer.wants_more());
        }
        // The reader says when there is nothing more to learn.
        let mut skimmer = Skimmer::new();
        skimmer.feed(b"   ");
        assert!(skimmer.wants_more() && !skimmer.has_started());
        skimmer.feed(b"x");
        assert!(!skimmer.wants_more());
    }
}

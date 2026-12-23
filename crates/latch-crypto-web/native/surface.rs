//! The surface of the bindings, read from the library Swift and Kotlin are
//! generated from, and the TypeScript written from it.
//!
//! `latch-crypto-ffi` describes what it exports inside its built library:
//! UniFFI puts the functions, records, enumerations and errors there, and
//! its generator reads them back to write Swift and Kotlin. This module
//! reads the same description and writes the TypeScript declarations of
//! the JavaScript binding. So the three bindings come from one list, and
//! a function added for the phones is missing from JavaScript only until
//! the next build, where `tests/surface.rs` fails.
//!
//! This code runs on the build machine. It is shared by the example that
//! writes the files (`examples/generate.rs`) and by the test.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;
use uniffi_meta::{EnumShape, Metadata, Type};

/// Functions that take or return a private signing key. They are exported
/// from the package's `testing` entry point and not from its main one, with
/// the reason for each.
pub const TESTING_ONLY: [(&str, &str); 5] = [
    ("createDeviceKeys", "returns the auth key as bytes; a web app makes its keys with WebCrypto, not extractable"),
    ("respondToPairing", "takes the auth key as bytes; a web app calls respondToPairingWithPublicAuthKey"),
    ("signRequest", "takes the auth key as bytes; a web app calls requestSigningInput and finishRequest"),
    ("signRequestAt", "takes the auth key as bytes; a web app calls requestSigningInput and finishRequest"),
    (
        "sessionBrokenRequest",
        "takes the auth key as bytes; a web app calls prepareSessionBroken and finishSessionBroken",
    ),
];

/// Functions Swift and Kotlin have and JavaScript deliberately does not,
/// with the reason for each. Empty: JavaScript has every function.
pub const ABSENT: [(&str, &str); 0] = [];

/// A type as JavaScript sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// `string`.
    String,
    /// `Uint8Array`.
    Bytes,
    /// `bigint`, from 0 to 2^64 - 1.
    U64,
    /// `number`, a whole number from 0 to 2^32 - 1.
    U32,
    /// `number`, a whole number from 0 to 65535.
    U16,
    /// `boolean`.
    Boolean,
    /// The inner type, or `undefined`.
    Optional(Box<Kind>),
    /// An array.
    List(Box<Kind>),
    /// A record, an enumeration or a union, by name.
    Named(String),
}

/// A field of a record, or an argument of a function.
#[derive(Debug, Clone, Serialize)]
pub struct Field {
    /// The name in JavaScript (camel case).
    pub name: String,
    /// The name in Rust (snake case).
    pub rust_name: String,
    /// The type.
    #[serde(rename = "type")]
    pub kind: Kind,
    /// True when the property may be left out.
    pub optional: bool,
    /// The documentation.
    pub doc: String,
}

/// A function.
#[derive(Debug, Clone, Serialize)]
pub struct Function {
    /// The name in JavaScript.
    pub name: String,
    /// The name in Rust.
    pub rust_name: String,
    /// `main` or `testing`: the entry point of the package that exports it.
    pub entry: &'static str,
    /// The arguments, in order.
    pub args: Vec<Field>,
    /// What it returns.
    pub returns: Kind,
    /// True when it can throw a `LatchError` of its own. Every function
    /// can throw `InvalidArgument` and `Internal` from the glue.
    pub throws: bool,
    /// The documentation.
    pub doc: String,
}

/// A case of an enumeration or of a union.
#[derive(Debug, Clone, Serialize)]
pub struct Case {
    /// The name in JavaScript: the string of an enumeration, the `type` of
    /// a union.
    pub name: String,
    /// The name in Rust.
    pub rust_name: String,
    /// The fields of a union's case. Empty for an enumeration.
    pub fields: Vec<Field>,
    /// The documentation.
    pub doc: String,
}

/// A named type.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "shape", rename_all = "camelCase")]
pub enum Named {
    /// A plain object with these fields.
    Record { fields: Vec<Field>, doc: String },
    /// One of these strings.
    Enumeration { cases: Vec<Case>, doc: String },
    /// An object whose `type` names one of these cases.
    Union { cases: Vec<Case>, doc: String },
}

/// An error.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorCase {
    /// The `code` of the exception: the name Swift and Kotlin give the case.
    pub code: String,
    /// The documentation.
    pub doc: String,
}

/// Everything the bindings export.
#[derive(Debug, Clone, Serialize)]
pub struct Surface {
    /// The functions, by name.
    pub functions: Vec<Function>,
    /// The records, enumerations and unions, by name.
    pub types: BTreeMap<String, Named>,
    /// The cases of `LatchError`, in the order of declaration.
    pub errors: Vec<ErrorCase>,
    /// Functions deliberately absent from JavaScript, with the reason.
    pub absent: BTreeMap<String, String>,
}

/// `relay_url` is `relayUrl`.
pub fn camel_case(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut upper = false;
    for c in snake.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// `ApprovePattern` is `approvePattern`.
pub fn case_name(pascal: &str) -> String {
    let mut chars = pascal.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// The shared library of `latch-crypto-ffi`, with UniFFI's description in
/// it. Cargo is asked where it is, because the layout of the target
/// directory differs between cargo versions.
pub fn ffi_library() -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut build = std::process::Command::new(cargo);
    build.args(["build", "--quiet", "--locked", "-p", "latch-crypto-ffi", "--lib", "--message-format=json"]);
    build.current_dir(env!("CARGO_MANIFEST_DIR"));
    let built = build.output().expect("cargo runs");
    assert!(built.status.success(), "building latch-crypto-ffi failed:\n{}", String::from_utf8_lossy(&built.stderr));
    let wanted = format!("{}latch_crypto_ffi{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX);
    let library = String::from_utf8_lossy(&built.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact")
        .flat_map(|message| message["filenames"].as_array().cloned().unwrap_or_default())
        .filter_map(|name| name.as_str().map(PathBuf::from))
        .find(|path| path.file_name().is_some_and(|name| name == wanted.as_str()))
        .expect("cargo names the shared library it built");
    assert!(library.exists(), "{} is missing", library.display());
    library
}

fn kind(ty: &Type) -> Kind {
    match ty {
        Type::String => Kind::String,
        Type::Bytes => Kind::Bytes,
        Type::UInt64 => Kind::U64,
        Type::UInt32 => Kind::U32,
        Type::UInt16 => Kind::U16,
        Type::Boolean => Kind::Boolean,
        Type::Optional { inner_type } => Kind::Optional(Box::new(kind(inner_type))),
        Type::Sequence { inner_type } => Kind::List(Box::new(kind(inner_type))),
        Type::Record { name, .. } | Type::Enum { name, .. } => Kind::Named(name.clone()),
        // A type of a kind the JavaScript glue has no rule for. Adding one
        // to `latch-crypto-ffi` stops here, on purpose: the rule has to be
        // written in `src/convert.rs`, in this file and in the guide.
        other => panic!("the JavaScript binding has no rule for the type {other:?}"),
    }
}

fn field(name: &str, ty: &Type, has_default: bool, doc: &Option<String>) -> Field {
    let kind = kind(ty);
    Field {
        name: camel_case(name),
        rust_name: name.to_owned(),
        optional: has_default || matches!(kind, Kind::Optional(_)),
        kind,
        doc: doc.clone().unwrap_or_default(),
    }
}

/// Reads the surface from the built library.
pub fn read() -> Surface {
    let library = std::fs::read(ffi_library()).expect("the library can be read");
    let metadata = uniffi_bindgen::macro_metadata::extract_from_bytes(&library).expect("the library describes itself");
    let mut surface = Surface {
        functions: Vec::new(),
        types: BTreeMap::new(),
        errors: Vec::new(),
        absent: ABSENT.iter().map(|(name, reason)| (name.to_string(), reason.to_string())).collect(),
    };
    for item in metadata {
        match item {
            Metadata::Func(function) => {
                assert!(!function.is_async, "{} is async: the JavaScript glue has no rule for that", function.name);
                let name = camel_case(&function.name);
                surface.functions.push(Function {
                    entry: if TESTING_ONLY.iter().any(|(testing, _)| *testing == name) { "testing" } else { "main" },
                    name,
                    rust_name: function.name.clone(),
                    args: function.inputs.iter().map(|input| field(&input.name, &input.ty, false, &None)).collect(),
                    returns: kind(function.return_type.as_ref().expect("every function returns a value")),
                    throws: function.throws.is_some(),
                    doc: function.docstring.unwrap_or_default(),
                });
            }
            Metadata::Record(record) => {
                let fields =
                    record.fields.iter().map(|f| field(&f.name, &f.ty, f.default.is_some(), &f.docstring)).collect();
                surface.types.insert(record.name, Named::Record { fields, doc: record.docstring.unwrap_or_default() });
            }
            Metadata::Enum(enumeration) => {
                let cases: Vec<Case> = enumeration
                    .variants
                    .iter()
                    .map(|variant| Case {
                        name: case_name(&variant.name),
                        rust_name: variant.name.clone(),
                        fields: variant
                            .fields
                            .iter()
                            .map(|f| field(&f.name, &f.ty, f.default.is_some(), &f.docstring))
                            .collect(),
                        doc: variant.docstring.clone().unwrap_or_default(),
                    })
                    .collect();
                let doc = enumeration.docstring.unwrap_or_default();
                if matches!(enumeration.shape, EnumShape::Error { .. }) {
                    assert_eq!(enumeration.name, "LatchError", "the bindings have one error type");
                    surface.errors =
                        cases.into_iter().map(|case| ErrorCase { code: case.rust_name, doc: case.doc }).collect();
                } else if cases.iter().all(|case| case.fields.is_empty()) {
                    surface.types.insert(enumeration.name, Named::Enumeration { cases, doc });
                } else {
                    surface.types.insert(enumeration.name, Named::Union { cases, doc });
                }
            }
            Metadata::Namespace(_) => {}
            other => panic!("the JavaScript binding has no rule for {other:?}"),
        }
    }
    surface.functions.sort_by(|a, b| a.name.cmp(&b.name));
    assert!(!surface.functions.is_empty() && !surface.errors.is_empty(), "the library describes no surface");
    surface
}

impl Surface {
    /// A type in TypeScript, where the module writes the value: a result,
    /// or a field of a record.
    ///
    /// Bytes the module returns are `Uint8Array<ArrayBuffer>`: an array
    /// over memory of its own, which is what WebCrypto's functions take
    /// (`BufferSource`). The plain `Uint8Array` of TypeScript 5.7 and newer
    /// may also be a view of shared memory, and WebCrypto's types refuse
    /// that.
    fn ts(kind: &Kind) -> String {
        match kind {
            Kind::String => "string".into(),
            Kind::Bytes => "Uint8Array<ArrayBuffer>".into(),
            Kind::U64 => "bigint".into(),
            Kind::U32 | Kind::U16 => "number".into(),
            Kind::Boolean => "boolean".into(),
            Kind::Optional(inner) => format!("{} | undefined", Self::ts(inner)),
            Kind::List(inner) => match **inner {
                Kind::Optional(_) => format!("({})[]", Self::ts(inner)),
                _ => format!("{}[]", Self::ts(inner)),
            },
            Kind::Named(name) => name.clone(),
        }
    }

    /// A type in TypeScript where `undefined` is said by `?` already.
    fn ts_inner(kind: &Kind) -> String {
        match kind {
            Kind::Optional(inner) => Self::ts(inner),
            other => Self::ts(other),
        }
    }

    /// The type of an argument. Bytes given to the module are any
    /// `Uint8Array`: the module copies them.
    fn ts_arg(kind: &Kind) -> String {
        match kind {
            Kind::Bytes => "Uint8Array".into(),
            Kind::Optional(inner) if **inner == Kind::Bytes => "Uint8Array | undefined".into(),
            other => Self::ts(other),
        }
    }

    /// Rust documentation as a JSDoc comment. Names of functions, fields
    /// and arguments are written as JavaScript has them.
    fn comment(&self, doc: &str, indent: &str) -> String {
        if doc.trim().is_empty() {
            return String::new();
        }
        let mut out = format!("{indent}/**\n");
        for line in self.javascript_names(doc).lines() {
            let line = line.replace("*/", "*\\/");
            if line.trim().is_empty() {
                out.push_str(&format!("{indent} *\n"));
            } else {
                out.push_str(&format!("{indent} * {}\n", line.trim_end()));
            }
        }
        out.push_str(&format!("{indent} */\n"));
        out
    }

    /// Rewrites the names in backticks: a link `[`name`]` loses its
    /// brackets, a Rust name of this surface becomes the JavaScript one, and
    /// `Type::member` becomes `Type.member`.
    fn javascript_names(&self, doc: &str) -> String {
        let mut known: BTreeMap<String, String> = BTreeMap::new();
        for function in &self.functions {
            known.insert(function.rust_name.clone(), function.name.clone());
            for arg in &function.args {
                known.insert(arg.rust_name.clone(), arg.name.clone());
            }
        }
        for named in self.types.values() {
            let fields: Vec<&Field> = match named {
                Named::Record { fields, .. } => fields.iter().collect(),
                Named::Union { cases, .. } => cases.iter().flat_map(|case| &case.fields).collect(),
                Named::Enumeration { .. } => Vec::new(),
            };
            for field in fields {
                known.insert(field.rust_name.clone(), field.name.clone());
            }
        }
        // The cases of enumerations and unions, where the name says which
        // one is meant: not also a type or an error.
        let mut cases: BTreeMap<String, String> = BTreeMap::new();
        for named in self.types.values() {
            if let Named::Enumeration { cases: list, .. } | Named::Union { cases: list, .. } = named {
                for case in list {
                    cases.insert(case.rust_name.clone(), format!("\"{}\"", case.name));
                }
            }
        }
        cases.retain(|name, _| !self.types.contains_key(name) && !self.errors.iter().any(|error| error.code == *name));
        let name = |text: &str| -> String {
            let text = text.strip_prefix("crate::").unwrap_or(text);
            if let Some((owner, member)) = text.split_once("::").or_else(|| text.split_once('.')) {
                if let Some(named) = self.types.get(owner) {
                    return match named {
                        Named::Record { .. } => {
                            format!("{owner}.{}", known.get(member).cloned().unwrap_or_else(|| member.to_owned()))
                        }
                        _ => format!("\"{}\"", case_name(member)),
                    };
                }
                if owner == "LatchError" {
                    return member.to_owned();
                }
            }
            known.get(text).or_else(|| cases.get(text)).cloned().unwrap_or_else(|| text.to_owned())
        };
        let mut out = String::with_capacity(doc.len());
        let mut rest = doc;
        while let Some(start) = rest.find('`') {
            let Some(len) = rest[start + 1..].find('`') else { break };
            let before = &rest[..start];
            let inside = &rest[start + 1..start + 1 + len];
            let after = &rest[start + len + 2..];
            // A link, [`name`], loses its brackets.
            let (before, after) = match (before.strip_suffix('['), after.strip_prefix(']')) {
                (Some(before), Some(after)) => (before, after),
                _ => (before, after),
            };
            out.push_str(before);
            let written = name(inside);
            if written.starts_with('"') {
                out.push_str(&written);
            } else {
                out.push_str(&format!("`{written}`"));
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }

    fn fields(&self, fields: &[Field], indent: &str) -> String {
        let mut out = String::new();
        for field in fields {
            out.push_str(&self.comment(&field.doc, indent));
            let mark = if field.optional { "?" } else { "" };
            out.push_str(&format!("{indent}{}{mark}: {};\n", field.name, Self::ts_inner(&field.kind)));
        }
        out
    }

    /// `types.ts`: every record, enumeration, union and error code.
    pub fn types_ts(&self) -> String {
        let mut out = String::from(HEADER);
        for (name, named) in &self.types {
            match named {
                Named::Record { fields, doc } => {
                    out.push_str(&self.comment(doc, ""));
                    out.push_str(&format!("export interface {name} {{\n{}}}\n\n", self.fields(fields, "  ")));
                }
                Named::Enumeration { cases, doc } => {
                    let mut text = doc.clone();
                    if cases.iter().any(|case| !case.doc.is_empty()) {
                        text.push('\n');
                        for case in cases {
                            let first = case.doc.lines().collect::<Vec<_>>().join(" ");
                            text.push_str(&format!("\n- `\"{}\"`: {}", case.name, first));
                        }
                    }
                    out.push_str(&self.comment(&text, ""));
                    let cases: Vec<String> = cases.iter().map(|case| format!("\"{}\"", case.name)).collect();
                    out.push_str(&format!("export type {name} = {};\n\n", cases.join(" | ")));
                }
                Named::Union { cases, doc } => {
                    out.push_str(&self.comment(doc, ""));
                    out.push_str(&format!("export type {name} =\n"));
                    for (index, case) in cases.iter().enumerate() {
                        let end = if index + 1 == cases.len() { ";" } else { "" };
                        out.push_str(&self.comment(&case.doc, "  "));
                        out.push_str(&format!(
                            "  | {{\n      type: \"{}\";\n{}    }}{end}\n",
                            case.name,
                            self.fields(&case.fields, "      ")
                        ));
                    }
                    out.push('\n');
                }
            }
        }
        out.push_str(
            "/**\n * The `code` of a `LatchError`: the name of the error, the same in Swift and\n * Kotlin.\n *\n",
        );
        for error in &self.errors {
            let doc = self.javascript_names(&error.doc).lines().collect::<Vec<_>>().join(" ");
            out.push_str(&format!(" * - `{}`: {}\n", error.code, doc.replace("*/", "*\\/")));
        }
        out.push_str(" */\nexport type LatchErrorCode =\n");
        for (index, error) in self.errors.iter().enumerate() {
            let end = if index + 1 == self.errors.len() { ";" } else { "" };
            out.push_str(&format!("  | \"{}\"{end}\n", error.code));
        }
        out.push_str(
            "\n/** Every `LatchErrorCode`. */\nexport const LATCH_ERROR_CODES: readonly LatchErrorCode[] = [\n",
        );
        for error in &self.errors {
            out.push_str(&format!("  \"{}\",\n", error.code));
        }
        out.push_str("];\n");
        out
    }

    /// `main.ts` or `testing.ts`: the functions of one entry point.
    pub fn functions_ts(&self, entry: &str) -> String {
        let functions: Vec<&Function> = self.functions.iter().filter(|function| function.entry == entry).collect();
        let mut used: Vec<String> = Vec::new();
        fn names(kind: &Kind, used: &mut Vec<String>) {
            match kind {
                Kind::Named(name) => used.push(name.clone()),
                Kind::Optional(inner) | Kind::List(inner) => names(inner, used),
                _ => {}
            }
        }
        for function in &functions {
            names(&function.returns, &mut used);
            for arg in &function.args {
                names(&arg.kind, &mut used);
            }
        }
        used.sort();
        used.dedup();
        let mut out = String::from(HEADER);
        out.push_str("import { call } from \"../loader.ts\";\n");
        if !used.is_empty() {
            out.push_str(&format!("import type {{ {} }} from \"./types.ts\";\n", used.join(", ")));
        }
        for function in functions {
            out.push('\n');
            // A function of the testing entry point says so where an editor
            // shows it, with the reason and what a web app calls instead.
            let doc = match TESTING_ONLY.iter().find(|(name, _)| *name == function.name) {
                Some((_, reason)) => format!("**For tests only**: {reason}.\n\n{}", function.doc),
                None => function.doc.clone(),
            };
            out.push_str(&self.comment(&doc, ""));
            // An argument may be left out when it is optional and nothing
            // required follows it.
            let required = function.args.iter().rposition(|arg| !arg.optional).map_or(0, |last| last + 1);
            let args: Vec<String> = function
                .args
                .iter()
                .enumerate()
                .map(|(index, arg)| {
                    if index >= required {
                        format!("{}?: {}", arg.name, Self::ts_arg(&arg.kind).trim_end_matches(" | undefined"))
                    } else {
                        format!("{}: {}", arg.name, Self::ts_arg(&arg.kind))
                    }
                })
                .collect();
            let names: Vec<&str> = function.args.iter().map(|arg| arg.name.as_str()).collect();
            let returns = Self::ts(&function.returns);
            out.push_str(&format!(
                "export function {}({}): {returns} {{\n  return call(\"{}\", [{}]) as {returns};\n}}\n",
                function.name,
                args.join(", "),
                function.name,
                names.join(", "),
            ));
        }
        out
    }

    /// `surface.json`: this surface, for the package's tests.
    pub fn json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("the surface is plain data");
        text.push('\n');
        text
    }

    /// Writes the generated files into `dir`.
    pub fn write(&self, dir: &std::path::Path) {
        std::fs::create_dir_all(dir).expect("the directory can be made");
        let files = [
            ("types.ts", self.types_ts()),
            ("main.ts", self.functions_ts("main")),
            ("testing.ts", self.functions_ts("testing")),
            ("surface.json", self.json()),
        ];
        for (name, text) in files {
            std::fs::write(dir.join(name), text).expect("the file can be written");
        }
    }
}

const HEADER: &str = "// Generated from the surface of latch-crypto-ffi, the one Swift and Kotlin are\n// generated from. Do not edit: run `npm run build`.\n\n";

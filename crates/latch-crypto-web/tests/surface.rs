//! The JavaScript binding has what Swift and Kotlin have.
//!
//! The three bindings come from one list: what `latch-crypto-ffi` exports
//! through UniFFI, read from its built library. These tests fail when a
//! function on that list has no counterpart in the JavaScript glue
//! (`src/api.rs`) and is not listed as deliberately absent, when the glue
//! takes other arguments, or when the TypeScript generated from the list is
//! incomplete.
//!
//! The records, enumerations and errors need no test of this kind: the glue
//! names every field and every case in a pattern (`src/types.rs`), so one
//! that is added to `latch-crypto-ffi` and not to the glue does not compile.
//!
//! These run on the build machine. The package's own tests
//! (`integrations/latch-crypto-web/test`) then check the built module
//! against the same list.
#![cfg(not(target_arch = "wasm32"))]

#[path = "../native/surface.rs"]
mod surface;

use surface::{Kind, Named, ABSENT, TESTING_ONLY};

/// What the glue exports besides the functions of the bindings, for the
/// package's loader.
const LOADER_ONLY: [&str; 2] = ["checkEnvironment", "maxInputBytes"];

/// The functions `src/api.rs` exports to JavaScript: the name JavaScript
/// sees and the names of the arguments.
fn glue_exports() -> Vec<(String, Vec<String>)> {
    let source = include_str!("../src/api.rs");
    let mut exports = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("#[wasm_bindgen") {
        rest = &rest[at..];
        let attribute = &rest[..rest.find(']').expect("the attribute ends")];
        let js_name = attribute.split_once("js_name = ").map(|(_, name)| name.trim_end_matches(')').to_owned());
        let function = &rest[rest.find("pub fn ").expect("an exported function follows") + "pub fn ".len()..];
        let (rust_name, after) = function.split_once('(').expect("the function has arguments");
        let (args, _) = after.split_once(')').expect("the arguments end");
        let args = args
            .split(',')
            .filter_map(|arg| arg.split_once(':'))
            .map(|(name, _)| surface::camel_case(name.trim()))
            .collect();
        exports.push((js_name.unwrap_or_else(|| rust_name.to_owned()), args));
        rest = function;
    }
    exports
}

#[test]
fn every_function_swift_and_kotlin_have_is_exported_to_javascript() {
    let surface = surface::read();
    let glue = glue_exports();
    assert!(surface.functions.len() >= 26, "the library describes {} functions", surface.functions.len());

    for function in &surface.functions {
        let absent = ABSENT.iter().find(|(name, _)| *name == function.name);
        let exported = glue.iter().find(|(name, _)| *name == function.name);
        match (exported, absent) {
            (Some(_), Some(_)) => panic!("{} is exported and also listed as absent", function.name),
            (None, Some((_, reason))) => {
                assert!(!reason.trim().is_empty(), "{} is absent without a reason", function.name)
            }
            (None, None) => panic!(
                "{} is exported to Swift and Kotlin and not to JavaScript. Add it to src/api.rs, \
                 or to ABSENT in native/surface.rs with the reason.",
                function.name
            ),
            (Some((_, args)), None) => {
                let expected: Vec<&str> = function.args.iter().map(|arg| arg.name.as_str()).collect();
                assert_eq!(args, &expected, "{} takes other arguments in JavaScript", function.name);
            }
        }
    }

    // And nothing else is exported: a function only JavaScript has would be
    // one the phones cannot be compared with.
    for (name, _) in &glue {
        assert!(
            surface.functions.iter().any(|function| function.name == *name) || LOADER_ONLY.contains(&name.as_str()),
            "{name} is exported to JavaScript and not to Swift and Kotlin"
        );
    }
    for (name, _) in ABSENT {
        assert!(surface.functions.iter().any(|function| function.name == name), "{name} is absent and does not exist");
    }
}

#[test]
fn the_functions_that_take_a_private_signing_key_are_not_in_the_main_entry_point() {
    let surface = surface::read();
    for (name, reason) in TESTING_ONLY {
        let function = surface.functions.iter().find(|function| function.name == name).expect(name);
        assert_eq!(function.entry, "testing");
        assert!(!reason.is_empty());
    }
    // The rule, checked from the other side: a function of the main entry
    // point has no argument and no result that is a private signing key.
    // `agreementKey` is not a signing key; the guide says why it is given.
    for function in surface.functions.iter().filter(|function| function.entry == "main") {
        for arg in &function.args {
            assert!(
                arg.name != "authKey" && arg.kind != Kind::Named("DeviceKeys".into()),
                "{} takes a private signing key and is in the main entry point",
                function.name
            );
        }
        assert_ne!(function.returns, Kind::Named("DeviceKeys".into()), "{}", function.name);
    }
}

#[test]
fn the_typescript_is_complete_and_has_no_untyped_part() {
    let surface = surface::read();
    let types = surface.types_ts();
    let main = surface.functions_ts("main");
    let testing = surface.functions_ts("testing");

    for function in &surface.functions {
        let (has, has_not) = if function.entry == "main" { (&main, &testing) } else { (&testing, &main) };
        let declaration = format!("export function {}(", function.name);
        assert!(has.contains(&declaration), "{} is not declared", function.name);
        assert!(!has_not.contains(&declaration), "{} is declared in both entry points", function.name);
    }
    for (name, named) in &surface.types {
        let declaration = match named {
            Named::Record { .. } => format!("export interface {name} {{"),
            Named::Enumeration { .. } | Named::Union { .. } => format!("export type {name} ="),
        };
        assert!(types.contains(&declaration), "{name} is not declared");
    }
    assert_eq!(surface.errors.len(), 28, "the errors: {:?}", surface.errors);
    for error in &surface.errors {
        assert!(types.contains(&format!("  | \"{}\"", error.code)), "{} is not an error code", error.code);
    }

    // Real types everywhere: no `any`, no `unknown`, no `object`, and no
    // JSON text where Swift has a record. (Two arguments are JSON text in
    // Swift too: the event, which the app stores as it arrived, and the
    // edited arguments, which are signed as text.)
    for text in [&types, &main, &testing] {
        for line in text.lines().filter(|line| !line.trim_start().starts_with('*') && !line.contains("return call(")) {
            // Outside string literals, which are the cases of enumerations.
            let code: String = line.split('"').step_by(2).collect::<Vec<_>>().join(" ");
            for word in ["any", "unknown", "object", "Object", "Function"] {
                let untyped = code.split(|c: char| !c.is_alphanumeric()).any(|token| token == word);
                assert!(!untyped, "an untyped part in the generated TypeScript: {line}");
            }
        }
    }
    // 64-bit values are `bigint`, never `number`.
    assert!(main.contains("eventsRequest(deviceId: string, afterSeq: bigint)"), "{main}");
    assert!(types.contains("  generation: bigint;"));
    // Bytes are `Uint8Array`.
    assert!(main.contains("openEnvelope(state: Uint8Array, envelope: Uint8Array): OpenedEnvelope"));
    // A field with a default in Swift and Kotlin may be left out.
    assert!(types.contains("  comments?: LineComment[];"));

    // The files the package's build writes, and the list its tests read.
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("generated-typescript");
    let _ = std::fs::remove_dir_all(&dir);
    surface.write(&dir);
    for file in ["types.ts", "main.ts", "testing.ts", "surface.json"] {
        assert!(dir.join(file).metadata().is_ok_and(|file| file.len() > 0), "{file} was not written");
    }
    let list: serde_json::Value = serde_json::from_str(&surface.json()).expect("the list is JSON");
    assert_eq!(list["functions"].as_array().map(Vec::len), Some(surface.functions.len()));
    assert_eq!(list["errors"].as_array().map(Vec::len), Some(28));
}

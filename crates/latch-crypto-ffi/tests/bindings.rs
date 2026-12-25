//! The Swift and Kotlin sources can be written from the built library, and
//! they hold the whole surface.
//!
//! This checks that generation works and what it names. It does not compile
//! the generated sources: `scripts/check-bindings.sh` does that where a
//! compiler is installed.

use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
use std::path::PathBuf;

use uniffi::{GenerateOptions, TargetLanguage};

/// Every exported function, as Swift and Kotlin spell it.
const FUNCTIONS: [&str; 41] = [
    "versions",
    "createDeviceKeys",
    "parsePairingLink",
    "respondToPairing",
    "respondToPairingWithPublicAuthKey",
    "pairingCode",
    "signRequest",
    "signRequestAt",
    "requestSigningInput",
    "finishRequest",
    "eventsRequest",
    "eventRequest",
    "pushTokenRequest",
    "webPushKeyRequest",
    "parseWebPushKey",
    "parseEventsResponse",
    "parseEventResponse",
    "parsePushBody",
    "parseErrorResponse",
    "decodeBase64url",
    "openEnvelope",
    "eventSummary",
    "prepareDecision",
    "maxGrantTtlSeconds",
    "commentLimits",
    "finishDecision",
    "prepareStop",
    "finishCommand",
    "openBlob",
    "sessionInfo",
    "cardKey",
    "cardKeyToStore",
    "openCard",
    "openCardState",
    "cardNews",
    "parseCardPush",
    "prepareCardDecision",
    "checkSessionBroken",
    "sessionBrokenRequest",
    "prepareSessionBroken",
    "finishSessionBroken",
];

/// Every case of `LatchError`.
const ERRORS: [&str; 28] = [
    "InvalidPairingLink",
    "InvalidKey",
    "InvalidState",
    "InvalidArgument",
    "PairingFailed",
    "PairingRevealMismatch",
    "MalformedEnvelope",
    "WrongSession",
    "AuthenticationFailed",
    "Replay",
    "TooOld",
    "TooFarAhead",
    "UnknownSession",
    "NoticeIgnored",
    "TooLarge",
    "EventExpired",
    "CommandExpired",
    "ClockBehind",
    "ForgedMessage",
    "DecisionNotAccepted",
    "DecisionIncomplete",
    "DecisionUnexpectedField",
    "InvalidGrant",
    "InvalidComments",
    "PresenceRequired",
    "InvalidSignature",
    "BlobMismatch",
    "Internal",
];

/// The shared library of this crate. Cargo is asked where it is, because the
/// layout of the target directory differs between cargo versions. The build
/// is a no-op: the library was built for this test already.
fn built_library() -> PathBuf {
    let own = std::env::current_exe().unwrap();
    let release = own.components().any(|part| part.as_os_str() == "release");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut build = std::process::Command::new(cargo);
    build.args(["build", "--quiet", "--locked", "-p", "latch-crypto-ffi", "--lib", "--message-format=json"]);
    build.current_dir(env!("CARGO_MANIFEST_DIR"));
    if release {
        build.arg("--release");
    }
    let built = build.output().expect("cargo runs");
    assert!(built.status.success(), "building the library failed:\n{}", String::from_utf8_lossy(&built.stderr));
    let wanted = format!("{DLL_PREFIX}latch_crypto_ffi{DLL_SUFFIX}");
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

fn generate() -> PathBuf {
    let out_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("generated-bindings");
    let _ = std::fs::remove_dir_all(&out_dir);
    uniffi::generate(GenerateOptions {
        languages: vec![TargetLanguage::Swift, TargetLanguage::Kotlin],
        source: built_library().try_into().unwrap(),
        out_dir: out_dir.clone().try_into().unwrap(),
        // Says where this crate's `uniffi.toml` is.
        config_override: Some(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/bindgen.toml").into()),
        // No formatter is needed to check the sources.
        format: false,
        ..GenerateOptions::default()
    })
    .expect("generating the bindings failed");
    out_dir
}

#[test]
fn swift_and_kotlin_sources_are_generated_with_the_whole_surface() {
    let out_dir = generate();
    let read = |path: &str| {
        std::fs::read_to_string(out_dir.join(path)).unwrap_or_else(|e| panic!("{path} was not generated: {e}"))
    };
    let swift = read("LatchCrypto.swift");
    let header = read("LatchCryptoFFI.h");
    let modulemap = read("LatchCryptoFFI.modulemap");
    let kotlin = read("latch/crypto/latch_crypto_ffi.kt");

    assert!(modulemap.contains("module LatchCryptoFFI"));
    assert!(header.contains("RustBuffer"));
    assert!(kotlin.contains("package latch.crypto"));
    assert!(kotlin.contains("\"latch_crypto_ffi\""), "the Kotlin source loads another library name");

    for function in FUNCTIONS {
        assert!(swift.contains(&format!("public func {function}(")), "Swift lacks {function}");
        assert!(kotlin.contains(&format!("fun `{function}`(")), "Kotlin lacks {function}");
    }
    assert!(swift.contains("enum LatchError: Swift.Error"));
    assert!(kotlin.contains("sealed class LatchException"));
    for error in ERRORS {
        assert!(swift.contains(&format!("case {error}(message: String)")), "Swift lacks LatchError.{error}");
        assert!(kotlin.contains(&format!("class {error}(message: String)")), "Kotlin lacks LatchException.{error}");
    }

    // The two lists above are the whole surface: a function or an error that
    // is exported and not listed here, and so not required in the guide,
    // fails this test.
    let mut exported: Vec<&str> = swift
        .lines()
        .filter_map(|line| line.strip_prefix("public func "))
        .filter_map(|rest| rest.split('(').next())
        .filter(|name| !name.starts_with("FfiConverter") && !name.starts_with("uniffi"))
        .collect();
    exported.sort_unstable();
    let mut listed = FUNCTIONS.to_vec();
    listed.sort_unstable();
    assert_eq!(exported, listed, "the exported functions are not the listed ones");
    let mut cases: Vec<&str> = swift
        .lines()
        .filter_map(|line| line.trim().strip_prefix("case "))
        .filter_map(|rest| rest.strip_suffix("(message: String)"))
        .collect();
    cases.sort_unstable();
    let mut listed = ERRORS.to_vec();
    listed.sort_unstable();
    assert_eq!(cases, listed, "the cases of LatchError are not the listed ones");

    // The surface is functions and values only: nothing with a lifetime the
    // app would have to manage.
    assert!(!swift.contains("open class"), "the Swift source defines an object");
    assert!(!kotlin.contains("AutoCloseable"), "the Kotlin source defines an object");
}

#[test]
fn the_guide_names_every_function_and_error() {
    let guide = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/bindings.md");
    let guide = std::fs::read_to_string(&guide).unwrap_or_else(|e| panic!("{}: {e}", guide.display()));
    for function in FUNCTIONS {
        assert!(guide.contains(&format!("`{function}`")), "docs/bindings.md does not describe {function}");
    }
    for error in ERRORS {
        assert!(guide.contains(&format!("`{error}`")), "docs/bindings.md does not describe LatchError.{error}");
    }
}

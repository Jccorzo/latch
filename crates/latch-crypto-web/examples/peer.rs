//! The other side, for the tests of the JavaScript package
//! (`integrations/latch-crypto-web/test`). It is not part of any build.
//!
//! The package's tests start this program and talk to it over standard
//! input and output, one JSON object on a line each way. It does two
//! things a test in JavaScript cannot do itself:
//!
//! - **It calls the native bindings.** `{"op":"call"}` calls a function of
//!   `latch-crypto-ffi`, the crate Swift and Kotlin are generated from,
//!   compiled for this machine. A test gives the same arguments to the
//!   WebAssembly module and compares the bytes.
//! - **It runs a workstation.** `{"op":"start"}` starts the reference relay
//!   (`latch-dev-relay`) and a real daemon (`latch-daemon`) that uses it.
//!   The other operations do what the daemon's user does at the keyboard:
//!   start a pairing, confirm the code, run a command that needs approval.
//!
//! An answer is `{"ok": ...}` or `{"error": "..."}`.

#[cfg(not(target_arch = "wasm32"))]
#[path = "../native/json.rs"]
mod convert;
#[cfg(not(target_arch = "wasm32"))]
#[path = "../src/macros.rs"]
mod macros;
#[cfg(not(target_arch = "wasm32"))]
#[path = "../src/types.rs"]
mod types;

/// A relay and a daemon. The daemon's local socket is a Unix socket here; on
/// Windows the tests that need a daemon are skipped.
#[cfg(unix)]
#[path = "../native/world.rs"]
mod world;

#[cfg(all(not(unix), not(target_arch = "wasm32")))]
mod world {
    use serde_json::Value;

    #[derive(Default)]
    pub struct World;

    impl World {
        pub fn handle(&mut self, _op: &str, _request: &Value) -> Result<Value, String> {
            Err("this program runs a daemon on Unix only".into())
        }

        pub fn stop(self) {}
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    native::run();
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::{BufRead, Write};

    use latch_crypto_ffi as ffi;
    use latch_crypto_ffi::LatchError;
    use serde_json::{json, Value};

    use crate::convert::{FromJs, ToJs};
    use crate::types::error_code;

    /// Reads argument `index`. A missing argument is `null`.
    fn arg<T: FromJs>(args: &[Value], index: usize) -> Result<T, LatchError> {
        T::from_js(args.get(index).unwrap_or(&Value::Null)).ok_or(LatchError::InvalidArgument("argument"))
    }

    fn answer<T: ToJs>(result: Result<T, LatchError>) -> Result<Value, LatchError> {
        result.map(|value| value.to_js())
    }

    /// Calls the function of `latch-crypto-ffi` that JavaScript knows as
    /// `function`. `now` is the time for the calls that read the clock
    /// in Swift and Kotlin: the test gives the time it gave the module.
    fn call(function: &str, a: &[Value], now: Option<u64>) -> Result<Value, LatchError> {
        let now = || now.ok_or(LatchError::InvalidArgument("this call needs nowUnixMs"));
        match function {
            "versions" => Ok(ffi::versions().to_js()),
            "createDeviceKeys" => answer(ffi::create_device_keys()),
            "parsePairingLink" => answer(ffi::parse_pairing_link(arg(a, 0)?)),
            "respondToPairing" => {
                answer(ffi::respond_to_pairing(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, arg(a, 4)?))
            }
            "respondToPairingWithPublicAuthKey" => answer(ffi::respond_to_pairing_with_public_auth_key(
                arg(a, 0)?,
                arg(a, 1)?,
                arg(a, 2)?,
                arg(a, 3)?,
                arg(a, 4)?,
                arg(a, 5)?,
            )),
            "pairingCode" => answer(ffi::pairing_code(arg(a, 0)?, arg(a, 1)?)),
            "signRequest" => answer(ffi::sign_request_at(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, now()?)),
            "signRequestAt" => answer(ffi::sign_request_at(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, arg(a, 4)?)),
            "requestSigningInput" => answer(ffi::request_signing_input(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?)),
            "finishRequest" => answer(ffi::finish_request(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, arg(a, 4)?)),
            "eventsRequest" => answer(ffi::events_request(arg(a, 0)?, arg(a, 1)?)),
            "eventRequest" => answer(ffi::event_request(arg(a, 0)?, arg(a, 1)?)),
            "parseEventResponse" => answer(ffi::parse_event_response(arg(a, 0)?)),
            "parsePushBody" => answer(ffi::parse_push_body(arg(a, 0)?)),
            "webPushKeyRequest" => answer(ffi::web_push_key_request(arg(a, 0)?)),
            "parseWebPushKey" => answer(ffi::parse_web_push_key(arg(a, 0)?)),
            "pushTokenRequest" => answer(ffi::push_token_request(arg(a, 0)?, arg(a, 1)?)),
            "parseEventsResponse" => answer(ffi::parse_events_response(arg(a, 0)?)),
            "parseErrorResponse" => answer(ffi::parse_error_response(arg(a, 0)?, arg(a, 1)?)),
            "decodeBase64url" => answer(ffi::decode_base64url(arg(a, 0)?)),
            "openEnvelope" => answer(ffi::open_envelope(arg(a, 0)?, arg(a, 1)?)),
            "eventSummary" => answer(ffi::event_summary(arg(a, 0)?)),
            "prepareDecision" => {
                answer(ffi::prepare_decision_at(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, now()?))
            }
            "cardKey" => answer(ffi::card_key(arg(a, 0)?)),
            "cardKeyToStore" => answer(ffi::card_key_to_store(arg(a, 0)?, arg(a, 1)?)),
            "openCard" => answer(ffi::open_card(arg(a, 0)?, arg(a, 1)?)),
            "openCardState" => answer(ffi::open_card_state(arg(a, 0)?, arg(a, 1)?)),
            "cardNews" => Ok(ffi::card_news(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?).to_js()),
            "parseCardPush" => answer(ffi::parse_card_push(arg(a, 0)?)),
            "prepareCardDecision" => answer(ffi::prepare_card_decision_at(
                arg(a, 0)?,
                arg(a, 1)?,
                arg(a, 2)?,
                arg(a, 3)?,
                arg(a, 4)?,
                arg(a, 5)?,
                now()?,
            )),
            "maxGrantTtlSeconds" => Ok(ffi::max_grant_ttl_seconds().to_js()),
            "commentLimits" => Ok(ffi::comment_limits().to_js()),
            "finishDecision" => answer(ffi::finish_decision_at(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, now()?)),
            "prepareStop" => answer(ffi::prepare_stop_at(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, now()?)),
            "finishCommand" => answer(ffi::finish_command_at(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, now()?)),
            "openBlob" => answer(ffi::open_blob(arg(a, 0)?, arg(a, 1)?)),
            "sessionInfo" => answer(ffi::session_info(arg(a, 0)?)),
            "checkSessionBroken" => answer(ffi::check_session_broken(arg(a, 0)?, arg(a, 1)?)),
            "sessionBrokenRequest" => {
                answer(ffi::session_broken_request(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, arg(a, 4)?))
            }
            "prepareSessionBroken" => {
                answer(ffi::prepare_session_broken(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?))
            }
            "finishSessionBroken" => {
                answer(ffi::finish_session_broken(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?, arg(a, 3)?, arg(a, 4)?))
            }
            _ => Err(LatchError::InvalidArgument("no such function")),
        }
    }

    /// An envelope for the phone that holds `state`, from someone who has the
    /// session's keys and not the workstation's identity key. The phone must
    /// refuse it as forged.
    ///
    /// The session's keys are taken from the phone's own state, which a test
    /// can read; a real attacker would need them from somewhere. `how` is
    /// `unsigned` (the message carries no signature) or `otherIdentity` (it
    /// is signed, with a key that is not the workstation's).
    fn forge(state: &[u8], how: &str) -> Result<Vec<u8>, String> {
        use latch_crypto::keys::SigningIdentity;
        use latch_crypto::session::Session;

        // The state: "LPS2", the generation, the decision public key, the
        // workstation's identity key, then the session as `latch-crypto`
        // writes it.
        let session = state.get(4 + 8 + 65 + 32..).ok_or("the state is too short")?;
        let mut session: Value = serde_json::from_slice(session).map_err(|e| e.to_string())?;
        // The workstation's end of the same session: it sends on the chain
        // the phone receives on.
        let (send, recv) = (session["send"].take(), session["recv"].take());
        session["role"] = json!("workstation");
        session["send"] = recv;
        session["recv"] = send;
        session["skipped"] = json!({});
        session["recv_floor"] = json!(0);
        let mut session = Session::from_bytes(session.to_string().as_bytes()).map_err(|e| e.to_string())?;
        let message = br#"{"type":"paired","workstation_id":"ws_forged","workstation_label":"Not your laptop"}"#;
        match how {
            "unsigned" => session.seal_with_nonce(message, [7; 24]),
            "otherIdentity" => {
                let other = SigningIdentity::generate();
                session.seal_signed(message, &|input| other.sign(input))
            }
            _ => return Err("how is unsigned or otherIdentity".into()),
        }
        .map_err(|e| e.to_string())
    }

    pub fn run() {
        let mut world = crate::world::World::default();
        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            let request: Value = match serde_json::from_str(&line) {
                Ok(request) => request,
                Err(e) => {
                    let _ = writeln!(stdout, "{}", json!({ "error": format!("not JSON: {e}") }));
                    continue;
                }
            };
            let answer = match request["op"].as_str().unwrap_or_default() {
                "call" => {
                    let args = request["args"].as_array().cloned().unwrap_or_default();
                    let now = u64::from_js(&request["nowUnixMs"]);
                    match call(request["function"].as_str().unwrap_or_default(), &args, now) {
                        Ok(value) => json!({ "ok": value }),
                        Err(error) => json!({ "error": error_code(&error), "message": error.to_string() }),
                    }
                }
                "forge" => {
                    let state = Vec::<u8>::from_js(&request["state"]).unwrap_or_default();
                    match forge(&state, request["how"].as_str().unwrap_or_default()) {
                        Ok(envelope) => json!({ "ok": envelope.to_js() }),
                        Err(error) => json!({ "error": error }),
                    }
                }
                "stop" => break,
                op => match world.handle(op, &request) {
                    Ok(value) => json!({ "ok": value }),
                    Err(error) => json!({ "error": error }),
                },
            };
            if writeln!(stdout, "{answer}").and_then(|()| stdout.flush()).is_err() {
                break;
            }
        }
        world.stop();
    }
}

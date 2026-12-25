//! The functions JavaScript calls.
//!
//! There is one for each function Swift and Kotlin have, with the same name
//! in camel case and the same arguments in the same order. Each one reads
//! its arguments, calls the function of `latch-crypto-ffi` and writes the
//! result: nothing is decided here. The documentation of a function is in
//! `latch-crypto-ffi`, and the TypeScript declarations carry it.
//!
//! Every argument arrives as a JavaScript value of any type and is checked
//! here, so a wrong type is the error `InvalidArgument` and never a fault of
//! the module. An error is thrown as an `Error` object with a `code`, the
//! name of the error's case; the package's loader gives it the class
//! `LatchError`.

use latch_crypto_ffi as ffi;
use latch_crypto_ffi::LatchError;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::JsValue;

use crate::convert::{start_call, FromJs, Out, ToJs};
use crate::types::error_code;

/// What a function here returns: the result for JavaScript, or the value to
/// throw.
type Answer = Result<JsValue, JsValue>;

/// The value to throw for `error`, with the error's own text.
fn thrown(error: &LatchError) -> JsValue {
    thrown_with(error, &error.to_string())
}

/// The value to throw for `error`: an `Error` with `name` and `code`.
fn thrown_with(error: &LatchError, message: &str) -> JsValue {
    let value: JsValue = js_sys::Error::new(message).into();
    let out = Out::over(value);
    out.set("name", &JsValue::from_str("LatchError"));
    out.set("code", &JsValue::from_str(error_code(error)));
    out.done()
}

/// Reads the argument `name`.
fn arg<T: FromJs>(value: &JsValue, name: &'static str) -> Result<T, JsValue> {
    T::from_js(value).ok_or_else(|| thrown(&LatchError::InvalidArgument(name)))
}

/// Writes what a function of `latch-crypto-ffi` returned.
fn answer<T: ToJs>(result: Result<T, LatchError>) -> Answer {
    match result {
        Ok(value) => Ok(value.to_js()),
        Err(error) => Err(thrown(&error)),
    }
}

/// The browser's clock, in milliseconds since the Unix epoch.
///
/// The module has no clock of its own. A clock that gives no usable number
/// is an error here and not a time of zero: a time of zero would sign a
/// request that every relay refuses, and would judge every event expired
/// or none.
fn now_unix_ms() -> Result<u64, JsValue> {
    let now = js_sys::Date::now();
    // Up to the largest whole number a JavaScript number holds exactly.
    if now.is_finite() && (0.0..9_007_199_254_740_992.0).contains(&now) {
        Ok(now as u64)
    } else {
        Err(thrown_with(&LatchError::Internal, "the clock gave no usable time (Date.now)"))
    }
}

/// Checks that random bytes can be had.
///
/// The functions that draw random bytes cannot report a failure, and would
/// stop the module. So the glue asks for one byte first, and reports a
/// missing source as an error.
fn random_source() -> Result<(), JsValue> {
    let mut probe = [0u8; 1];
    getrandom::fill(&mut probe).map_err(|_| {
        thrown_with(&LatchError::Internal, "no source of random bytes (crypto.getRandomValues is missing or failed)")
    })
}

/// Called by the loader once the module is instantiated: fails when the
/// module cannot work here, which is when there is no source of random
/// bytes or no clock.
#[wasm_bindgen(js_name = checkEnvironment)]
pub fn check_environment() -> Result<(), JsValue> {
    random_source()?;
    now_unix_ms().map(|_| ())
}

/// The most bytes the arguments of one call may hold together. For the
/// documentation and the tests.
#[wasm_bindgen(js_name = maxInputBytes)]
pub fn max_input_bytes() -> u32 {
    crate::convert::MAX_INPUT_BYTES as u32
}

#[wasm_bindgen]
pub fn versions() -> Answer {
    Ok(ffi::versions().to_js())
}

#[wasm_bindgen(js_name = createDeviceKeys)]
pub fn create_device_keys() -> Answer {
    random_source()?;
    match ffi::create_device_keys() {
        Ok(mut keys) => {
            let result = keys.to_js();
            // The record was copied for JavaScript; the copies in the
            // module are cleared.
            zeroize::Zeroize::zeroize(&mut keys.auth_key);
            zeroize::Zeroize::zeroize(&mut keys.agreement_key);
            Ok(result)
        }
        Err(error) => Err(thrown(&error)),
    }
}

#[wasm_bindgen(js_name = parsePairingLink)]
pub fn parse_pairing_link(link: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_pairing_link(arg(&link, "link")?))
}

#[wasm_bindgen(js_name = respondToPairing)]
pub fn respond_to_pairing(
    link: JsValue,
    keys: JsValue,
    decision_public_key: JsValue,
    device: JsValue,
    push: JsValue,
) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::respond_to_pairing(
        arg(&link, "link")?,
        arg(&keys, "keys")?,
        arg(&decision_public_key, "decisionPublicKey")?,
        arg(&device, "device")?,
        arg(&push, "push")?,
    ))
}

#[wasm_bindgen(js_name = respondToPairingWithPublicAuthKey)]
pub fn respond_to_pairing_with_public_auth_key(
    link: JsValue,
    agreement_key: JsValue,
    auth_public_key: JsValue,
    decision_public_key: JsValue,
    device: JsValue,
    push: JsValue,
) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::respond_to_pairing_with_public_auth_key(
        arg(&link, "link")?,
        arg(&agreement_key, "agreementKey")?,
        arg(&auth_public_key, "authPublicKey")?,
        arg(&decision_public_key, "decisionPublicKey")?,
        arg(&device, "device")?,
        arg(&push, "push")?,
    ))
}

#[wasm_bindgen(js_name = pairingCode)]
pub fn pairing_code(pending_code: JsValue, pairing_reveal: JsValue) -> Answer {
    start_call();
    answer(ffi::pairing_code(arg(&pending_code, "pendingCode")?, arg(&pairing_reveal, "pairingReveal")?))
}

#[wasm_bindgen(js_name = signRequest)]
pub fn sign_request(auth_key: JsValue, device_id: JsValue, relay_url: JsValue, request: JsValue) -> Answer {
    start_call();
    answer(ffi::sign_request_at(
        arg(&auth_key, "authKey")?,
        arg(&device_id, "deviceId")?,
        arg(&relay_url, "relayUrl")?,
        arg(&request, "request")?,
        now_unix_ms()?,
    ))
}

#[wasm_bindgen(js_name = signRequestAt)]
pub fn sign_request_at(
    auth_key: JsValue,
    device_id: JsValue,
    relay_url: JsValue,
    request: JsValue,
    timestamp_unix_ms: JsValue,
) -> Answer {
    start_call();
    answer(ffi::sign_request_at(
        arg(&auth_key, "authKey")?,
        arg(&device_id, "deviceId")?,
        arg(&relay_url, "relayUrl")?,
        arg(&request, "request")?,
        arg(&timestamp_unix_ms, "timestampUnixMs")?,
    ))
}

#[wasm_bindgen(js_name = requestSigningInput)]
pub fn request_signing_input(
    device_id: JsValue,
    relay_url: JsValue,
    request: JsValue,
    timestamp_unix_ms: JsValue,
) -> Answer {
    start_call();
    answer(ffi::request_signing_input(
        arg(&device_id, "deviceId")?,
        arg(&relay_url, "relayUrl")?,
        arg(&request, "request")?,
        arg(&timestamp_unix_ms, "timestampUnixMs")?,
    ))
}

#[wasm_bindgen(js_name = finishRequest)]
pub fn finish_request(
    auth_public_key: JsValue,
    relay_url: JsValue,
    request: JsValue,
    timestamp_unix_ms: JsValue,
    signature: JsValue,
) -> Answer {
    start_call();
    answer(ffi::finish_request(
        arg(&auth_public_key, "authPublicKey")?,
        arg(&relay_url, "relayUrl")?,
        arg(&request, "request")?,
        arg(&timestamp_unix_ms, "timestampUnixMs")?,
        arg(&signature, "signature")?,
    ))
}

#[wasm_bindgen(js_name = eventsRequest)]
pub fn events_request(device_id: JsValue, after_seq: JsValue) -> Answer {
    start_call();
    answer(ffi::events_request(arg(&device_id, "deviceId")?, arg(&after_seq, "afterSeq")?))
}

#[wasm_bindgen(js_name = eventRequest)]
pub fn event_request(device_id: JsValue, event_id: JsValue) -> Answer {
    start_call();
    answer(ffi::event_request(arg(&device_id, "deviceId")?, arg(&event_id, "eventId")?))
}

#[wasm_bindgen(js_name = parseEventResponse)]
pub fn parse_event_response(body: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_event_response(arg(&body, "body")?))
}

#[wasm_bindgen(js_name = parsePushBody)]
pub fn parse_push_body(body: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_push_body(arg(&body, "body")?))
}

#[wasm_bindgen(js_name = webPushKeyRequest)]
pub fn web_push_key_request(relay_url: JsValue) -> Answer {
    start_call();
    answer(ffi::web_push_key_request(arg(&relay_url, "relayUrl")?))
}

#[wasm_bindgen(js_name = parseWebPushKey)]
pub fn parse_web_push_key(body: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_web_push_key(arg(&body, "body")?))
}

#[wasm_bindgen(js_name = pushTokenRequest)]
pub fn push_token_request(device_id: JsValue, push: JsValue) -> Answer {
    start_call();
    answer(ffi::push_token_request(arg(&device_id, "deviceId")?, arg(&push, "push")?))
}

#[wasm_bindgen(js_name = parseEventsResponse)]
pub fn parse_events_response(body: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_events_response(arg(&body, "body")?))
}

#[wasm_bindgen(js_name = parseErrorResponse)]
pub fn parse_error_response(status: JsValue, body: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_error_response(arg(&status, "status")?, arg(&body, "body")?))
}

#[wasm_bindgen(js_name = decodeBase64url)]
pub fn decode_base64url(text: JsValue) -> Answer {
    start_call();
    answer(ffi::decode_base64url(arg(&text, "text")?))
}

#[wasm_bindgen(js_name = openEnvelope)]
pub fn open_envelope(state: JsValue, envelope: JsValue) -> Answer {
    start_call();
    answer(ffi::open_envelope(arg(&state, "state")?, arg(&envelope, "envelope")?))
}

#[wasm_bindgen(js_name = eventSummary)]
pub fn event_summary(event_json: JsValue) -> Answer {
    start_call();
    answer(ffi::event_summary(arg(&event_json, "eventJson")?))
}

#[wasm_bindgen(js_name = prepareDecision)]
pub fn prepare_decision(state: JsValue, event_json: JsValue, kind: JsValue, options: JsValue) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::prepare_decision_at(
        arg(&state, "state")?,
        arg(&event_json, "eventJson")?,
        arg(&kind, "kind")?,
        arg(&options, "options")?,
        now_unix_ms()?,
    ))
}

#[wasm_bindgen(js_name = cardKey)]
pub fn card_key(state: JsValue) -> Answer {
    start_call();
    answer(ffi::card_key(arg(&state, "state")?))
}

#[wasm_bindgen(js_name = cardKeyToStore)]
pub fn card_key_to_store(state: JsValue, stored: JsValue) -> Answer {
    start_call();
    answer(ffi::card_key_to_store(arg(&state, "state")?, arg(&stored, "stored")?))
}

#[wasm_bindgen(js_name = openCard)]
pub fn open_card(state: JsValue, sealed: JsValue) -> Answer {
    start_call();
    answer(ffi::open_card(arg(&state, "state")?, arg(&sealed, "sealed")?))
}

#[wasm_bindgen(js_name = openCardState)]
pub fn open_card_state(card_key: JsValue, sealed: JsValue) -> Answer {
    start_call();
    answer(ffi::open_card_state(arg(&card_key, "cardKey")?, arg(&sealed, "sealed")?))
}

#[wasm_bindgen(js_name = cardNews)]
pub fn card_news(said_at_unix_ms: JsValue, kept_said_at_unix_ms: JsValue, now_unix_ms: JsValue) -> Answer {
    start_call();
    let kept = arg(&kept_said_at_unix_ms, "keptSaidAtUnixMs")?;
    Ok(ffi::card_news(arg(&said_at_unix_ms, "saidAtUnixMs")?, kept, arg(&now_unix_ms, "nowUnixMs")?).to_js())
}

#[wasm_bindgen(js_name = parseCardPush)]
pub fn parse_card_push(body: JsValue) -> Answer {
    start_call();
    answer(ffi::parse_card_push(arg(&body, "body")?))
}

#[wasm_bindgen(js_name = prepareCardDecision)]
pub fn prepare_card_decision(
    state: JsValue,
    sealed: JsValue,
    event_id: JsValue,
    action_sha256: JsValue,
    kind: JsValue,
    user_presence: JsValue,
) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::prepare_card_decision_at(
        arg(&state, "state")?,
        arg(&sealed, "sealed")?,
        arg(&event_id, "eventId")?,
        arg(&action_sha256, "actionSha256")?,
        arg(&kind, "kind")?,
        arg(&user_presence, "userPresence")?,
        now_unix_ms()?,
    ))
}

#[wasm_bindgen(js_name = maxGrantTtlSeconds)]
pub fn max_grant_ttl_seconds() -> Answer {
    Ok(ffi::max_grant_ttl_seconds().to_js())
}

#[wasm_bindgen(js_name = commentLimits)]
pub fn comment_limits() -> Answer {
    Ok(ffi::comment_limits().to_js())
}

#[wasm_bindgen(js_name = finishDecision)]
pub fn finish_decision(state: JsValue, prepared: JsValue, signature: JsValue, encoding: JsValue) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::finish_decision_at(
        arg(&state, "state")?,
        arg(&prepared, "prepared")?,
        arg(&signature, "signature")?,
        arg(&encoding, "encoding")?,
        now_unix_ms()?,
    ))
}

#[wasm_bindgen(js_name = prepareStop)]
pub fn prepare_stop(state: JsValue, session: JsValue, user_presence: JsValue) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::prepare_stop_at(
        arg(&state, "state")?,
        arg(&session, "session")?,
        arg(&user_presence, "userPresence")?,
        now_unix_ms()?,
    ))
}

#[wasm_bindgen(js_name = finishCommand)]
pub fn finish_command(state: JsValue, prepared: JsValue, signature: JsValue, encoding: JsValue) -> Answer {
    start_call();
    random_source()?;
    answer(ffi::finish_command_at(
        arg(&state, "state")?,
        arg(&prepared, "prepared")?,
        arg(&signature, "signature")?,
        arg(&encoding, "encoding")?,
        now_unix_ms()?,
    ))
}

#[wasm_bindgen(js_name = openBlob)]
pub fn open_blob(event_json: JsValue, ciphertext: JsValue) -> Answer {
    start_call();
    answer(ffi::open_blob(arg(&event_json, "eventJson")?, arg(&ciphertext, "ciphertext")?))
}

#[wasm_bindgen(js_name = sessionInfo)]
pub fn session_info(state: JsValue) -> Answer {
    start_call();
    answer(ffi::session_info(arg(&state, "state")?))
}

#[wasm_bindgen(js_name = checkSessionBroken)]
pub fn check_session_broken(state: JsValue, notice: JsValue) -> Answer {
    start_call();
    answer(ffi::check_session_broken(arg(&state, "state")?, arg(&notice, "notice")?))
}

#[wasm_bindgen(js_name = sessionBrokenRequest)]
pub fn session_broken_request(
    state: JsValue,
    auth_key: JsValue,
    envelope: JsValue,
    last_notice_unix_ms: JsValue,
    now_unix_ms: JsValue,
) -> Answer {
    start_call();
    answer(ffi::session_broken_request(
        arg(&state, "state")?,
        arg(&auth_key, "authKey")?,
        arg(&envelope, "envelope")?,
        arg(&last_notice_unix_ms, "lastNoticeUnixMs")?,
        arg(&now_unix_ms, "nowUnixMs")?,
    ))
}

#[wasm_bindgen(js_name = prepareSessionBroken)]
pub fn prepare_session_broken(
    state: JsValue,
    envelope: JsValue,
    last_notice_unix_ms: JsValue,
    now_unix_ms: JsValue,
) -> Answer {
    start_call();
    answer(ffi::prepare_session_broken(
        arg(&state, "state")?,
        arg(&envelope, "envelope")?,
        arg(&last_notice_unix_ms, "lastNoticeUnixMs")?,
        arg(&now_unix_ms, "nowUnixMs")?,
    ))
}

#[wasm_bindgen(js_name = finishSessionBroken)]
pub fn finish_session_broken(
    state: JsValue,
    auth_public_key: JsValue,
    envelope: JsValue,
    now_unix_ms: JsValue,
    signature: JsValue,
) -> Answer {
    start_call();
    answer(ffi::finish_session_broken(
        arg(&state, "state")?,
        arg(&auth_public_key, "authPublicKey")?,
        arg(&envelope, "envelope")?,
        arg(&now_unix_ms, "nowUnixMs")?,
        arg(&signature, "signature")?,
    ))
}

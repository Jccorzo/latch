//! Signed HTTPS requests to the relay.

use std::time::Duration;

use latch_crypto::keys::SigningIdentity;
use latch_proto::encoding::b64_encode;
use latch_proto::ids::unix_ms;
use latch_proto::phone::{request_signing_input, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP};
use ureq::http::{Request, Response, Uri};
use ureq::Body;

use crate::{Error, Result};

/// Largest JSON response read from the relay.
const MAX_JSON: u64 = 16 * 1024 * 1024;

/// How a request proves which device sent it.
pub(crate) struct Signer<'a> {
    pub device_id: &'a str,
    pub key: &'a SigningIdentity,
}

pub(crate) struct RelayClient {
    agent: ureq::Agent,
    base: String,
}

impl RelayClient {
    pub fn new(base: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // A signature covers one path, so it would not be valid elsewhere.
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("latch-testphone/", env!("CARGO_PKG_VERSION")))
            .build();
        RelayClient { agent: config.into(), base: base.trim_end_matches('/').to_owned() }
    }

    /// Sends a GET request. The response body may be at most `limit` bytes.
    pub fn get(&self, path: &str, signer: &Signer<'_>, limit: u64) -> Result<Vec<u8>> {
        let request = self.request("GET", path, b"", Some(signer))?;
        let request = request.body(()).map_err(|e| Error::Network(e.to_string()))?;
        read(self.agent.run(request), limit)
    }

    pub fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str, signer: &Signer<'_>) -> Result<T> {
        let body = self.get(path, signer, MAX_JSON)?;
        serde_json::from_slice(&body).map_err(|e| Error::BadResponse(e.to_string()))
    }

    /// Sends a JSON body. Whatever a successful response holds is ignored.
    pub fn post_json(&self, path: &str, value: &impl serde::Serialize, signer: Option<&Signer<'_>>) -> Result<()> {
        self.send_json("POST", path, value, signer)
    }

    /// As [`RelayClient::post_json`], for what replaces something.
    pub fn put_json(&self, path: &str, value: &impl serde::Serialize, signer: &Signer<'_>) -> Result<()> {
        self.send_json("PUT", path, value, Some(signer))
    }

    fn send_json(
        &self,
        method: &str,
        path: &str,
        value: &impl serde::Serialize,
        signer: Option<&Signer<'_>>,
    ) -> Result<()> {
        let body = serde_json::to_vec(value).map_err(|e| Error::BadResponse(e.to_string()))?;
        let request = self.request(method, path, &body, signer)?.header("content-type", "application/json");
        let request = request.body(body).map_err(|e| Error::Network(e.to_string()))?;
        read(self.agent.run(request), MAX_JSON).map(drop)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        signer: Option<&Signer<'_>>,
    ) -> Result<ureq::http::request::Builder> {
        let uri: Uri =
            format!("{}{path}", self.base).parse().map_err(|e| Error::Network(format!("bad relay URL: {e}")))?;
        // Sign what goes on the wire, including any path in the relay's URL.
        let path_and_query = uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_default();
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("user-agent", concat!("latch-testphone/", env!("CARGO_PKG_VERSION")));
        if let Some(signer) = signer {
            let timestamp = unix_ms();
            let input = request_signing_input(method, &path_and_query, timestamp, signer.device_id, body);
            request = request
                .header(HEADER_DEVICE, signer.device_id)
                .header(HEADER_TIMESTAMP, timestamp.to_string())
                .header(HEADER_SIGNATURE, b64_encode(&signer.key.sign(&input)));
        }
        Ok(request)
    }
}

fn read(response: std::result::Result<Response<Body>, ureq::Error>, limit: u64) -> Result<Vec<u8>> {
    let mut response = response.map_err(|e| Error::Network(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.body_mut().with_config().limit(4096).lossy_utf8(true).read_to_string().unwrap_or_default();
        return Err(Error::Relay { status: status.as_u16(), body: body.trim().to_owned() });
    }
    response.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| match e {
        ureq::Error::BodyExceedsLimit(n) => Error::BadResponse(format!("body is larger than {n} bytes")),
        e => Error::Network(e.to_string()),
    })
}

/// Checks that an identifier is safe as one segment of a URL path.
/// Identifiers come from the pairing link and from events, so one that could
/// point the request somewhere else is refused. The rule is the shared one,
/// `latch_proto::ids::is_valid_id`.
pub(crate) fn path_segment(id: &str) -> Result<&str> {
    if latch_proto::ids::is_valid_id(id) {
        Ok(id)
    } else {
        Err(Error::BadId(id.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segments_cannot_leave_their_place() {
        assert_eq!(path_segment("evt_01JFD8K9W2").unwrap(), "evt_01JFD8K9W2");
        assert_eq!(path_segment("a.b-c_d").unwrap(), "a.b-c_d");
        let too_long = "x".repeat(65);
        for bad in ["", ".", "..", "a/b", "a?b", "a#b", "a%2fb", "a b", &too_long] {
            assert!(matches!(path_segment(bad), Err(Error::BadId(_))), "{bad:?} was accepted");
        }
    }
}

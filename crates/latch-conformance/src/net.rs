//! Plain network plumbing: URLs, TCP and TLS connections, one-shot HTTP
//! requests and the WebSocket.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use latch_proto::relay::{RelayFrame, WorkstationFrame};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::USER_AGENT;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// Largest HTTP response body the suite reads.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// A connection that is either plain TCP or TLS over TCP.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

type Stream = Box<dyn Io>;

/// An `http://` or `https://` URL split into the parts the suite needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// True for `https`.
    pub tls: bool,
    /// Host name or address, lower-cased, without brackets or port.
    pub host: String,
    /// The port, or the scheme's default when the URL names none.
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path_and_query: String,
}

impl Url {
    /// Parses an absolute `http://` or `https://` URL.
    pub fn parse(text: &str) -> Result<Url, String> {
        let (tls, rest) = if let Some(rest) = text.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = text.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(format!("{text:?} is not an http:// or https:// URL"));
        };
        let rest = rest.split('#').next().unwrap_or(rest);
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split);
        if authority.is_empty() || authority.contains('@') {
            return Err(format!("{text:?} has no usable host"));
        }
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            // An IPv6 literal: [::1] or [::1]:8787.
            let (host, after) = bracketed.split_once(']').ok_or_else(|| format!("{text:?} has a bad host"))?;
            let port = match after.strip_prefix(':') {
                Some(port) => port.parse().map_err(|_| format!("{text:?} has a bad port"))?,
                None if after.is_empty() => default_port,
                None => return Err(format!("{text:?} has a bad host")),
            };
            (host, port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            (host, port.parse().map_err(|_| format!("{text:?} has a bad port"))?)
        } else {
            (authority, default_port)
        };
        if host.is_empty() {
            return Err(format!("{text:?} has no usable host"));
        }
        let path_and_query = match tail {
            "" => "/".to_owned(),
            tail if tail.starts_with('?') => format!("/{tail}"),
            tail => tail.to_owned(),
        };
        Ok(Url { tls, host: host.to_ascii_lowercase(), port, path_and_query })
    }

    /// Host and port as an HTTP client sends them in `Host`: the port is
    /// left out when it is the default for the scheme.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        let default_port = if self.tls { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Scheme, host and port, with no trailing slash.
    pub fn origin(&self) -> String {
        format!("{}://{}", if self.tls { "https" } else { "http" }, self.authority())
    }

    /// The same host with another path and query.
    pub fn with_path(&self, path_and_query: &str) -> Url {
        Url { path_and_query: path_and_query.to_owned(), ..self.clone() }
    }
}

/// An HTTP response, read to its end.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: hyper::HeaderMap,
    /// The whole body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// True for a 2xx status.
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// True for a 4xx status: the relay refused the request.
    pub fn refused(&self) -> bool {
        (400..500).contains(&self.status)
    }

    /// The time in `Date`, in Unix milliseconds, as a page of another origin
    /// reads it: only when `Access-Control-Expose-Headers` names it.
    pub fn date_unix_ms(&self) -> Result<u64, String> {
        let text = |name| self.headers.get(name).and_then(|value| value.to_str().ok());
        let date = text(hyper::header::DATE).ok_or("the answer has no Date")?;
        let time = httpdate::parse_http_date(date).map_err(|_| format!("Date is not an HTTP date: {date:?}"))?;
        let exposed = self
            .headers
            .get_all(hyper::header::ACCESS_CONTROL_EXPOSE_HEADERS)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|name| name.trim() == "*" || name.trim().eq_ignore_ascii_case("date"));
        if !exposed {
            return Err("Access-Control-Expose-Headers does not name Date, so a web app cannot read it".to_owned());
        }
        let since_1970 = time.duration_since(std::time::UNIX_EPOCH).map_err(|_| "Date is before 1970".to_owned())?;
        Ok(since_1970.as_millis() as u64)
    }

    /// Status and the start of the body, for failure messages.
    pub fn describe(&self) -> String {
        let text = String::from_utf8_lossy(&self.body);
        let short: String = text.chars().take(200).collect();
        format!("status {} body {short:?}", self.status)
    }
}

/// What one read from the WebSocket gave.
#[derive(Debug)]
pub enum Received {
    /// One frame from the relay.
    Frame(RelayFrame),
    /// The relay closed the connection.
    Closed,
}

/// How to reach relays: timeouts and TLS settings.
#[derive(Clone)]
pub struct Net {
    /// Longest wait for any single connect, request or frame.
    pub timeout: Duration,
    #[cfg(feature = "tls")]
    tls: std::sync::Arc<tokio_rustls::rustls::ClientConfig>,
}

impl Net {
    /// `extra_roots_pem` is PEM text holding further certificate authorities
    /// to trust, for relays whose certificate does not chain to a public one.
    pub fn new(timeout: Duration, extra_roots_pem: Option<&[u8]>) -> Result<Net, String> {
        #[cfg(feature = "tls")]
        {
            use tokio_rustls::rustls;
            use tokio_rustls::rustls::pki_types::pem::PemObject;
            use tokio_rustls::rustls::pki_types::CertificateDer;

            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(pem) = extra_roots_pem {
                let mut added = 0;
                for cert in CertificateDer::pem_slice_iter(pem) {
                    let cert = cert.map_err(|e| format!("cannot read the extra certificates: {e}"))?;
                    roots.add(cert).map_err(|e| format!("cannot use an extra certificate: {e}"))?;
                    added += 1;
                }
                if added == 0 {
                    return Err("the extra certificate file holds no certificate".to_owned());
                }
            }
            let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("cannot set up TLS: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Net { timeout, tls: std::sync::Arc::new(config) })
        }
        #[cfg(not(feature = "tls"))]
        {
            if extra_roots_pem.is_some() {
                return Err("this build has no TLS support (the `tls` feature is off)".to_owned());
            }
            Ok(Net { timeout })
        }
    }

    async fn connect(&self, url: &Url) -> Result<Stream, String> {
        let tcp = tokio::time::timeout(self.timeout, connect_tcp(&url.host, url.port))
            .await
            .map_err(|_| format!("timed out connecting to {}", url.authority()))?
            .map_err(|e| format!("cannot connect to {}: {e}", url.authority()))?;
        let _ = tcp.set_nodelay(true);
        if !url.tls {
            return Ok(Box::new(tcp));
        }
        #[cfg(feature = "tls")]
        {
            use tokio_rustls::rustls::pki_types::ServerName;
            let name =
                ServerName::try_from(url.host.clone()).map_err(|_| format!("{:?} is not a TLS name", url.host))?;
            let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
            let stream = tokio::time::timeout(self.timeout, connector.connect(name, tcp))
                .await
                .map_err(|_| format!("timed out in the TLS handshake with {}", url.authority()))?
                .map_err(|e| format!("TLS handshake with {} failed: {e}", url.authority()))?;
            Ok(Box::new(stream))
        }
        #[cfg(not(feature = "tls"))]
        {
            Err("this build has no TLS support (the `tls` feature is off); use an http:// relay".to_owned())
        }
    }

    /// Sends one HTTP/1.1 request on a new connection and reads the whole
    /// response. `Host` and `Content-Length` are set here.
    pub async fn request(
        &self,
        method: &str,
        url: &Url,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Result<HttpResponse, String> {
        let what = format!("{method} {}", url.path_and_query);
        tokio::time::timeout(self.timeout, self.request_inner(method, url, headers, body))
            .await
            .map_err(|_| format!("{what}: no response in {:?}", self.timeout))?
            .map_err(|e| format!("{what}: {e}"))
    }

    async fn request_inner(
        &self,
        method: &str,
        url: &Url,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Result<HttpResponse, String> {
        let stream = self.connect(url).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|e| format!("HTTP handshake failed: {e}"))?;
        let driver = tokio::spawn(connection);
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(url.path_and_query.as_str())
            .header(hyper::header::HOST, url.authority())
            .header(hyper::header::USER_AGENT, concat!("latch-conformance/", env!("CARGO_PKG_VERSION")))
            .header(hyper::header::CONNECTION, "close");
        if !body.is_empty() {
            request = request.header(hyper::header::CONTENT_TYPE, "application/octet-stream");
        }
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request.body(Full::new(Bytes::from(body))).map_err(|e| format!("bad request: {e}"))?;
        let result = async {
            let response = sender.send_request(request).await.map_err(|e| format!("connection failed: {e}"))?;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let body = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|e| format!("cannot read the response body: {e}"))?
                .to_bytes()
                .to_vec();
            Ok(HttpResponse { status, headers, body })
        }
        .await;
        driver.abort();
        result
    }

    /// Opens the workstation WebSocket at
    /// `<relay>/v1/ws?workstation_id=<id>`.
    pub async fn websocket(&self, relay: &Url, workstation_id: &str) -> Result<Socket, String> {
        let path = latch_proto::relay::websocket_path(workstation_id).map_err(|e| e.to_string())?;
        match self.websocket_at(relay, &path).await? {
            Ok(socket) => Ok(socket),
            Err(status) => Err(format!("the relay answered the WebSocket request with status {status}")),
        }
    }

    /// Asks for a WebSocket at any path and query. The inner `Err` is the
    /// HTTP status of a relay that answered the request and opened no
    /// WebSocket.
    pub async fn websocket_at(&self, relay: &Url, path_and_query: &str) -> Result<Result<Socket, u16>, String> {
        let url = relay.with_path(path_and_query);
        let stream = self.connect(&url).await?;
        // The Host header tungstenite sends is the authority of this URI.
        let uri = format!("{}://{}{}", if url.tls { "wss" } else { "ws" }, url.authority(), url.path_and_query);
        // Generous read limits: the suite must be able to read whatever a
        // relay answers.
        let config = WebSocketConfig::default();
        // Some hosts challenge a client that names no user agent.
        let mut request = uri.into_client_request().map_err(|e| format!("the relay address cannot be used: {e}"))?;
        request
            .headers_mut()
            .insert(USER_AGENT, HeaderValue::from_static(concat!("latch-conformance/", env!("CARGO_PKG_VERSION"))));
        let handshake = tokio_tungstenite::client_async_with_config(request, stream, Some(config));
        let opened = tokio::time::timeout(self.timeout, handshake)
            .await
            .map_err(|_| "timed out in the WebSocket handshake".to_owned())?;
        match opened {
            Ok((stream, _response)) => Ok(Ok(Socket { stream, timeout: self.timeout, close_code: None })),
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => Ok(Err(response.status().as_u16())),
            Err(e) => Err(format!("WebSocket handshake failed: {e}")),
        }
    }
}

/// A raw workstation WebSocket: frames in, frames out, nothing else.
pub struct Socket {
    stream: WebSocketStream<Stream>,
    timeout: Duration,
    /// The close code of the relay's close message, once one was read.
    close_code: Option<u16>,
}

impl Socket {
    /// Sends one frame.
    pub async fn send(&mut self, frame: &WorkstationFrame) -> Result<(), String> {
        self.send_text(serde_json::to_string(frame).expect("frames serialise")).await
    }

    /// Sends arbitrary text as one WebSocket message.
    pub async fn send_text(&mut self, text: String) -> Result<(), String> {
        tokio::time::timeout(self.timeout, self.stream.send(Message::Text(text.into())))
            .await
            .map_err(|_| "timed out sending a frame".to_owned())?
            .map_err(|e| format!("cannot send a frame: {e}"))
    }

    /// Waits for the next frame, up to the usual timeout.
    pub async fn recv(&mut self) -> Result<Received, String> {
        self.recv_within(self.timeout).await
    }

    /// Waits for the next frame, up to `wait`.
    pub async fn recv_within(&mut self, wait: Duration) -> Result<Received, String> {
        loop {
            let message = tokio::time::timeout(wait, self.stream.next())
                .await
                .map_err(|_| format!("no frame from the relay in {wait:?}"))?;
            match message {
                Some(Ok(Message::Close(frame))) => {
                    self.close_code = frame.map(|frame| u16::from(frame.code));
                    return Ok(Received::Closed);
                }
                None => return Ok(Received::Closed),
                // A reset or a protocol error after the relay refused
                // something is, for the suite's purposes, a closed socket.
                Some(Err(_)) => return Ok(Received::Closed),
                Some(Ok(Message::Text(text))) => {
                    return serde_json::from_str::<RelayFrame>(text.as_str()).map(Received::Frame).map_err(|e| {
                        let short: String = text.as_str().chars().take(200).collect();
                        format!("the relay sent a frame that is not in latch_proto::relay ({e}): {short}")
                    });
                }
                Some(Ok(Message::Binary(_))) => return Err("the relay sent a binary message".to_owned()),
                Some(Ok(_)) => {}
            }
        }
    }

    /// The close code the relay closed with, when [`Socket::recv`] has read
    /// its close message and the message carried one.
    pub fn close_code(&self) -> Option<u16> {
        self.close_code
    }

    /// Closes the socket and waits briefly for the relay to notice.
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            let _ = self.stream.close(None).await;
            while let Some(Ok(_)) = self.stream.next().await {}
        })
        .await;
    }
}

/// Connects to the first address of `host` that answers, IPv4 addresses first.
///
/// A name such as `localhost` often resolves to `::1` and `127.0.0.1`. On
/// Windows a connection to a loopback address where nothing listens takes
/// about two seconds to fail, so trying `::1` first against a relay bound to
/// `127.0.0.1` makes every request slow enough to break the timed cases.
async fn connect_tcp(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    addresses.sort_by_key(|address| address.is_ipv6());
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "the name has no address");
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_split() {
        let url = Url::parse("http://127.0.0.1:8787").unwrap();
        assert_eq!(
            (url.tls, url.host.as_str(), url.port, url.path_and_query.as_str()),
            (false, "127.0.0.1", 8787, "/")
        );
        assert_eq!(url.authority(), "127.0.0.1:8787");
        assert_eq!(url.origin(), "http://127.0.0.1:8787");

        let url = Url::parse("https://Relay.Example/v1/blobs/blob_1?x=1#frag").unwrap();
        assert_eq!((url.tls, url.host.as_str(), url.port), (true, "relay.example", 443));
        assert_eq!(url.path_and_query, "/v1/blobs/blob_1?x=1");
        assert_eq!(url.authority(), "relay.example", "the default port is left out");

        let url = Url::parse("https://relay.example:443/").unwrap();
        assert_eq!(url.authority(), "relay.example");
        let url = Url::parse("http://relay.example:443").unwrap();
        assert_eq!(url.authority(), "relay.example:443");

        let url = Url::parse("http://[::1]:8787/x").unwrap();
        assert_eq!((url.host.as_str(), url.port), ("::1", 8787));
        assert_eq!(url.authority(), "[::1]:8787");
        assert_eq!(Url::parse("http://[::1]").unwrap().port, 80);

        assert_eq!(Url::parse("http://h?after=1").unwrap().path_and_query, "/?after=1");
        assert_eq!(url.with_path("/v1/ws").path_and_query, "/v1/ws");

        for bad in
            ["relay.example", "ftp://relay.example", "http://", "http://user@host", "http://host:port", "http://[::1"]
        {
            assert!(Url::parse(bad).is_err(), "{bad} should not parse");
        }
    }
}

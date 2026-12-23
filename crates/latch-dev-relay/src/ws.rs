//! The workstation's WebSocket.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use latch_proto::ids::unix_ms;
use latch_proto::relay::{ErrorCode, RelayFrame, WorkstationFrame, CLOSE_WORKSTATION_MISMATCH};
use latch_proto::PROTOCOL_VERSION;
use tokio::sync::mpsc;

use crate::rate::TokenBucket;
use crate::{auth, Shared};

/// Frames that may wait to be written to one socket. A workstation that
/// falls this far behind is treated as disconnected.
const OUTBOUND_FRAMES: usize = 256;
/// How long one write may take before the connection is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

async fn send(socket: &mut WebSocket, frame: &RelayFrame) -> bool {
    let text = serde_json::to_string(frame).expect("relay frames serialise");
    matches!(tokio::time::timeout(WRITE_TIMEOUT, socket.send(Message::Text(text.into()))).await, Ok(Ok(())))
}

async fn send_error(socket: &mut WebSocket, code: ErrorCode, message: &str) {
    send(socket, &RelayFrame::Error { code, message: message.to_owned(), reference: None }).await;
}

/// The answer to a frame over the rate limit. It names the frame:
/// `event.resolved` has no answer when all is well, so the workstation could
/// not know otherwise that this one was dropped.
fn dropped(frame: &WorkstationFrame) -> RelayFrame {
    RelayFrame::Error {
        code: ErrorCode::RateLimited,
        message: "too many frames; this one was dropped".into(),
        reference: frame.reference().map(str::to_owned),
    }
}

/// What the next message from the workstation turned out to be.
enum Incoming {
    Frame(WorkstationFrame),
    /// Text that is not a known frame.
    Unreadable,
    /// The message was over the size cap, or otherwise broke the transport.
    Broken,
    Closed,
}

async fn next(socket: &mut WebSocket) -> Incoming {
    loop {
        match socket.recv().await {
            None | Some(Ok(Message::Close(_))) => return Incoming::Closed,
            Some(Err(_)) => return Incoming::Broken,
            Some(Ok(Message::Text(text))) => {
                return match serde_json::from_str::<WorkstationFrame>(text.as_str()) {
                    Ok(frame) => Incoming::Frame(frame),
                    Err(_) => Incoming::Unreadable,
                };
            }
            Some(Ok(Message::Binary(_))) => return Incoming::Unreadable,
            // WebSocket-level pings are answered by the library.
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
        }
    }
}

/// Runs one workstation connection from `challenge` to close.
///
/// `named` is the workstation the WebSocket address named; `hello` must
/// name the same one. `host` is the relay host the client connected to; the
/// hello signature must cover it. `upload_base` is the URL prefix for blob
/// uploads.
pub(crate) async fn serve(
    mut socket: WebSocket,
    shared: Arc<Shared>,
    named: String,
    host: String,
    upload_base: String,
) {
    let mut shutdown = shared.shutdown.subscribe();
    let close_code = tokio::select! {
        // `wait_for` looks at the current value first, so a relay that was
        // told to stop before this task started is noticed too.
        _ = shutdown.wait_for(|stop| *stop) => None,
        code = session(&mut socket, &shared, &named, &host, &upload_base) => code,
    };
    // Say goodbye properly where the peer is still listening.
    let close = close_code.map(|code| CloseFrame { code, reason: "workstation_id mismatch".into() });
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.send(Message::Close(close))).await;
}

/// Unregisters a connection when its session ends, however it ends.
struct Registered<'a> {
    shared: &'a Shared,
    workstation_id: String,
    connection_id: u64,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        self.shared.state().disconnect(&self.workstation_id, self.connection_id);
    }
}

/// Runs the connection. Returns the close code to end it with, when the
/// protocol names one.
async fn session(socket: &mut WebSocket, shared: &Shared, named: &str, host: &str, upload_base: &str) -> Option<u16> {
    login_and_serve(socket, shared, named, host, upload_base).await.err()
}

/// The body of [`session`]. `Err` carries a close code of the protocol.
async fn login_and_serve(
    socket: &mut WebSocket,
    shared: &Shared,
    named: &str,
    host: &str,
    upload_base: &str,
) -> Result<(), u16> {
    let mut nonce = [0u8; 32];
    if getrandom::fill(&mut nonce).is_err() {
        send_error(socket, ErrorCode::Internal, "no random source").await;
        return Ok(());
    }
    let challenge = RelayFrame::Challenge { nonce: nonce.to_vec(), protocol_versions: vec![PROTOCOL_VERSION] };
    if !send(socket, &challenge).await {
        return Ok(());
    }

    let first = match tokio::time::timeout(shared.hello_timeout, next(socket)).await {
        Ok(incoming) => incoming,
        Err(_) => {
            send_error(socket, ErrorCode::Unauthorized, "no hello arrived in time").await;
            return Ok(());
        }
    };
    let (workstation_id, identity_key, signature) = match first {
        Incoming::Frame(WorkstationFrame::Hello {
            protocol_version, workstation_id, identity_key, signature, ..
        }) => {
            if protocol_version != PROTOCOL_VERSION {
                let message = format!("this relay speaks protocol version {PROTOCOL_VERSION} only");
                send_error(socket, ErrorCode::UnsupportedVersion, &message).await;
                return Ok(());
            }
            (workstation_id, identity_key, signature)
        }
        Incoming::Frame(_) => {
            send_error(socket, ErrorCode::Unauthorized, "the first frame must be hello").await;
            return Ok(());
        }
        Incoming::Unreadable => {
            send_error(socket, ErrorCode::BadRequest, "the first frame must be hello").await;
            return Ok(());
        }
        Incoming::Broken => {
            send_error(socket, ErrorCode::TooLarge, "the message is too large or malformed").await;
            return Ok(());
        }
        Incoming::Closed => return Ok(()),
    };
    // The address and the hello must name one workstation. This comes
    // before the signature: until here the name in the address was a claim
    // and nothing was done with it, and a hello for another workstation is
    // refused whether or not its signature is good.
    if workstation_id != named {
        shared.log.line(format!("hello refused: it names {workstation_id:?}, the address named {named:?}"));
        send_error(socket, ErrorCode::BadRequest, "hello names another workstation than the WebSocket address").await;
        return Err(CLOSE_WORKSTATION_MISMATCH);
    }
    if let Err(refusal) = auth::check_hello(&nonce, host, &workstation_id, &identity_key, &signature) {
        shared.log.line(format!("hello refused: signature does not verify (host {host:?})"));
        send_error(socket, refusal.code, &refusal.message).await;
        return Ok(());
    }

    let (tx, mut rx) = mpsc::channel::<RelayFrame>(OUTBOUND_FRAMES);
    let registered = shared.state().hello(unix_ms(), &workstation_id, &identity_key, tx);
    let (connection_id, first_frames) = match registered {
        Ok(ok) => ok,
        Err(refusal) => {
            shared.log.line(format!("hello refused: {}", refusal.message));
            send_error(socket, refusal.code, &refusal.message).await;
            return Ok(());
        }
    };

    let _registered = Registered { shared, workstation_id: workstation_id.clone(), connection_id };

    let mut alive = true;
    for frame in &first_frames {
        if !send(socket, frame).await {
            alive = false;
            break;
        }
    }

    let limits = &shared.limits;
    let mut bucket = TokenBucket::new(limits.rate_per_second, limits.rate_burst, Instant::now());
    while alive {
        tokio::select! {
            // In order: frames already waiting for the workstation go out
            // before its next frame is read.
            biased;
            outbound = rx.recv() => match outbound {
                Some(frame) => alive = send(socket, &frame).await,
                // The sender was dropped: a newer connection took over.
                None => break,
            },
            incoming = next(socket) => match incoming {
                Incoming::Closed => break,
                Incoming::Broken => {
                    send_error(socket, ErrorCode::TooLarge, "the message is too large or malformed").await;
                    break;
                }
                Incoming::Unreadable => {
                    send_error(socket, ErrorCode::BadRequest, "not a known frame").await;
                }
                Incoming::Frame(frame) => {
                    if !bucket.take(Instant::now()) {
                        alive = send(socket, &dropped(&frame)).await;
                        continue;
                    }
                    let replies = shared.state().handle_frame(unix_ms(), &workstation_id, frame, upload_base);
                    for reply in &replies {
                        if !send(socket, reply).await {
                            alive = false;
                            break;
                        }
                    }
                }
            },
        }
    }
    Ok(())
}

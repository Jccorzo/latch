//! One connection to the daemon, without an async runtime.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::place::{connect_failed, io_failed};
use crate::types::{Embedder, Unavailable};
use crate::wire::{self, Greeting};

pub(crate) struct Conn {
    stream: UnixStream,
    /// Bytes read and not used yet.
    buffer: Vec<u8>,
    next_id: u64,
    pub(crate) daemon_version: String,
}

fn left(deadline: Instant) -> Result<Duration, Unavailable> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Unavailable::NotResponding)
    } else {
        Ok(left)
    }
}

impl Conn {
    /// Connects and agrees on a version. `opened` is given the stream before
    /// anything is sent, and can stop everything by returning false.
    pub(crate) fn open(
        home: &Path,
        socket: &Path,
        embedder: &Embedder,
        deadline: Instant,
        opened: impl FnOnce(&UnixStream) -> Result<(), Unavailable>,
    ) -> Result<Conn, Unavailable> {
        let stream = UnixStream::connect(socket).map_err(|e| connect_failed(home, &e))?;
        opened(&stream)?;
        let mut conn = Conn { stream, buffer: Vec::new(), next_id: 1, daemon_version: String::new() };
        let mut why = String::new();
        for version in wire::VERSIONS {
            let answer = conn.call(|id| wire::hello(id, embedder, *version), deadline)?;
            match wire::read_greeting(&answer)? {
                Greeting::Welcome(daemon_version) => {
                    conn.daemon_version = daemon_version;
                    return Ok(conn);
                }
                Greeting::OtherVersion(message) => why = message,
            }
        }
        Err(Unavailable::Incompatible(why))
    }

    /// Sends one request and waits for its answer.
    pub(crate) fn call(&mut self, line: impl FnOnce(u64) -> Vec<u8>, deadline: Instant) -> Result<Value, Unavailable> {
        let id = self.next_id;
        self.next_id += 1;
        // Setting a timeout fails on macOS once the daemon has closed its
        // end. The write or read that follows reports that properly.
        let _ = self.stream.set_write_timeout(Some(left(deadline)?));
        self.stream.write_all(&line(id)).map_err(|e| io_failed(&e))?;
        loop {
            let line = self.read_line(deadline)?;
            if let Some(answer) = wire::answer_to(id, &line)? {
                return Ok(answer);
            }
        }
    }

    fn read_line(&mut self, deadline: Instant) -> Result<Vec<u8>, Unavailable> {
        let mut searched = 0;
        loop {
            if let Some(at) = self.buffer[searched..].iter().position(|b| *b == b'\n') {
                let rest = self.buffer.split_off(searched + at + 1);
                return Ok(std::mem::replace(&mut self.buffer, rest));
            }
            searched = self.buffer.len();
            if searched > wire::MAX_LINE {
                return Err(Unavailable::Failed("the daemon's answer is too long".into()));
            }
            let _ = self.stream.set_read_timeout(Some(left(deadline)?));
            let mut chunk = [0u8; 8192];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(io_failed(&std::io::ErrorKind::UnexpectedEof.into())),
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_failed(&e)),
            }
        }
    }
}

//! Lines of bytes, read and written with bounded memory.
//!
//! All three bridges read with this: a line is kept in memory only up to a
//! limit the bridge names, and a longer one is copied through in pieces.

use std::io::{BufRead, Write};
use std::sync::{Mutex, MutexGuard};

/// A writer shared between threads. `None` once it has been closed.
pub(crate) type Writer = Mutex<Option<Box<dyn Write + Send>>>;

/// Wraps a writer for sharing.
pub(crate) fn writer(inner: impl Write + Send + 'static) -> Writer {
    Mutex::new(Some(Box::new(inner)))
}

/// Locks a mutex, also after a thread panicked while holding it. The data
/// behind the locks of a bridge stays usable: at worst one answer is lost.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One step of reading.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    /// A whole line, with its line break when it had one.
    Line,
    /// The start of a line longer than the limit. The rest is unread.
    TooLong,
    /// The stream ended.
    End,
}

/// Reads one line into `line`, or the first `limit` bytes of a longer one.
pub(crate) fn read_frame<R: BufRead>(reader: &mut R, limit: usize, line: &mut Vec<u8>) -> std::io::Result<Frame> {
    line.clear();
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(if line.is_empty() { Frame::End } else { Frame::Line });
        }
        match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                line.extend_from_slice(&available[..=index]);
                reader.consume(index + 1);
                return Ok(if line.len() > limit + 1 { Frame::TooLong } else { Frame::Line });
            }
            None => {
                let count = available.len();
                line.extend_from_slice(available);
                reader.consume(count);
                if line.len() > limit {
                    return Ok(Frame::TooLong);
                }
            }
        }
    }
}

/// Writes the start of a long line and copies the rest of it, up to and
/// including its line break, without keeping it in memory.
pub(crate) fn copy_long_line<R: BufRead>(reader: &mut R, start: &[u8], writer: &mut dyn Write) -> std::io::Result<()> {
    writer.write_all(start)?;
    skip_or_copy(reader, start, Some(writer))?;
    writer.flush()
}

/// Reads the rest of a long line and throws it away.
pub(crate) fn discard_long_line<R: BufRead>(reader: &mut R, start: &[u8]) -> std::io::Result<()> {
    skip_or_copy(reader, start, None)
}

/// Reads the rest of a long line and throws it away, after showing each
/// piece to `skimmer`, which has already been fed `start`.
pub(crate) fn skim_long_line<R: BufRead>(
    reader: &mut R,
    start: &[u8],
    skimmer: &mut crate::skim::Skimmer,
) -> std::io::Result<()> {
    let mut feed = Feed(skimmer);
    skip_or_copy(reader, start, Some(&mut feed))
}

/// Writing to this feeds a skimmer.
struct Feed<'a>(&'a mut crate::skim::Skimmer);

impl Write for Feed<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.feed(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn skip_or_copy<R: BufRead>(reader: &mut R, start: &[u8], mut writer: Option<&mut dyn Write>) -> std::io::Result<()> {
    if start.last() == Some(&b'\n') {
        return Ok(());
    }
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(());
        }
        let (count, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => (index + 1, true),
            None => (available.len(), false),
        };
        if let Some(writer) = writer.as_mut() {
            writer.write_all(&available[..count])?;
        }
        reader.consume(count);
        if done {
            return Ok(());
        }
    }
}

/// Writes one whole line. `false` when the other side is gone.
pub(crate) fn write_line(writer: &Writer, line: &[u8]) -> bool {
    match lock(writer).as_mut() {
        Some(out) => out.write_all(line).and_then(|()| out.flush()).is_ok(),
        None => false,
    }
}

/// Copies a line that is too long to look at to `writer`. `false` when the
/// other side is gone.
pub(crate) fn pass_long_line<R: BufRead>(reader: &mut R, start: &[u8], writer: &Writer) -> bool {
    match lock(writer).as_mut() {
        Some(out) => copy_long_line(reader, start, out.as_mut()).is_ok(),
        None => false,
    }
}

/// Closes a shared writer, which is what tells the reader on the other end
/// that nothing more will come.
pub(crate) fn close(writer: &Writer) {
    drop(lock(writer).take());
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};

    use super::*;

    fn frames(input: &[u8], limit: usize, keep_long: bool) -> Vec<(String, &'static str)> {
        // A small buffer, so lines span several reads.
        let mut reader = BufReader::with_capacity(4, Cursor::new(input.to_vec()));
        let mut line = Vec::new();
        let mut seen = Vec::new();
        loop {
            match read_frame(&mut reader, limit, &mut line).unwrap() {
                Frame::End => return seen,
                Frame::Line => seen.push((String::from_utf8(line.clone()).unwrap(), "line")),
                Frame::TooLong if keep_long => {
                    let mut whole = Vec::new();
                    copy_long_line(&mut reader, &line, &mut whole).unwrap();
                    seen.push((String::from_utf8(whole).unwrap(), "long"));
                }
                Frame::TooLong => {
                    discard_long_line(&mut reader, &line).unwrap();
                    seen.push((String::new(), "dropped"));
                }
            }
        }
    }

    #[test]
    fn lines_are_split_at_line_breaks_and_keep_them() {
        assert_eq!(
            frames(b"{\"a\":1}\n\n{\"b\":2}\r\nlast", 100, true),
            vec![
                ("{\"a\":1}\n".to_owned(), "line"),
                ("\n".to_owned(), "line"),
                ("{\"b\":2}\r\n".to_owned(), "line"),
                ("last".to_owned(), "line"),
            ]
        );
        assert!(frames(b"", 100, true).is_empty());
    }

    #[test]
    fn a_long_line_is_copied_whole_and_the_next_line_is_not_lost() {
        let long = "x".repeat(50);
        let input = format!("short\n{long}\nnext\n{long}");
        assert_eq!(
            frames(input.as_bytes(), 10, true),
            vec![
                ("short\n".to_owned(), "line"),
                (format!("{long}\n"), "long"),
                ("next\n".to_owned(), "line"),
                (long.clone(), "long"),
            ]
        );
        // Exactly at the limit is still a line.
        assert_eq!(frames(b"0123456789\n", 10, true), vec![("0123456789\n".to_owned(), "line")]);
        assert_eq!(frames(b"0123456789a\n", 10, true), vec![("0123456789a\n".to_owned(), "long")]);
    }

    #[test]
    fn a_long_line_can_be_thrown_away_without_losing_the_next_one() {
        let long = "x".repeat(50);
        let input = format!("{long}\nnext\n{long}");
        assert_eq!(
            frames(input.as_bytes(), 10, false),
            vec![(String::new(), "dropped"), ("next\n".to_owned(), "line"), (String::new(), "dropped")]
        );
    }

    #[test]
    fn a_closed_writer_reports_that_the_other_side_is_gone() {
        let shared = writer(Vec::new());
        assert!(write_line(&shared, b"one\n"));
        close(&shared);
        assert!(!write_line(&shared, b"two\n"));
        let mut reader = BufReader::new(Cursor::new(b"rest\n".to_vec()));
        assert!(!pass_long_line(&mut reader, b"start", &shared));
    }
}

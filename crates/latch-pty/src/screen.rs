//! What the user sees: a model of the terminal's screen, built from the
//! program's output.

use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

use vt100::capture::RowContents;

/// A terminal screen that follows the program's output.
pub struct Model {
    parser: vt100::Parser<Scrolled>,
    scrolled: Arc<Mutex<Vec<String>>>,
}

/// Collects the lines that leave the top of the screen. Each finished line
/// leaves once, however often the program redrew it before.
struct Scrolled(Arc<Mutex<Vec<String>>>);

impl vt100::Callbacks for Scrolled {
    fn on_scroll(&mut self, contents: RowContents<'_>, alternate_screen: bool) {
        if alternate_screen {
            return;
        }
        let mut text = String::new();
        let mut state = vt100::capture::BasicFormattedCaptureState::new();
        if contents.write_formatted_basic(&mut text, &mut state).is_ok() {
            let plain: String = vt100::capture::basic_formatted_to_plain(&text).collect();
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push(plain);
        }
    }
}

/// The text of a screen at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The lines from the top, without trailing spaces. A line that the
    /// terminal, or the program, broke because it reached the right edge is
    /// one line here.
    pub lines: Vec<String>,
    /// The cursor is on the last line that has text, behind that text.
    pub cursor_at_end: bool,
    /// Row and column of the cursor.
    pub cursor: (u16, u16),
}

impl Snapshot {
    /// The last `count` lines that are not empty, joined by newlines.
    pub fn last_lines(&self, count: usize) -> String {
        let mut last: Vec<&str> =
            self.lines.iter().rev().map(String::as_str).filter(|l| !l.is_empty()).take(count).collect();
        last.reverse();
        last.join("\n")
    }
}

fn size(value: u16, fallback: u16) -> NonZeroU16 {
    NonZeroU16::new(value).or(NonZeroU16::new(fallback)).expect("the fallback is not zero")
}

impl Model {
    /// An empty screen. A size of zero, as some terminals report, becomes
    /// 24 by 80.
    pub fn new(rows: u16, columns: u16) -> Model {
        let scrolled = Arc::new(Mutex::new(Vec::new()));
        let callbacks = Scrolled(scrolled.clone());
        Model { parser: vt100::Parser::new_with_callbacks(size(rows, 24), size(columns, 80), 0, callbacks), scrolled }
    }

    /// Follows output of the program.
    pub fn feed(&mut self, output: &[u8]) {
        self.parser.process(output);
    }

    /// Follows a change of the window's size.
    pub fn resize(&mut self, rows: u16, columns: u16) {
        self.parser.set_size(size(rows, 24), size(columns, 80));
        // The rows this pushed out were not new output.
        self.take_scrolled();
    }

    /// The lines that left the top of the screen since the last call.
    pub fn take_scrolled(&mut self) -> Vec<String> {
        std::mem::take(&mut *self.scrolled.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// What is on the screen now.
    pub fn snapshot(&self) -> Snapshot {
        let screen = self.parser.screen();
        let columns = screen.size().1.get();
        let cursor = screen.cursor_position();
        let mut lines: Vec<String> = Vec::new();
        let mut joined = false;
        // Row and first free column of the last row with text.
        let mut end = (0, 0);
        for (row, text) in screen.rows(0, columns).enumerate() {
            let row = row as u16;
            let text = text.trim_end();
            if !text.is_empty() {
                let last = (0..columns).rev().find(|c| {
                    screen.cell(row, *c).is_some_and(|cell| {
                        cell.is_wide_continuation() || cell.contents().chars().any(|c| !c.is_whitespace())
                    })
                });
                end = (row, last.map_or(0, |c| c + 1));
            }
            match lines.last_mut() {
                Some(line) if joined => line.push_str(text),
                _ => lines.push(text.to_owned()),
            }
            // Many programs break long lines themselves, so a full row counts
            // as continued too. A row that ends in a border does not.
            let full = end == (row, columns) && !text.ends_with(is_border);
            joined = screen.row_wrapped(row) || full;
        }
        let blank = lines.iter().all(String::is_empty);
        // A full last row leaves the cursor on its last column.
        let behind = cursor.1 >= end.1 || (end.1 == columns && cursor.1 + 1 == columns);
        Snapshot { cursor_at_end: !blank && cursor.0 == end.0 && behind, lines, cursor }
    }
}

/// Characters that frame boxes and draw rules.
fn is_border(c: char) -> bool {
    matches!(c, '\u{2500}'..='\u{259f}' | '|' | '-' | '=' | '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(output: &str) -> Snapshot {
        let mut model = Model::new(6, 20);
        model.feed(output.as_bytes());
        model.snapshot()
    }

    #[test]
    fn redraws_and_colours_leave_only_what_is_visible() {
        // A progress line drawn over itself, an erased line, and a move up.
        let shown = screen("10%\r50%\r\x1b[32m100%\x1b[0m\r\nold\r\x1b[2Knew\r\nlast\x1b[1A\x1b[1G\x1b[KX");
        assert_eq!(shown.last_lines(9), "100%\nX\nlast");
        assert!(!shown.cursor_at_end);
    }

    #[test]
    fn the_cursor_is_at_the_end_only_behind_the_last_text() {
        assert!(screen("ok? ").cursor_at_end);
        assert!(screen("ok?").cursor_at_end);
        assert!(!screen("ok? \x1b[3D").cursor_at_end);
        assert!(!screen("ok?\r\n").cursor_at_end);
        assert!(!screen("").cursor_at_end);
        assert!(screen("漢字").cursor_at_end);
    }

    #[test]
    fn lines_broken_at_the_edge_are_one_line() {
        // Broken by the terminal, then by the program at the same place.
        for output in ["Remove everything now? [y/N] ", "Remove everything no\r\nw? [y/N] "] {
            let shown = screen(output);
            assert_eq!(shown.last_lines(1), "Remove everything now? [y/N]", "{output:?}");
            assert!(shown.cursor_at_end);
        }
        assert_eq!(screen(&format!("{}\r\n> ", "─".repeat(20))).last_lines(1), ">");
    }

    #[test]
    fn a_full_screen_program_is_followed_and_left() {
        let shown = screen("shell\r\n\x1b[?1049h\x1b[2J\x1b[3;5Hmenu");
        assert_eq!(shown.last_lines(9), "    menu");
        assert_eq!(screen("shell\r\n\x1b[?1049h\x1b[2Jmenu\x1b[?1049l").last_lines(9), "shell");
    }

    #[test]
    fn each_line_scrolls_out_once() {
        let mut model = Model::new(2, 20);
        model.feed(b"a\r\nb\r\n\x1b[1mc\x1b[0m\r\nd");
        assert_eq!(model.take_scrolled(), ["a", "b"]);
        model.feed(b"\r\n");
        assert_eq!(model.take_scrolled(), ["c"]);
    }
}

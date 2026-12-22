//! Drawing a QR code with text.
//!
//! One character shows two modules, one above the other, so the modules come
//! out roughly square.

use qrcodegen::{QrCode, QrCodeEcc};

/// The empty border the QR standard asks for, in modules.
const BORDER: i32 = 4;

/// A QR code as lines of text.
pub struct Drawing {
    pub lines: Vec<String>,
    /// Characters per line, without colour codes.
    pub width: usize,
}

/// Draws `text`. `None` when it is too long for a QR code.
///
/// With colour, the code is black on white whatever the terminal's own
/// colours are. Without it, light modules are drawn in the text colour. That
/// is right on a dark background; on a light one the code comes out inverted,
/// which many but not all scanners read.
pub fn draw(text: &str, color: bool) -> Option<Drawing> {
    let code = QrCode::encode_text(text, QrCodeEcc::Low).ok()?;
    let light = |x: i32, y: i32| !code.get_module(x, y); // outside the code is light
    let range = -BORDER..code.size() + BORDER;
    let mut lines = Vec::new();
    for y in range.clone().step_by(2) {
        let mut line = String::new();
        for x in range.clone() {
            // The size is always odd, so the last line has only an upper half.
            let lower_light = y + 1 < range.end && light(x, y + 1);
            line.push(match (light(x, y), lower_light) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        lines.push(if color { format!("\x1b[97;40m{line}\x1b[0m") } else { line });
    }
    Some(Drawing { lines, width: range.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_drawing_has_the_modules_of_the_code() {
        let text = "latch://pair?v=0&s=slot_1";
        let code = QrCode::encode_text(text, QrCodeEcc::Low).unwrap();
        let drawing = draw(text, false).unwrap();
        assert_eq!(drawing.width as i32, code.size() + 8);
        // Read the picture back and compare every module.
        let light: Vec<Vec<bool>> = drawing
            .lines
            .iter()
            .flat_map(|line| {
                [line.chars().map(|c| "█▀".contains(c)).collect(), line.chars().map(|c| "█▄".contains(c)).collect()]
            })
            .collect();
        for y in 0..code.size() + 8 {
            for x in 0..code.size() + 8 {
                assert_eq!(light[y as usize][x as usize], !code.get_module(x - 4, y - 4), "module {x},{y}");
            }
        }
    }

    #[test]
    fn colour_adds_codes_and_nothing_else() {
        let plain = draw("latch", false).unwrap();
        let colored = draw("latch", true).unwrap();
        assert!(plain.lines.iter().all(|line| !line.contains('\x1b') && line.chars().count() == plain.width));
        assert_eq!(colored.lines[0], format!("\x1b[97;40m{}\x1b[0m", plain.lines[0]));
    }

    #[test]
    fn text_that_does_not_fit_is_not_drawn() {
        assert!(draw(&"x".repeat(5000), false).is_none());
    }
}

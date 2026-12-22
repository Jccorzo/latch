//! Durations as people type them: `30m`, `2h`, `1h30m`.

use std::time::Duration;

/// The longest duration accepted.
const MAX: Duration = Duration::from_secs(30 * 86_400);

const UNITS: [(char, u64); 4] = [('d', 86_400), ('h', 3600), ('m', 60), ('s', 1)];

/// Reads one or more numbers with a unit (`d`, `h`, `m`, `s`), largest unit
/// first, each unit at most once.
pub fn parse(text: &str) -> Result<Duration, String> {
    let bad = || "use a number and a unit, for example 30m, 2h or 1h30m".to_owned();
    let mut total: u64 = 0;
    let mut digits = String::new();
    let mut units = UNITS.iter();
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        // `units` only moves forward, which gives the order and the "once".
        let (_, seconds) = units.find(|(unit, _)| *unit == c).ok_or_else(bad)?;
        let count: u64 = digits.parse().map_err(|_| bad())?;
        digits.clear();
        total = count.checked_mul(*seconds).and_then(|part| total.checked_add(part)).ok_or_else(bad)?;
    }
    if !digits.is_empty() || text.is_empty() {
        return Err(bad());
    }
    let total = Duration::from_secs(total);
    if total.is_zero() {
        return Err("the duration must be longer than zero".into());
    }
    if total > MAX {
        return Err("the duration must be 30 days or less".into());
    }
    Ok(total)
}

/// Writes a duration the same way, to the second, with at most two units:
/// `1h 30m`, `4m 59s`.
pub fn format(duration: Duration) -> String {
    let mut left = duration.as_secs();
    let mut parts = Vec::new();
    for (unit, seconds) in UNITS {
        let count = left / seconds;
        left %= seconds;
        if count > 0 {
            parts.push(format!("{count}{unit}"));
        } else if !parts.is_empty() {
            break;
        }
        if parts.len() == 2 {
            break;
        }
    }
    if parts.is_empty() {
        "0s".into()
    } else {
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_read() {
        for (text, seconds) in [
            ("30m", 1800),
            ("2h", 7200),
            ("1h30m", 5400),
            ("45s", 45),
            ("1d", 86_400),
            ("1d2h3m4s", 93_784),
            ("1h5s", 3605),
            ("90m", 5400),
            ("30d", 2_592_000),
        ] {
            assert_eq!(parse(text), Ok(Duration::from_secs(seconds)), "{text}");
        }
    }

    #[test]
    fn other_text_is_refused() {
        for text in [
            "",
            "30",
            "m",
            "h30m",
            "1h30",
            "30m1h",
            "1h1h",
            "-5m",
            "1.5h",
            "1 h",
            "2H",
            "2w",
            "0m",
            "31d",
            "99999999999999999999h",
            "9999999999999999999d",
            "٣m",
        ] {
            assert!(parse(text).is_err(), "{text:?} was accepted");
        }
    }

    #[test]
    fn durations_are_written() {
        for (seconds, text) in
            [(0, "0s"), (59, "59s"), (60, "1m"), (299, "4m 59s"), (5400, "1h 30m"), (3605, "1h"), (93_784, "1d 2h")]
        {
            assert_eq!(format(Duration::from_secs(seconds)), text);
        }
    }
}

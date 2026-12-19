//! The one source of the current time for the whole app.
//!
//! On `wasm32-unknown-unknown` std has no clock: `time::OffsetDateTime::now_utc()`,
//! `std::time::SystemTime::now()` and `std::time::Instant::now()` panic there, which kills the
//! NSH engine. Every "now" in the app therefore comes from [`now_utc`], which reads the browser
//! clock (`Date.now()`) on the web target and the system clock in host unit tests. A unit test
//! below fails if any other file of `src/` reads a clock directly.

use api_types::Timestamp;

/// The current time (UTC).
pub fn now_utc() -> Timestamp {
    #[cfg(target_arch = "wasm32")]
    {
        from_unix_millis(js_sys::Date::now())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Timestamp::now_utc()
    }
}

/// A timestamp from milliseconds since the Unix epoch (what `Date.now()` returns). Values out of
/// range (or NaN) give the epoch rather than a panic.
pub fn from_unix_millis(millis: f64) -> Timestamp {
    if !millis.is_finite() {
        return Timestamp::UNIX_EPOCH;
    }
    Timestamp::from_unix_timestamp_nanos((millis * 1_000_000.0) as i128)
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn converts_browser_milliseconds() {
        let t = from_unix_millis(1_797_552_000_000.0); // 2026-12-18T00:00:00Z
        assert_eq!(t, time::macros::datetime!(2026-12-18 00:00:00 UTC));
        assert_eq!(from_unix_millis(f64::NAN), Timestamp::UNIX_EPOCH);
        assert_eq!(from_unix_millis(f64::INFINITY), Timestamp::UNIX_EPOCH);
    }

    #[test]
    fn host_clock_is_used_off_wasm() {
        let before = Timestamp::now_utc();
        let now = now_utc();
        assert!(now >= before && now - before < time::Duration::seconds(5));
    }

    /// Clock reads that panic on the web target. Only this file may contain them.
    const FORBIDDEN: [&str; 4] = [
        "OffsetDateTime::now_utc",
        "Timestamp::now_utc",
        "SystemTime::now",
        "Instant::now",
    ];

    fn scan(dir: &Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, hits);
            } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("src/clock.rs")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                for (n, line) in text.lines().enumerate() {
                    for pattern in FORBIDDEN {
                        if line.contains(pattern) {
                            hits.push(format!("{}:{}: {pattern}", path.display(), n + 1));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_other_file_reads_a_clock() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut hits = Vec::new();
        scan(&src, &mut hits);
        assert!(
            hits.is_empty(),
            "use crate::clock::now_utc() instead (these panic on wasm32):\n{}",
            hits.join("\n")
        );
    }
}

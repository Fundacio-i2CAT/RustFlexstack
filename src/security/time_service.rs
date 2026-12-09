//! ITS time utilities and the time source of the stack.
//!
//! The ITS epoch is 2004-01-01 00:00:00 UTC (TAI), which corresponds to
//! Unix timestamp 1072915200.  A leap-second offset of 5 s is added to
//! convert from UTC to TAI.
//!
//! Every clock read of the stack (message generation times, the IEEE 1609.2
//! `generationTime`, certificate validity, LDM and position-vector
//! timestamps) goes through [`unix_time_us`]. It reads the system clock unless
//! another source is installed with [`set_time_source`], e.g. the simulated
//! clock of a discrete-event simulator or a GNSS-disciplined clock.
//!
//! Mirrors `flexstack.utils.time_service.TimeService` (`set_source` /
//! `reset_source`).

use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// A time source: the current UTC time in microseconds since the Unix epoch.
pub type TimeSource = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The installed time source; `None`: the system clock.
static TIME_SOURCE: RwLock<Option<TimeSource>> = RwLock::new(None);

/// Install `source` as the clock of the whole stack (process-wide): it returns
/// the current UTC time in microseconds since the Unix epoch. Replaces any
/// previous source.
pub fn set_time_source(source: impl Fn() -> u64 + Send + Sync + 'static) {
    *TIME_SOURCE.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(source));
}

/// Go back to the system clock.
pub fn reset_time_source() {
    *TIME_SOURCE.write().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Current UTC time in microseconds since the Unix epoch, from the installed
/// time source (the system clock by default).
pub fn unix_time_us() -> u64 {
    let source = TIME_SOURCE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    match source {
        Some(source) => source(),
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_micros() as u64,
    }
}

/// Current UTC time in milliseconds since the Unix epoch ([`unix_time_us`]).
pub fn unix_time_ms() -> u64 {
    unix_time_us() / 1_000
}

/// Unix timestamp of the ITS epoch (2004-01-01T00:00:00 UTC).
pub const ITS_EPOCH: u64 = 1_072_915_200;

/// [`ITS_EPOCH`] in milliseconds.
pub const ITS_EPOCH_MS: u64 = ITS_EPOCH * 1_000;

/// Leap seconds inserted since the ITS epoch (TAI − UTC drift since 2004:
/// 2005, 2008, 2012, 2015 and 2016). TimestampIts counts TAI milliseconds
/// (ETSI TS 102 894-2), so this offset is added to UTC time.
pub const ELAPSED_SECONDS: u64 = 5;

/// [`ELAPSED_SECONDS`] in milliseconds.
pub const ELAPSED_MILLISECONDS: u64 = ELAPSED_SECONDS * 1_000;

/// Convert a Unix (UTC) timestamp in ms to ITS time (TAI ms since the ITS
/// epoch), i.e. the TimestampIts of ETSI TS 102 894-2. Saturates at 0.
pub fn unix_ms_to_its_ms(unix_ms: u64) -> u64 {
    (unix_ms + ELAPSED_MILLISECONDS).saturating_sub(ITS_EPOCH_MS)
}

/// Return the current UTC timestamp in seconds (as `f64`).
pub fn unix_time_secs() -> f64 {
    unix_time_us() as f64 / 1e6
}

/// Parity alias for Python `TimeService.time()`.
pub fn time() -> f64 {
    unix_time_secs()
}

/// Return the current ITS timestamp in **microseconds** (TAI, ITS epoch).
///
/// This matches the `Time64` type used in `generationTime` fields inside
/// IEEE 1609.2 headers.
pub fn timestamp_its_microseconds() -> u64 {
    (unix_time_us() + ELAPSED_SECONDS * 1_000_000).saturating_sub(ITS_EPOCH * 1_000_000)
}

/// Parity alias for Python `TimeService.timestamp_its()` (returns milliseconds).
pub fn timestamp_its() -> u64 {
    timestamp_its_microseconds() / 1_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_time_secs_positive() {
        let t = unix_time_secs();
        // Should be well past the ITS epoch
        assert!(t > ITS_EPOCH as f64);
    }

    #[test]
    fn timestamp_its_microseconds_positive() {
        let t = timestamp_its_microseconds();
        assert!(t > 0);
    }

    #[test]
    fn timestamp_its_microseconds_monotonic() {
        let t1 = timestamp_its_microseconds();
        std::thread::sleep(std::time::Duration::from_millis(1));
        let t2 = timestamp_its_microseconds();
        assert!(t2 > t1);
    }

    #[test]
    fn its_epoch_constant() {
        assert_eq!(ITS_EPOCH, 1_072_915_200);
    }

    #[test]
    fn elapsed_seconds_constant() {
        assert_eq!(ELAPSED_SECONDS, 5);
    }
}

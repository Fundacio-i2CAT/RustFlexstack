// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! PoTi time information management (ETSI EN 302 890-2 V2.1.1 clauses 5.4.5 to
//! 5.4.7 and 6.3.4).
//!
//! - [`ItsTimestamp`]: ITS time, based on TAI, epoch 2004-01-01T00:00:00Z, in
//!   microseconds. Conversions to and from UTC use the leap-second table
//!   ([`LEAP_SECONDS`]), including the inserted second (`23:59:60`), which
//!   Unix time cannot represent.
//! - The CDD / GeoNetworking / IEEE 1609.2 encodings of an instant
//!   (TimestampIts, GenerationDeltaTime, TST, Time64, Time32) and their inverses.
//! - [`StationClock`]: the station's estimate of ITS time and of its accuracy,
//!   checked against `pPoTiMaxTimeDiff` ([`P_POTI_MAX_TIME_DIFF`], 20 ms).
//!
//! Mirrors `flexstack/facilities/poti/time.py`.

use std::time::Duration;

/// Unix time (UTC, s) of the ITS epoch, 2004-01-01T00:00:00Z.
pub const ITS_EPOCH_UNIX_S: u64 = 1_072_915_200;
const US: u64 = 1_000_000;

/// Unix times (UTC, s) from which one more leap second separates TAI from UTC,
/// since the ITS epoch: the leap seconds inserted at the end of 2005-12-31,
/// 2008-12-31, 2012-06-30, 2015-06-30 and 2016-12-31 (IERS Bulletin C). ITS
/// time is then `UTC − epoch + n` with `n` the entries at or before the instant
/// (5 since 2017-01-01). Add an entry when the IERS announces a new leap second.
pub const LEAP_SECONDS: [u64; 5] = [
    1_136_073_600, // 2006-01-01
    1_230_768_000, // 2009-01-01
    1_341_100_800, // 2012-07-01
    1_435_708_800, // 2015-07-01
    1_483_228_800, // 2017-01-01
];

/// Leap seconds between the ITS epoch and the UTC instant `unix_us`.
pub fn leap_seconds_at_unix_us(unix_us: u64) -> u64 {
    let unix_s = unix_us / US;
    LEAP_SECONDS.iter().filter(|&&t| t <= unix_s).count() as u64
}

/// Errors of the time conversions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeError {
    /// The instant is before the ITS epoch.
    BeforeItsEpoch,
    /// Not a valid UTC date / time (e.g. second 60 outside a leap second).
    InvalidUtc(String),
    /// A `pPoTiMaxTimeDiff` above the 20 ms of EN 302 890-2 clause 6.3.4.
    MaxTimeDiffTooLarge(Duration),
}

impl std::fmt::Display for TimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimeError::BeforeItsEpoch => write!(f, "instant before the ITS epoch"),
            TimeError::InvalidUtc(s) => write!(f, "invalid UTC time: {s}"),
            TimeError::MaxTimeDiffTooLarge(d) => {
                write!(f, "pPoTiMaxTimeDiff {d:?} above 20 ms (EN 302 890-2 6.3.4)")
            }
        }
    }
}

impl std::error::Error for TimeError {}

/// A UTC calendar time; `second` is 60 during a leap second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcParts {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub microsecond: u32,
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

/// An instant of ITS time (EN 302 890-2 clause 5.4.5): TAI microseconds since
/// 2004-01-01T00:00:00Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItsTimestamp {
    tai_us: u64,
}

impl ItsTimestamp {
    /// The ITS epoch.
    pub const EPOCH: ItsTimestamp = ItsTimestamp { tai_us: 0 };

    /// From TAI microseconds since the ITS epoch.
    pub const fn from_tai_micros(tai_us: u64) -> Self {
        Self { tai_us }
    }

    /// TAI microseconds since the ITS epoch.
    pub const fn tai_micros(&self) -> u64 {
        self.tai_us
    }

    /// From a Unix time (UTC µs). Unix time skips the inserted leap seconds,
    /// which are added here from [`LEAP_SECONDS`].
    pub fn from_unix_utc_micros(unix_us: u64) -> Result<Self, TimeError> {
        let since_epoch = unix_us
            .checked_sub(ITS_EPOCH_UNIX_S * US)
            .ok_or(TimeError::BeforeItsEpoch)?;
        Ok(Self {
            tai_us: since_epoch + leap_seconds_at_unix_us(unix_us) * US,
        })
    }

    /// From a UTC calendar time; `second` may be 60 at the end of a day that
    /// ends with a leap second ([`LEAP_SECONDS`]).
    pub fn from_utc_parts(p: UtcParts) -> Result<Self, TimeError> {
        let invalid = || TimeError::InvalidUtc(format!("{p:?}"));
        if !(1..=12).contains(&p.month)
            || p.day == 0
            || p.day > days_in_month(p.year, p.month)
            || p.hour > 23
            || p.minute > 59
            || p.second > 60
            || p.microsecond > 999_999
        {
            return Err(invalid());
        }
        let day_s = days_from_civil(p.year, p.month, p.day) * 86_400;
        let unix_s = day_s
            + i64::from(p.hour) * 3600
            + i64::from(p.minute) * 60
            + i64::from(p.second.min(59));
        let unix_s = u64::try_from(unix_s).map_err(|_| TimeError::BeforeItsEpoch)?;
        if p.second == 60 {
            // Only 23:59:60 of a day followed by a leap second exists.
            if p.hour != 23 || p.minute != 59 || !LEAP_SECONDS.contains(&(unix_s + 1)) {
                return Err(invalid());
            }
            let last = Self::from_unix_utc_micros(unix_s * US)?; // 23:59:59
            return Ok(Self {
                tai_us: last.tai_us + US + u64::from(p.microsecond),
            });
        }
        Self::from_unix_utc_micros(unix_s * US + u64::from(p.microsecond))
    }

    /// Parse an ISO 8601 UTC time `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`, as in a
    /// gpsd TPV `time` (second 60 during a leap second; fraction truncated to µs).
    pub fn parse_iso8601_utc(text: &str) -> Result<Self, TimeError> {
        let invalid = || TimeError::InvalidUtc(text.to_string());
        let t = text.strip_suffix('Z').ok_or_else(invalid)?;
        let (date, clock) = t.split_once('T').ok_or_else(invalid)?;
        let mut d = date.splitn(3, '-');
        let year: i64 = d.next().and_then(|v| v.parse().ok()).ok_or_else(invalid)?;
        let month: u32 = d.next().and_then(|v| v.parse().ok()).ok_or_else(invalid)?;
        let day: u32 = d.next().and_then(|v| v.parse().ok()).ok_or_else(invalid)?;
        let (hms, fraction) = clock.split_once('.').unwrap_or((clock, ""));
        let mut c = hms.splitn(3, ':');
        let hour: u32 = c.next().and_then(|v| v.parse().ok()).ok_or_else(invalid)?;
        let minute: u32 = c.next().and_then(|v| v.parse().ok()).ok_or_else(invalid)?;
        let second: u32 = c.next().and_then(|v| v.parse().ok()).ok_or_else(invalid)?;
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let digits = &fraction[..fraction.len().min(6)];
        let microsecond: u32 = if digits.is_empty() {
            0
        } else {
            format!("{digits:0<6}").parse().map_err(|_| invalid())?
        };
        Self::from_utc_parts(UtcParts {
            year,
            month,
            day,
            hour,
            minute,
            second,
            microsecond,
        })
    }

    /// Leap-second count `n` that applies to this instant (TAI − UTC relative to
    /// the epoch), and whether the instant lies inside an inserted leap second.
    fn leap_state(&self) -> (u64, bool) {
        for n in (0..=LEAP_SECONDS.len() as u64).rev() {
            let Some(unix_us) = (self.tai_us + ITS_EPOCH_UNIX_S * US).checked_sub(n * US) else {
                continue;
            };
            if leap_seconds_at_unix_us(unix_us) == n {
                return (n, false);
            }
        }
        // Inside the leap second before LEAP_SECONDS[n]: TAI already counts it,
        // UTC (and Unix time) does not.
        let n = (0..LEAP_SECONDS.len())
            .find(|&k| {
                let start = (LEAP_SECONDS[k] - ITS_EPOCH_UNIX_S + k as u64) * US;
                (start..start + US).contains(&self.tai_us)
            })
            .expect("an ITS instant is either a UTC instant or a leap second");
        (n as u64, true)
    }

    /// UTC calendar time of this instant (second 60 inside a leap second).
    pub fn to_utc_parts(&self) -> UtcParts {
        let (n, in_leap) = self.leap_state();
        let unix_us = self.tai_us + ITS_EPOCH_UNIX_S * US - n * US;
        // Inside a leap second, unix_us is in the second after it: show 23:59:60.
        let shown_us = if in_leap { unix_us - US } else { unix_us };
        let secs = (shown_us / US) as i64;
        let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
        let sod = secs.rem_euclid(86_400) as u32;
        UtcParts {
            year,
            month,
            day,
            hour: sod / 3600,
            minute: sod % 3600 / 60,
            second: if in_leap { 60 } else { sod % 60 },
            microsecond: (shown_us % US) as u32,
        }
    }

    /// Unix time (UTC µs) of this instant. Unix time cannot represent a leap
    /// second: an instant inside one maps to the first instant after it.
    pub fn to_unix_utc_micros(&self) -> u64 {
        let (n, in_leap) = self.leap_state();
        let unix_us = self.tai_us + ITS_EPOCH_UNIX_S * US - n * US;
        if in_leap {
            LEAP_SECONDS[n as usize] * US
        } else {
            unix_us
        }
    }

    /// `self + micros`.
    pub fn add_micros(&self, micros: u64) -> Self {
        Self {
            tai_us: self.tai_us + micros,
        }
    }

    /// Signed difference `self − earlier` in microseconds.
    pub fn micros_since(&self, earlier: ItsTimestamp) -> i64 {
        self.tai_us as i64 - earlier.tai_us as i64
    }

    // ── Encodings (TS 102 894-2 CDD, EN 302 636-4-1, IEEE 1609.2) ───────────

    /// TimestampIts (CDD): TAI milliseconds since the ITS epoch.
    pub fn timestamp_its_millis(&self) -> u64 {
        self.tai_us / 1_000
    }

    /// GenerationDeltaTime (EN 302 637-2): TimestampIts mod 65 536.
    pub fn generation_delta_time(&self) -> u16 {
        (self.timestamp_its_millis() % 65_536) as u16
    }

    /// TST of a GeoNetworking position vector (EN 302 636-4-1): TimestampIts
    /// mod 2³².
    pub fn tst_millis(&self) -> u32 {
        (self.timestamp_its_millis() & 0xFFFF_FFFF) as u32
    }

    /// IEEE 1609.2 Time64: TAI microseconds since the ITS epoch.
    pub fn time64_micros(&self) -> u64 {
        self.tai_us
    }

    /// IEEE 1609.2 Time32: TAI seconds since the ITS epoch.
    pub fn time32_secs(&self) -> u32 {
        (self.tai_us / US) as u32
    }

    /// From a TimestampIts (CDD, ms).
    pub fn from_timestamp_its_millis(ms: u64) -> Self {
        Self { tai_us: ms * 1_000 }
    }

    /// From an IEEE 1609.2 Time64 (µs).
    pub fn from_time64_micros(us: u64) -> Self {
        Self { tai_us: us }
    }

    /// From an IEEE 1609.2 Time32 (s).
    pub fn from_time32_secs(s: u32) -> Self {
        Self {
            tai_us: u64::from(s) * US,
        }
    }

    /// The instant (ms resolution) with this GenerationDeltaTime closest to
    /// `near`, e.g. the reception time of a CAM.
    pub fn from_generation_delta_time(gdt: u16, near: ItsTimestamp) -> Self {
        Self::from_timestamp_its_millis(resolve_wrapped(
            u64::from(gdt),
            1 << 16,
            near.timestamp_its_millis(),
        ))
    }

    /// The instant (ms resolution) with this TST closest to `near`.
    pub fn from_tst(tst: u32, near: ItsTimestamp) -> Self {
        Self::from_timestamp_its_millis(resolve_wrapped(
            u64::from(tst),
            1 << 32,
            near.timestamp_its_millis(),
        ))
    }
}

/// The value ≡ `wrapped` (mod `modulus`) closest to `near` (never negative).
fn resolve_wrapped(wrapped: u64, modulus: u64, near: u64) -> u64 {
    let base = near - near % modulus + wrapped;
    [
        base.checked_sub(modulus),
        Some(base),
        base.checked_add(modulus),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|v| v.abs_diff(near))
    .expect("base is always a candidate")
}

// ── Station clock (EN 302 890-2 clause 6.3.4) ──────────────────────────────

/// `pPoTiMaxTimeDiff`: the maximum error of the station clock, 20 ms or less
/// (EN 302 890-2 clause 6.3.4).
pub const P_POTI_MAX_TIME_DIFF: Duration = Duration::from_millis(20);

/// The `pPoTiMaxTimeDiff` a station is held to: [`P_POTI_MAX_TIME_DIFF`] or a
/// stricter value required by a service-specific standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxTimeDiff(Duration);

impl MaxTimeDiff {
    /// A stricter limit; above 20 ms is rejected (clause 6.3.4).
    pub fn new(limit: Duration) -> Result<Self, TimeError> {
        if limit > P_POTI_MAX_TIME_DIFF {
            return Err(TimeError::MaxTimeDiffTooLarge(limit));
        }
        Ok(Self(limit))
    }

    pub fn limit(&self) -> Duration {
        self.0
    }
}

impl Default for MaxTimeDiff {
    fn default() -> Self {
        Self(P_POTI_MAX_TIME_DIFF)
    }
}

/// Estimated absolute accuracy of a station clock: the maximum of
/// |station clock − ITS time| (EN 302 890-2 clauses 6.1, 6.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockAccuracy {
    Known(Duration),
    /// No estimate available (e.g. an unsynchronised host clock).
    Unknown,
}

impl ClockAccuracy {
    /// Whether the station clock error is below `limit` (clause 6.3.4 requires
    /// strictly less); `None` when the accuracy is unknown.
    pub fn meets(&self, limit: MaxTimeDiff) -> Option<bool> {
        match self {
            ClockAccuracy::Known(error) => Some(*error < limit.limit()),
            ClockAccuracy::Unknown => None,
        }
    }
}

/// The station clock: the ITS-S estimate of ITS time, the time reference of
/// the PoTi entity (EN 302 890-2 clause 6.3.4), with its accuracy (6.1).
pub trait StationClock: Send + Sync {
    /// The current ITS time according to this station.
    fn now(&self) -> ItsTimestamp;
    /// Estimated maximum |station clock − ITS time|.
    fn accuracy(&self) -> ClockAccuracy;
}

/// The station clock of the stack's time source
/// ([`crate::security::time_service`]: the host clock, or a source installed
/// with `set_time_source`, e.g. a simulator), with a configured accuracy.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    accuracy: ClockAccuracy,
}

impl SystemClock {
    /// A system clock whose accuracy is `accuracy` (e.g. from the NTP / PTP
    /// status of the host, or zero for a simulator's clock).
    pub fn new(accuracy: ClockAccuracy) -> Self {
        Self { accuracy }
    }
}

impl Default for SystemClock {
    /// Accuracy unknown.
    fn default() -> Self {
        Self::new(ClockAccuracy::Unknown)
    }
}

impl StationClock for SystemClock {
    fn now(&self) -> ItsTimestamp {
        ItsTimestamp::from_unix_utc_micros(crate::security::time_service::unix_time_us())
            .unwrap_or(ItsTimestamp::EPOCH)
    }

    fn accuracy(&self) -> ClockAccuracy {
        self.accuracy
    }
}

// ── GNSS-disciplined station clock (EN 302 890-2 clause 5.4.6) ───────────────

/// One comparison of an external time service with the local clock: at the
/// instant the local clock read `local_unix_us`, ITS time was `gnss` (±
/// `uncertainty`, its accuracy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSample {
    pub gnss: ItsTimestamp,
    pub local_unix_us: u64,
    pub uncertainty: Duration,
}

/// Configuration of a [`GnssClock`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GnssClockConfig {
    /// Bound of the local oscillator's frequency error (parts per million): the
    /// accuracy grows by this much of the time since the last sample (holdover).
    pub drift_ppm: f64,
    /// Samples less accurate than this are not used (reliability).
    pub max_sample_uncertainty: Duration,
    /// Consecutive mutually consistent samples that disagree with the clock
    /// before the clock steps to them (integrity: a single outlier is ignored,
    /// a real step of the time service is followed).
    pub step_confirmations: u32,
}

impl Default for GnssClockConfig {
    fn default() -> Self {
        Self {
            drift_ppm: 50.0,
            max_sample_uncertainty: Duration::from_secs(1),
            step_confirmations: 3,
        }
    }
}

/// What [`GnssClock::sync`] did with a sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    /// The clock follows the sample.
    Accepted,
    /// The sample's uncertainty exceeds `max_sample_uncertainty`.
    RejectedUncertain,
    /// The clock is already more accurate than the sample.
    RejectedLessAccurate,
    /// The sample disagrees with the clock beyond both accuracies (pending
    /// confirmation of a step).
    RejectedOutlier,
}

#[derive(Debug, Clone, Copy)]
struct Discipline {
    /// ITS µs − local Unix µs.
    offset_us: i64,
    synced_at_local_us: u64,
    uncertainty: Duration,
}

/// A station clock synchronised with an external time service (GNSS PPS or
/// fix times, 5.4.6): ITS time = local clock + the offset of the last accepted
/// sample, with accuracy = the sample's uncertainty + `drift_ppm` × the time
/// since (6.1: the ITS-S estimates its time accuracy). Before the first sample
/// it reads the local clock as UTC, with unknown accuracy.
///
/// Samples carry ITS time (TAI), so the clock is continuous through UTC leap
/// seconds even if the local clock is stepped (5.4.6 NOTE).
///
/// Meeting pPoTiMaxTimeDiff (20 ms) needs PPS samples: TPV fix times alone
/// give about 250 ms ([`super::source::TPV_SYNC_LATENCY_BOUND`]). Where the
/// host clock is already disciplined by GNSS + PPS (e.g. chrony), use
/// [`SystemClock`] with that accuracy instead.
pub struct GnssClock {
    local: Box<dyn Fn() -> u64 + Send + Sync>,
    config: GnssClockConfig,
    discipline: std::sync::Mutex<(Option<Discipline>, Vec<i64>)>,
}

impl GnssClock {
    /// A GNSS clock over the stack's time source (host clock by default).
    pub fn new(config: GnssClockConfig) -> Self {
        Self::with_local_clock(crate::security::time_service::unix_time_us, config)
    }

    /// A GNSS clock over `local` (Unix µs).
    pub fn with_local_clock(
        local: impl Fn() -> u64 + Send + Sync + 'static,
        config: GnssClockConfig,
    ) -> Self {
        Self {
            local: Box::new(local),
            config,
            discipline: std::sync::Mutex::new((None, Vec::new())),
        }
    }

    pub fn config(&self) -> GnssClockConfig {
        self.config
    }

    /// The local clock (Unix µs) the samples are compared with, e.g. to stamp
    /// the arrival of a report ([`super::gpsd::feed`]).
    pub fn local_now(&self) -> u64 {
        (self.local)()
    }

    /// Take a sample into account (accuracy, integrity, reliability: 5.4.6).
    pub fn sync(&self, sample: TimeSample) -> SyncOutcome {
        if sample.uncertainty > self.config.max_sample_uncertainty {
            return SyncOutcome::RejectedUncertain;
        }
        let offset = sample.gnss.tai_micros() as i64 - sample.local_unix_us as i64;
        let new = Discipline {
            offset_us: offset,
            synced_at_local_us: sample.local_unix_us,
            uncertainty: sample.uncertainty,
        };
        let mut guard = self.discipline.lock().expect("clock lock");
        let (current, outliers) = &mut *guard;
        let Some(cur) = *current else {
            *current = Some(new);
            return SyncOutcome::Accepted;
        };
        let accuracy_then = self.accuracy_at(&cur, sample.local_unix_us);
        let disagreement = Duration::from_micros(offset.abs_diff(cur.offset_us));
        if disagreement > accuracy_then + sample.uncertainty {
            // Consistent with the previous outliers? Then it may be a real step.
            let consistent = outliers.last().is_none_or(|&prev| {
                Duration::from_micros(offset.abs_diff(prev)) <= sample.uncertainty * 2
            });
            if !consistent {
                outliers.clear();
            }
            outliers.push(offset);
            if outliers.len() as u32 >= self.config.step_confirmations {
                outliers.clear();
                *current = Some(new);
                return SyncOutcome::Accepted;
            }
            return SyncOutcome::RejectedOutlier;
        }
        outliers.clear();
        if sample.uncertainty > accuracy_then {
            return SyncOutcome::RejectedLessAccurate;
        }
        *current = Some(new);
        SyncOutcome::Accepted
    }

    fn accuracy_at(&self, d: &Discipline, local_us: u64) -> Duration {
        let elapsed_s = local_us.saturating_sub(d.synced_at_local_us) as f64 / 1e6;
        d.uncertainty + Duration::from_secs_f64(elapsed_s * self.config.drift_ppm * 1e-6)
    }
}

impl StationClock for GnssClock {
    fn now(&self) -> ItsTimestamp {
        let local = (self.local)();
        match self.discipline.lock().expect("clock lock").0 {
            Some(d) => ItsTimestamp::from_tai_micros((local as i64 + d.offset_us).max(0) as u64),
            None => ItsTimestamp::from_unix_utc_micros(local).unwrap_or(ItsTimestamp::EPOCH),
        }
    }

    fn accuracy(&self) -> ClockAccuracy {
        match self.discipline.lock().expect("clock lock").0 {
            Some(d) => ClockAccuracy::Known(self.accuracy_at(&d, (self.local)())),
            None => ClockAccuracy::Unknown,
        }
    }
}

// ── One station clock (EN 302 890-2 5.4.6): chrony or an installed GNSS clock ─

/// The accuracy bound of a `chronyc -c tracking` report: the absolute system
/// time offset plus the root dispersion plus half the root delay (chronyc
/// manual, `tracking`). The CSV is
/// expected in the order of the `tracking` report (reference ID, name, stratum,
/// reference time, system time, last offset, RMS offset, frequency, residual
/// frequency, skew, root delay, root dispersion, update interval, leap status);
/// anything else, and "Not synchronised", gives an unknown accuracy. The CSV
/// layout is not documented by chrony's manual; this order, the signed system
/// time offset and the long leap status strings are those of chrony's
/// `client.c` (`process_cmd_tracking`, `print_report` in CSV mode; checked
/// 2026-12-01), and the parser also checks the field count and leap status.
pub fn chrony_tracking_accuracy(csv: &str) -> ClockAccuracy {
    let fields: Vec<&str> = csv.trim().split(',').collect();
    if fields.len() != 14 {
        return ClockAccuracy::Unknown;
    }
    if !matches!(
        fields[13].trim(),
        "Normal" | "Insert second" | "Delete second"
    ) {
        return ClockAccuracy::Unknown;
    }
    let num = |i: usize| {
        fields[i]
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
    };
    match (num(4), num(10), num(11)) {
        (Some(offset), Some(delay), Some(dispersion)) => ClockAccuracy::Known(
            Duration::from_secs_f64(offset.abs() + dispersion.abs() + 0.5 * delay.abs()),
        ),
        _ => ClockAccuracy::Unknown,
    }
}

/// The station clock of a host whose clock chrony disciplines (with GNSS +
/// PPS: the recommended set-up): the time of
/// the stack's time source (the host clock), with the accuracy chrony reports
/// ([`chrony_tracking_accuracy`]), read at most every `refresh` and grown by
/// `drift_ppm` × the time since (unknown when chrony is not available or not
/// synchronised).
pub struct ChronyClock {
    tracking: Box<dyn Fn() -> Option<String> + Send + Sync>,
    refresh: Duration,
    drift_ppm: f64,
    cache: std::sync::Mutex<Option<(u64, ClockAccuracy)>>,
}

impl ChronyClock {
    /// Reads `chronyc -c tracking` every 10 s.
    pub fn new() -> Self {
        Self::with_tracking(
            || {
                let out = std::process::Command::new("chronyc")
                    .args(["-c", "tracking"])
                    .output()
                    .ok()?;
                out.status
                    .success()
                    .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
            },
            Duration::from_secs(10),
        )
    }

    /// With another source of `chronyc -c tracking` reports (tests, remote hosts).
    pub fn with_tracking(
        tracking: impl Fn() -> Option<String> + Send + Sync + 'static,
        refresh: Duration,
    ) -> Self {
        Self {
            tracking: Box::new(tracking),
            refresh,
            drift_ppm: 50.0,
            cache: std::sync::Mutex::new(None),
        }
    }
}

impl Default for ChronyClock {
    fn default() -> Self {
        Self::new()
    }
}

impl StationClock for ChronyClock {
    fn now(&self) -> ItsTimestamp {
        SystemClock::default().now()
    }

    fn accuracy(&self) -> ClockAccuracy {
        let now_us = crate::security::time_service::unix_time_us();
        let mut cache = self.cache.lock().expect("clock lock");
        let stale = cache
            .is_none_or(|(at, _)| now_us.saturating_sub(at) >= self.refresh.as_micros() as u64);
        if stale {
            let accuracy = (self.tracking)()
                .map_or(ClockAccuracy::Unknown, |csv| chrony_tracking_accuracy(&csv));
            *cache = Some((now_us, accuracy));
        }
        let (at, accuracy) = cache.expect("just set");
        match accuracy {
            ClockAccuracy::Known(d) => {
                let elapsed_s = now_us.saturating_sub(at) as f64 / 1e6;
                ClockAccuracy::Known(d + Duration::from_secs_f64(elapsed_s * self.drift_ppm * 1e-6))
            }
            ClockAccuracy::Unknown => ClockAccuracy::Unknown,
        }
    }
}

/// Make a [`GnssClock`] the one station clock of the process (where chrony
/// cannot run; otherwise use [`ChronyClock`]): it is installed
/// as the stack's time source, so PoTi, security (generationTime, certificate
/// checks), timers and the LDM all read it. Its local clock is the host clock
/// read directly (not the time source, which it replaces). Feed it with
/// [`GnssClock::sync`] (PPS samples for 20 ms); undo with
/// [`crate::security::time_service::reset_time_source`]. PoTi should use the
/// returned clock (`Arc<GnssClock>`) as its station clock, for the accuracy.
pub fn install_gnss_clock(config: GnssClockConfig) -> std::sync::Arc<GnssClock> {
    let clock = std::sync::Arc::new(GnssClock::with_local_clock(host_unix_us, config));
    let source = std::sync::Arc::clone(&clock);
    crate::security::time_service::set_time_source(move || source.now().to_unix_utc_micros());
    clock
}

/// The host clock (Unix UTC µs), bypassing the stack's time source.
fn host_unix_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::ca_basic_service::cam_coder::GenerationDeltaTime;
    use crate::geonet::position_vector::Tst;
    use crate::security::time_service::{unix_ms_to_its_ms, ELAPSED_SECONDS};

    fn utc(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32, us: u32) -> UtcParts {
        UtcParts {
            year: y,
            month: mo,
            day: d,
            hour: h,
            minute: mi,
            second: s,
            microsecond: us,
        }
    }

    fn its(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32, us: u32) -> ItsTimestamp {
        ItsTimestamp::from_utc_parts(utc(y, mo, d, h, mi, s, us)).unwrap()
    }

    /// ITS time is TAI-based, epoch 2004-01-01T00:00:00Z (5.4.5).
    #[test]
    fn its_time_epoch_and_tai() {
        assert_eq!(its(2004, 1, 1, 0, 0, 0, 0), ItsTimestamp::EPOCH);
        // TS 102 894-2 example: 2007-01-01T00:00:00Z, one leap second after the epoch.
        assert_eq!(
            its(2007, 1, 1, 0, 0, 0, 0).timestamp_its_millis(),
            94_694_401_000
        );
        // Since 2017: UTC − epoch + 5 s (the ELAPSED_SECONDS of time_service).
        let unix_s = 1_767_225_600; // 2026-01-01
        let t = ItsTimestamp::from_unix_utc_micros(unix_s * US).unwrap();
        assert_eq!(
            t.tai_micros(),
            (unix_s - ITS_EPOCH_UNIX_S + ELAPSED_SECONDS) * US
        );
        assert_eq!(leap_seconds_at_unix_us(unix_s * US), ELAPSED_SECONDS);
        assert_eq!(
            ItsTimestamp::from_unix_utc_micros(ITS_EPOCH_UNIX_S * US - 1),
            Err(TimeError::BeforeItsEpoch)
        );
    }

    /// Leap seconds are counted, including the inserted second itself (5.4.6).
    #[test]
    fn leap_seconds() {
        for (k, &leap_unix_s) in LEAP_SECONDS.iter().enumerate() {
            let (y, mo, d) = civil_from_days(leap_unix_s as i64 / 86_400 - 1);
            let before = its(y, mo, d, 23, 59, 59, 500_000);
            let leap = its(y, mo, d, 23, 59, 60, 500_000);
            let after = ItsTimestamp::from_unix_utc_micros(leap_unix_s * US + 500_000).unwrap();
            assert_eq!(leap.micros_since(before), US as i64, "leap second {k}");
            assert_eq!(after.micros_since(leap), US as i64, "leap second {k}");
            // Unix time skips the leap second: 1 s of Unix time, 2 s of ITS time.
            let unix_before =
                ItsTimestamp::from_unix_utc_micros(leap_unix_s * US - 500_000).unwrap();
            assert_eq!(after.micros_since(unix_before), 2 * US as i64);
            assert_eq!(leap_seconds_at_unix_us(leap_unix_s * US), k as u64 + 1);
        }
        // gpsd reports the leap second as second 60.
        assert_eq!(
            ItsTimestamp::parse_iso8601_utc("2016-12-31T23:59:60.500Z").unwrap(),
            its(2016, 12, 31, 23, 59, 60, 500_000)
        );
        // Second 60 exists only at the end of a day followed by a leap second.
        assert!(ItsTimestamp::parse_iso8601_utc("2016-12-30T23:59:60Z").is_err());
        assert!(ItsTimestamp::from_utc_parts(utc(2016, 12, 31, 23, 58, 60, 0)).is_err());
        // Before the first leap second, ITS time is UTC − epoch.
        assert_eq!(its(2005, 6, 1, 0, 0, 0, 0).tai_micros(), 517 * 86_400 * US);
    }

    /// ITS time ⇄ UTC in both directions (5.4.7).
    #[test]
    fn its_time_utc_conversion() {
        for p in [
            utc(2004, 1, 1, 0, 0, 0, 0),
            utc(2005, 12, 31, 23, 59, 59, 999_999),
            utc(2005, 12, 31, 23, 59, 60, 0),
            utc(2005, 12, 31, 23, 59, 60, 999_999),
            utc(2006, 1, 1, 0, 0, 0, 0),
            utc(2012, 6, 30, 23, 59, 60, 250_000),
            utc(2016, 12, 31, 23, 59, 60, 1),
            utc(2024, 2, 29, 12, 30, 45, 123_456),
            utc(2026, 11, 30, 23, 59, 59, 999_999),
        ] {
            let t = ItsTimestamp::from_utc_parts(p).unwrap();
            assert_eq!(t.to_utc_parts(), p, "round trip of {p:?}");
        }
        for unix_us in [
            ITS_EPOCH_UNIX_S * US,
            1_136_073_599 * US + 999_999,
            1_136_073_600 * US,
            1_767_225_600_250_123,
        ] {
            let t = ItsTimestamp::from_unix_utc_micros(unix_us).unwrap();
            assert_eq!(t.to_unix_utc_micros(), unix_us);
        }
        // Unix time cannot represent the leap second: mapped to the second after it.
        assert_eq!(
            its(2016, 12, 31, 23, 59, 60, 400_000).to_unix_utc_micros(),
            1_483_228_800 * US
        );
        assert_eq!(
            ItsTimestamp::parse_iso8601_utc("2026-11-30T10:00:00.25Z").unwrap(),
            its(2026, 11, 30, 10, 0, 0, 250_000)
        );
        for bad in [
            "2026-11-30T10:00:00",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "x",
        ] {
            assert!(ItsTimestamp::parse_iso8601_utc(bad).is_err(), "{bad}");
        }
    }

    /// `pPoTiMaxTimeDiff` is 20 ms or less (6.3.4).
    #[test]
    fn max_time_diff() {
        assert_eq!(P_POTI_MAX_TIME_DIFF, Duration::from_millis(20));
        assert_eq!(MaxTimeDiff::default().limit(), P_POTI_MAX_TIME_DIFF);
        assert!(MaxTimeDiff::new(Duration::from_millis(5)).is_ok());
        assert_eq!(
            MaxTimeDiff::new(Duration::from_millis(21)),
            Err(TimeError::MaxTimeDiffTooLarge(Duration::from_millis(21)))
        );
    }

    /// The station estimates its time accuracy and checks it against
    /// pPoTiMaxTimeDiff (6.1, 6.3.4: strictly less).
    #[test]
    fn time_accuracy() {
        let limit = MaxTimeDiff::default();
        assert_eq!(
            ClockAccuracy::Known(Duration::from_millis(19)).meets(limit),
            Some(true)
        );
        assert_eq!(
            ClockAccuracy::Known(Duration::from_millis(20)).meets(limit),
            Some(false)
        );
        assert_eq!(ClockAccuracy::Unknown.meets(limit), None);
        let strict = MaxTimeDiff::new(Duration::from_millis(5)).unwrap();
        assert_eq!(
            ClockAccuracy::Known(Duration::from_millis(10)).meets(strict),
            Some(false)
        );
        assert_eq!(SystemClock::default().accuracy(), ClockAccuracy::Unknown);
        let known = SystemClock::new(ClockAccuracy::Known(Duration::ZERO));
        assert_eq!(known.accuracy().meets(limit), Some(true));
    }

    /// The encodings equal the conversions in use (for instants after 2017,
    /// where the fixed 5 s offset is right), so moving to them is neutral.
    #[test]
    fn encodings_match_current_conversions() {
        for unix_ms in [1_767_225_600_250u64, 1_794_909_600_250, 1_483_228_800_000] {
            let t = ItsTimestamp::from_unix_utc_micros(unix_ms * 1_000).unwrap();
            assert_eq!(t.timestamp_its_millis(), unix_ms_to_its_ms(unix_ms));
            assert_eq!(
                t.tst_millis(),
                u32::from_be_bytes(Tst::set_in_normal_timestamp_milliseconds(unix_ms).encode())
            );
            assert_eq!(
                GenerationDeltaTime(t.generation_delta_time()),
                GenerationDeltaTime::from_unix_ms(unix_ms)
            );
            assert_eq!(t.time64_micros(), t.timestamp_its_millis() * 1_000);
            assert_eq!(u64::from(t.time32_secs()), t.timestamp_its_millis() / 1_000);
            assert_eq!(ItsTimestamp::from_time64_micros(t.time64_micros()), t);
            assert_eq!(
                ItsTimestamp::from_timestamp_its_millis(t.timestamp_its_millis()),
                t
            );
        }
    }

    /// Wrapped encodings resolve to the instant closest to a reference.
    #[test]
    fn wrapped_encodings_resolve_near_reference() {
        let sent = its(2026, 11, 30, 10, 0, 0, 0);
        for delay_ms in [0u64, 50, 30_000] {
            let received = sent.add_micros(delay_ms * 1_000);
            assert_eq!(
                ItsTimestamp::from_generation_delta_time(sent.generation_delta_time(), received),
                sent
            );
            assert_eq!(ItsTimestamp::from_tst(sent.tst_millis(), received), sent);
        }
        // Received just after the GenerationDeltaTime wrap.
        let before_wrap = ItsTimestamp::from_timestamp_its_millis(65_536 * 1_000_000 - 10);
        let after_wrap = before_wrap.add_micros(20_000);
        assert_eq!(
            ItsTimestamp::from_generation_delta_time(
                before_wrap.generation_delta_time(),
                after_wrap
            ),
            before_wrap
        );
        assert_eq!(ItsTimestamp::from_time32_secs(7).tai_micros(), 7 * US);
    }

    /// Station clock synchronised with an external time service, taking its
    /// accuracy, integrity and reliability into account (5.4.6); the
    /// time accuracy is estimated (6.1).
    #[test]
    fn gnss_disciplined_clock() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let start_unix_us = 1_767_225_600_000_000; // 2026-01-01T00:00:00Z
        let local = Arc::new(AtomicU64::new(start_unix_us));
        let l = Arc::clone(&local);
        let clock = GnssClock::with_local_clock(
            move || l.load(Ordering::SeqCst),
            GnssClockConfig::default(),
        );
        // Unsynchronised: the local clock as UTC, accuracy unknown.
        assert_eq!(clock.accuracy(), ClockAccuracy::Unknown);
        let its = ItsTimestamp::from_unix_utc_micros(start_unix_us).unwrap();
        assert_eq!(clock.now(), its);
        // The local clock is 300 ms fast; a PPS sample (1 µs) corrects it.
        let truth = |local_us: u64| its.add_micros(local_us - start_unix_us).tai_micros() - 300_000;
        let sample = |local_us: u64, uncertainty_us: u64| TimeSample {
            gnss: ItsTimestamp::from_tai_micros(truth(local_us)),
            local_unix_us: local_us,
            uncertainty: Duration::from_micros(uncertainty_us),
        };
        assert_eq!(clock.sync(sample(start_unix_us, 1)), SyncOutcome::Accepted);
        assert_eq!(clock.now().tai_micros(), truth(start_unix_us));
        assert_eq!(
            clock.accuracy(),
            ClockAccuracy::Known(Duration::from_micros(1))
        );
        // Holdover: 50 ppm × 10 s = 500 µs more.
        local.store(start_unix_us + 10_000_000, Ordering::SeqCst);
        assert_eq!(clock.now().tai_micros(), truth(start_unix_us + 10_000_000));
        assert_eq!(
            clock.accuracy(),
            ClockAccuracy::Known(Duration::from_micros(501))
        );
        assert_eq!(clock.accuracy().meets(MaxTimeDiff::default()), Some(true));
        // Reliability: too uncertain; less accurate than the clock (a TPV fix time).
        assert_eq!(
            clock.sync(sample(start_unix_us + 10_000_000, 2_000_000)),
            SyncOutcome::RejectedUncertain
        );
        assert_eq!(
            clock.sync(sample(start_unix_us + 10_000_000, 250_000)),
            SyncOutcome::RejectedLessAccurate
        );
        // Integrity: one sample 1 s off is ignored ...
        let mut off = sample(start_unix_us + 10_000_000, 1);
        off.gnss = off.gnss.add_micros(1_000_000);
        assert_eq!(clock.sync(off), SyncOutcome::RejectedOutlier);
        assert_eq!(clock.now().tai_micros(), truth(start_unix_us + 10_000_000));
        // ... a real step is followed after three consistent samples.
        for k in 1..=2u64 {
            let mut s = sample(start_unix_us + 10_000_000 + k, 1);
            s.gnss = s.gnss.add_micros(1_000_000);
            assert_eq!(
                clock.sync(s),
                if k < 2 {
                    SyncOutcome::RejectedOutlier
                } else {
                    SyncOutcome::Accepted
                }
            );
        }
        assert_eq!(
            clock.now().tai_micros(),
            truth(start_unix_us + 10_000_000) + 1_000_000
        );
        // 20 s holdover at 1 000 ppm reaches pPoTiMaxTimeDiff.
        local.store(start_unix_us + 30_000_000, Ordering::SeqCst);
        let poor = GnssClock::with_local_clock(
            move || local.load(Ordering::SeqCst),
            GnssClockConfig {
                drift_ppm: 1_000.0,
                ..GnssClockConfig::default()
            },
        );
        poor.sync(sample(start_unix_us + 10_000_000, 1));
        assert_eq!(poor.accuracy().meets(MaxTimeDiff::default()), Some(false));
    }

    /// The chrony accuracy bound from `chronyc -c tracking` (5.4.6, one station
    /// clock): |offset| + dispersion + ½ delay; unknown when not synchronised or
    /// the layout is not the expected one.
    #[test]
    fn chrony_accuracy() {
        let csv = "50505300,PPS,1,1764583200.123456789,-0.000000250,0.000000100,0.000000300,-12.345,0.001,0.010,0.000001000,0.000010000,16.0,Normal\n";
        let expected = Duration::from_secs_f64(0.000_000_250 + 0.000_010 + 0.000_000_500);
        assert_eq!(
            chrony_tracking_accuracy(csv),
            ClockAccuracy::Known(expected)
        );
        assert_eq!(
            chrony_tracking_accuracy(&csv.replace("Normal", "Not synchronised")),
            ClockAccuracy::Unknown
        );
        assert_eq!(chrony_tracking_accuracy("garbage"), ClockAccuracy::Unknown);
        // Cached between refreshes, grown by 50 ppm of the time since.
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;
        let reads = Arc::new(AtomicU32::new(0));
        let r = Arc::clone(&reads);
        let clock = ChronyClock::with_tracking(
            move || {
                r.fetch_add(1, Ordering::SeqCst);
                Some(csv.to_string())
            },
            Duration::from_secs(3600),
        );
        let ClockAccuracy::Known(a) = clock.accuracy() else {
            panic!("known")
        };
        assert!(a >= expected && a < expected + Duration::from_millis(1));
        clock.accuracy();
        assert_eq!(reads.load(Ordering::SeqCst), 1, "cached");
        let no_chrony = ChronyClock::with_tracking(|| None, Duration::from_secs(1));
        assert_eq!(no_chrony.accuracy(), ClockAccuracy::Unknown);
    }
}

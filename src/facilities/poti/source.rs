// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Position inputs of the PoTi entity (EN 302 890-2 5.4.2: GNSS, inertial
//! sensors, odometer or other means of positioning).
//!
//! Every input produces [`PositionMeasurement`]s through a [`PositionSource`],
//! which declares the [`ConfidenceLevel`] of the uncertainties it reports, so
//! other inputs (odometry, IMU, RTK receivers, a simulator) can be added
//! without touching the entity. The first source is gpsd ([`TpvSource`]).
//!
//! Mirrors `flexstack/facilities/poti/source.py`.

use std::time::Duration;

use super::state::{ConfidenceLevel, Motion};
use super::time::{ItsTimestamp, TimeSample};

/// Horizontal position uncertainty as reported by a source.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HorizontalUncertainty {
    /// Per-axis errors (m), East (longitude) and North (latitude).
    Axes { east_m: f64, north_m: f64 },
    /// An ellipse (m, degrees from North clockwise).
    Ellipse {
        semi_major_m: f64,
        semi_minor_m: f64,
        orientation_deg: f64,
    },
}

/// A position measurement of the GNSS antenna (or other sensor), as delivered
/// by a source. Quantities refer to the acquisition time.
#[derive(Debug, Clone, PartialEq)]
pub struct PositionMeasurement {
    /// Acquisition time; `None`: the time of reception (station clock).
    pub time: Option<ItsTimestamp>,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// Height above the WGS84 ellipsoid (m) (6.1: never MSL).
    pub altitude_hae_m: Option<f64>,
    /// Horizontal speed (m/s) and heading of the horizontal velocity (degrees).
    pub speed_mps: Option<f64>,
    pub heading_deg: Option<f64>,
    /// Vertical speed, positive upwards (m/s).
    pub vertical_speed_mps: Option<f64>,
    pub horizontal_uncertainty: Option<HorizontalUncertainty>,
    pub vertical_uncertainty_m: Option<f64>,
    pub speed_uncertainty_mps: Option<f64>,
    pub heading_uncertainty_deg: Option<f64>,
    /// Orientation, accelerations, rotational velocities and curvature when the
    /// source has them (IMU, vehicle bus, dual antenna); `motion.confidence`
    /// holds their uncertainties at `level`.
    pub motion: Motion,
    /// Level of all the uncertainties above.
    pub level: ConfidenceLevel,
}

impl PositionMeasurement {
    /// A measurement of a position only (no velocity, no uncertainties).
    pub fn at(time: Option<ItsTimestamp>, latitude_deg: f64, longitude_deg: f64) -> Self {
        Self {
            time,
            latitude_deg,
            longitude_deg,
            altitude_hae_m: None,
            speed_mps: None,
            heading_deg: None,
            vertical_speed_mps: None,
            horizontal_uncertainty: None,
            vertical_uncertainty_m: None,
            speed_uncertainty_mps: None,
            heading_uncertainty_deg: None,
            motion: Motion::default(),
            level: ConfidenceLevel::Percent95,
        }
    }

    /// Set the velocity from its East / North / Up components (m/s): the
    /// horizontal speed is the length of the horizontal velocity vector, the
    /// heading its orientation from North clockwise, the vertical speed its
    /// upward component (EN 302 890-2 6.1). The heading is unset at standstill.
    pub fn with_velocity_enu(mut self, east: f64, north: f64, up: f64) -> Self {
        let speed = east.hypot(north);
        self.speed_mps = Some(speed);
        self.heading_deg = (speed > 0.0).then(|| east.atan2(north).to_degrees().rem_euclid(360.0));
        self.vertical_speed_mps = Some(up);
        self
    }
}

/// A measurement of the motion sensors (odometry, IMU, vehicle bus) without a
/// position: what PoTi dead reckons with between, and in the absence of,
/// position fixes (6.1).
#[derive(Debug, Clone, PartialEq)]
pub struct MotionMeasurement {
    /// Acquisition time; `None`: the time of reception (station clock).
    pub time: Option<ItsTimestamp>,
    /// Speed over ground of the vehicle (m/s), e.g. from the wheel odometry.
    pub speed_mps: Option<f64>,
    pub speed_uncertainty_mps: Option<f64>,
    /// Yaw rate (`motion.dynamics.yaw_rate_dps`), accelerations, attitude and
    /// drive direction, with their uncertainties at `level`.
    pub motion: Motion,
    pub level: ConfidenceLevel,
}

impl MotionMeasurement {
    /// A measurement of the speed and yaw rate (°/s, positive left) only.
    pub fn odometry(time: Option<ItsTimestamp>, speed_mps: f64, yaw_rate_dps: Option<f64>) -> Self {
        let mut motion = Motion::default();
        motion.dynamics.yaw_rate_dps = yaw_rate_dps;
        Self {
            time,
            speed_mps: Some(speed_mps),
            speed_uncertainty_mps: None,
            motion,
            level: ConfidenceLevel::Percent95,
        }
    }
}

/// A source of position measurements.
pub trait PositionSource {
    /// Level of the uncertainties this source reports.
    fn confidence_level(&self) -> ConfidenceLevel;
}

/// A station that does not move: an R-ITS-S, whose reference position is the
/// ground position of its antenna (EN 302 890-2 6.2.9; a surveyed position),
/// or a fixed test position. Its measurements are that position, standing
/// still, with the uncertainty of the survey (95 %).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StaticSource {
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// Height above the WGS84 ellipsoid (m).
    pub altitude_hae_m: Option<f64>,
    /// 95 % horizontal radius and vertical interval of the surveyed position (m).
    pub horizontal_uncertainty_m: Option<f64>,
    pub vertical_uncertainty_m: Option<f64>,
}

impl StaticSource {
    /// A fixed position whose uncertainty is unknown.
    pub fn new(latitude_deg: f64, longitude_deg: f64, altitude_hae_m: Option<f64>) -> Self {
        Self {
            latitude_deg,
            longitude_deg,
            altitude_hae_m,
            horizontal_uncertainty_m: None,
            vertical_uncertainty_m: None,
        }
    }

    /// The same position with its 95 % survey uncertainty.
    pub fn with_uncertainty(mut self, horizontal_m: f64, vertical_m: f64) -> Self {
        self.horizontal_uncertainty_m = Some(horizontal_m);
        self.vertical_uncertainty_m = Some(vertical_m);
        self
    }

    /// A measurement at `time` (`None`: the station clock): the position,
    /// speed 0 (exactly), no heading.
    pub fn measure(&self, time: Option<ItsTimestamp>) -> PositionMeasurement {
        let mut m = PositionMeasurement::at(time, self.latitude_deg, self.longitude_deg);
        m.altitude_hae_m = self.altitude_hae_m;
        m.speed_mps = Some(0.0);
        m.speed_uncertainty_mps = Some(0.0);
        m.vertical_speed_mps = Some(0.0);
        m.horizontal_uncertainty =
            self.horizontal_uncertainty_m
                .map(|r| HorizontalUncertainty::Ellipse {
                    semi_major_m: r,
                    semi_minor_m: r,
                    orientation_deg: 0.0,
                });
        m.vertical_uncertainty_m = self.vertical_uncertainty_m;
        m.level = self.confidence_level();
        m
    }
}

impl PositionSource for StaticSource {
    fn confidence_level(&self) -> ConfidenceLevel {
        ConfidenceLevel::Percent95
    }
}

/// Outcome of a gpsd TPV report.
// A short-lived return value; boxing `Fix` would change the public pattern.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum TpvReport {
    Fix(PositionMeasurement),
    /// `mode` 0 / 1, or no latitude / longitude.
    NoFix,
    /// Not a TPV report.
    Ignored,
}

/// gpsd TPV reports as PoTi measurements.
///
/// | TPV | measurement |
/// |---|---|
/// | `time` | acquisition time: the fix epoch computed by the receiver in GNSS time (UTC, second 60 in a leap second) |
/// | `lat`, `lon` | antenna position |
/// | `altHAE` | height above the ellipsoid (`alt` / `altMSL` are not used) |
/// | `speed`, `track`, `climb` | horizontal speed, heading, vertical speed |
/// | `epx`, `epy` | horizontal uncertainty per axis (East, North) |
/// | `epv`, `eps`, `epd` | vertical, speed and heading uncertainty |
///
/// gpsd does not know the confidence of its error estimates: every `ep*` field
/// is documented as "Certainty unknown", "guessed to be 95% confidence, may
/// also be 50%, one sigma, or two sigma confidence" (gpsd_json(5)); it depends
/// on the receiver. The default takes them as 95 % values, per axis for
/// `epx` / `epy` ([`ConfidenceLevel::Percent95PerAxis`]); a
/// receiver calibrated by a static test (`gpsd_error_calibration` example) is
/// configured with [`TpvSource::new`]: its level and a scale factor applied to
/// every `ep*`.
///
/// The state's timestamp, and so a CAM's `generationDeltaTime`, is the fix
/// epoch, whatever the station clock reads and however late the report
/// arrives: receivers get the instant the position was measured. The arrival
/// latency matters only for synchronising the station clock
/// ([`Self::time_sample`], [`TPV_SYNC_LATENCY_BOUND`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TpvSource {
    level: ConfidenceLevel,
    scale: f64,
}

impl Default for TpvSource {
    /// gpsd's guess: 95 % per axis, unscaled.
    fn default() -> Self {
        Self::new(ConfidenceLevel::Percent95PerAxis, 1.0)
    }
}

impl TpvSource {
    /// A receiver whose `ep*` values, multiplied by `scale`, are uncertainties
    /// at `level` (e.g. from a static calibration).
    pub fn new(level: ConfidenceLevel, scale: f64) -> Self {
        Self { level, scale }
    }

    pub fn scale(&self) -> f64 {
        self.scale
    }
}

impl PositionSource for TpvSource {
    fn confidence_level(&self) -> ConfidenceLevel {
        self.level
    }
}

impl TpvSource {
    /// Parse one gpsd JSON report.
    pub fn report(&self, json: &str) -> TpvReport {
        if json_str(json, "class") != Some("TPV") {
            return TpvReport::Ignored;
        }
        let mode = json_f64(json, "mode").unwrap_or(0.0);
        let (Some(lat), Some(lon)) = (json_f64(json, "lat"), json_f64(json, "lon")) else {
            return TpvReport::NoFix;
        };
        if mode < 2.0 {
            return TpvReport::NoFix;
        }
        let ep = |key: &str| json_f64(json, key).map(|v| v * self.scale);
        let horizontal = match (ep("epx"), ep("epy")) {
            (Some(east_m), Some(north_m)) => Some(HorizontalUncertainty::Axes { east_m, north_m }),
            _ => None,
        };
        TpvReport::Fix(PositionMeasurement {
            time: json_str(json, "time").and_then(|t| ItsTimestamp::parse_iso8601_utc(t).ok()),
            latitude_deg: lat,
            longitude_deg: lon,
            altitude_hae_m: json_f64(json, "altHAE"),
            speed_mps: json_f64(json, "speed"),
            heading_deg: json_f64(json, "track"),
            vertical_speed_mps: json_f64(json, "climb"),
            horizontal_uncertainty: horizontal,
            vertical_uncertainty_m: ep("epv"),
            speed_uncertainty_mps: ep("eps"),
            heading_uncertainty_deg: ep("epd"),
            motion: Motion::default(),
            level: self.confidence_level(),
        })
    }
}

/// Station clock synchronisation from TPV reports only (5.4.6): the assumed
/// bound of the time between a fix epoch and the arrival of its report. A
/// receiver delivers a fix tens to hundreds of milliseconds after its epoch, so
/// a TPV time sample can claim half this bound as accuracy (250 ms): above
/// pPoTiMaxTimeDiff (20 ms). A station clock within 20 ms needs PPS samples, or
/// a host clock disciplined by GNSS + PPS (e.g. chrony) read through
/// [`super::SystemClock`] with its accuracy. Position timestamps are not
/// affected (they are the fix epoch, see [`TpvSource`]).
pub const TPV_SYNC_LATENCY_BOUND: Duration = Duration::from_millis(500);

impl TpvSource {
    /// A time sample for a GNSS-disciplined station clock (5.4.6) from
    /// a gpsd report received when the local clock read `local_unix_us`:
    /// - `PPS`: the GNSS time of the pulse (`real_sec`, `real_nsec`, UTC) and
    ///   the local clock at the pulse (`clock_sec`, `clock_nsec`), with the
    ///   uncertainty 2^`precision` s (1 µs when absent);
    /// - `TPV` with a fix (`mode` ≥ 2): the fix epoch (`time`) against the
    ///   arrival time less half [`TPV_SYNC_LATENCY_BOUND`], with the uncertainty
    ///   `ept` + half the bound.
    ///
    /// UTC times are converted to ITS time (TAI) through the leap-second table,
    /// so the station clock does not follow the steps of UTC (5.4.6 NOTE).
    /// `None` for other reports and reports without the fields.
    pub fn time_sample(&self, json: &str, local_unix_us: u64) -> Option<TimeSample> {
        match json_str(json, "class")? {
            "PPS" => {
                let real_us = json_f64(json, "real_sec")? as u64 * 1_000_000
                    + (json_f64(json, "real_nsec")? / 1_000.0).round() as u64;
                let clock_us = json_f64(json, "clock_sec")? as u64 * 1_000_000
                    + (json_f64(json, "clock_nsec")? / 1_000.0).round() as u64;
                let uncertainty = json_f64(json, "precision")
                    .map_or(Duration::from_micros(1), |p| {
                        Duration::from_secs_f64(2f64.powf(p))
                    });
                Some(TimeSample {
                    gnss: ItsTimestamp::from_unix_utc_micros(real_us).ok()?,
                    local_unix_us: clock_us,
                    uncertainty,
                })
            }
            "TPV" if json_f64(json, "mode").unwrap_or(0.0) >= 2.0 => {
                // The epoch was between `local_unix_us` − bound and
                // `local_unix_us`: centred, with half the bound as uncertainty.
                let gnss = ItsTimestamp::parse_iso8601_utc(json_str(json, "time")?).ok()?;
                let ept = Duration::from_secs_f64(json_f64(json, "ept").unwrap_or(0.0).max(0.0));
                let half = TPV_SYNC_LATENCY_BOUND / 2;
                Some(TimeSample {
                    gnss,
                    local_unix_us: local_unix_us.saturating_sub(half.as_micros() as u64),
                    uncertainty: ept + half,
                })
            }
            _ => None,
        }
    }
}

/// Position of the value of `"key":` in a flat gpsd JSON object.
fn json_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("\"{key}\":");
    let start = json.find(&pattern)? + pattern.len();
    Some(json[start..].trim_start())
}

fn json_f64(json: &str, key: &str) -> Option<f64> {
    let rest = json_value(json, key)?;
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

fn json_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let rest = json_value(json, key)?.strip_prefix('"')?;
    Some(&rest[..rest.find('"')?])
}

#[cfg(test)]
mod tests {
    use super::*;

    const TPV: &str = r#"{"class":"TPV","device":"/dev/ttyACM0","mode":3,"time":"2026-11-30T10:00:00.250Z","ept":0.005,"lat":41.3851,"lon":2.1734,"altHAE":52.3,"altMSL":2.9,"alt":2.9,"epx":2.0,"epy":3.0,"epv":5.0,"track":90.0,"speed":13.89,"climb":-0.1,"eps":0.3,"epd":1.5}"#;

    /// WGS84 position, height above the ellipsoid, speed / heading / vertical
    /// speed from a gpsd TPV (6.1).
    #[test]
    fn tpv_mapping() {
        let TpvReport::Fix(m) = TpvSource::default().report(TPV) else {
            panic!("fix expected")
        };
        assert_eq!(
            m.time,
            Some(ItsTimestamp::parse_iso8601_utc("2026-11-30T10:00:00.250Z").unwrap())
        );
        assert_eq!((m.latitude_deg, m.longitude_deg), (41.3851, 2.1734));
        assert_eq!(m.altitude_hae_m, Some(52.3), "altHAE, not alt / altMSL");
        assert_eq!(
            (m.speed_mps, m.heading_deg, m.vertical_speed_mps),
            (Some(13.89), Some(90.0), Some(-0.1))
        );
        assert_eq!(
            m.horizontal_uncertainty,
            Some(HorizontalUncertainty::Axes {
                east_m: 2.0,
                north_m: 3.0
            })
        );
        assert_eq!(
            (
                m.vertical_uncertainty_m,
                m.speed_uncertainty_mps,
                m.heading_uncertainty_deg
            ),
            (Some(5.0), Some(0.3), Some(1.5))
        );
        assert_eq!(m.level, ConfidenceLevel::Percent95PerAxis);
        // Only MSL altitude available: no altitude (6.1 forbids geoid heights).
        let msl_only = r#"{"class":"TPV","mode":3,"lat":41.0,"lon":2.0,"alt":10.0,"altMSL":10.0}"#;
        let TpvReport::Fix(m) = TpvSource::default().report(msl_only) else {
            panic!()
        };
        assert_eq!(m.altitude_hae_m, None);
    }

    #[test]
    fn tpv_no_fix_and_other_classes() {
        assert_eq!(
            TpvSource::default().report(r#"{"class":"TPV","mode":1}"#),
            TpvReport::NoFix
        );
        assert_eq!(
            TpvSource::default().report(r#"{"class":"TPV","mode":1,"lat":41.0,"lon":2.0}"#),
            TpvReport::NoFix
        );
        assert_eq!(
            TpvSource::default().report(r#"{"class":"SKY","nSat":9}"#),
            TpvReport::Ignored
        );
    }

    /// Horizontal speed and heading from the velocity vector (6.1).
    #[test]
    fn velocity_vector() {
        let m = PositionMeasurement::at(None, 41.0, 2.0).with_velocity_enu(3.0, 4.0, -0.5);
        assert_eq!(m.speed_mps, Some(5.0));
        assert!((m.heading_deg.unwrap() - 36.869_897_6).abs() < 1e-6);
        assert_eq!(m.vertical_speed_mps, Some(-0.5));
        let west = PositionMeasurement::at(None, 41.0, 2.0).with_velocity_enu(-1.0, 0.0, 0.0);
        assert!(
            (west.heading_deg.unwrap() - 270.0).abs() < 1e-9,
            "clockwise from North"
        );
        let still = PositionMeasurement::at(None, 41.0, 2.0).with_velocity_enu(0.0, 0.0, 0.0);
        assert_eq!((still.speed_mps, still.heading_deg), (Some(0.0), None));
    }

    /// Time samples for the station clock from gpsd PPS and TPV reports
    /// (5.4.6), in ITS time across a leap second.
    #[test]
    fn gpsd_time_samples() {
        let pps = r#"{"class":"PPS","device":"/dev/pps0","real_sec":1767225600,"real_nsec":0,"clock_sec":1767225600,"clock_nsec":300123000,"precision":-20}"#;
        let s = TpvSource::default().time_sample(pps, 0).unwrap();
        assert_eq!(
            s.gnss,
            ItsTimestamp::from_unix_utc_micros(1_767_225_600_000_000).unwrap()
        );
        assert_eq!(s.local_unix_us, 1_767_225_600_300_123);
        assert_eq!(s.uncertainty, Duration::from_secs_f64(2f64.powi(-20)));
        // A TPV fix epoch: arrival less half the latency bound, ± ept + half the bound.
        let tpv = r#"{"class":"TPV","mode":3,"time":"2016-12-31T23:59:60.500Z","ept":0.005,"lat":41.0,"lon":2.0}"#;
        let s = TpvSource::default()
            .time_sample(tpv, 1_483_228_801_000_000)
            .unwrap();
        assert_eq!(
            s.gnss,
            ItsTimestamp::parse_iso8601_utc("2016-12-31T23:59:60.500Z").unwrap()
        );
        assert_eq!(s.local_unix_us, 1_483_228_801_000_000 - 250_000);
        assert_eq!(s.uncertainty, Duration::from_millis(255));
        // The inserted second is counted: 0,5 s before 2017-01-01T00:00:00Z in ITS time.
        let midnight = ItsTimestamp::parse_iso8601_utc("2017-01-01T00:00:00Z").unwrap();
        assert_eq!(midnight.micros_since(s.gnss), 500_000);
        assert_eq!(
            TpvSource::default().time_sample(
                r#"{"class":"TPV","mode":1,"time":"2026-01-01T00:00:00Z"}"#,
                0
            ),
            None
        );
        assert_eq!(
            TpvSource::default().time_sample(r#"{"class":"SKY"}"#, 0),
            None
        );
    }
}

#[cfg(test)]
mod calibrated_tests {
    use super::*;

    /// A static station (R-ITS-S, 6.2.9): its surveyed position, standing
    /// still, no heading, 95 % uncertainty.
    #[test]
    fn static_source() {
        let s = StaticSource::new(41.3851, 2.1734, Some(52.3)).with_uncertainty(0.05, 0.1);
        let m = s.measure(None);
        assert_eq!(
            (m.latitude_deg, m.longitude_deg, m.altitude_hae_m),
            (41.3851, 2.1734, Some(52.3))
        );
        assert_eq!(
            (m.speed_mps, m.heading_deg, m.vertical_speed_mps),
            (Some(0.0), None, Some(0.0))
        );
        assert_eq!(
            m.horizontal_uncertainty,
            Some(HorizontalUncertainty::Ellipse {
                semi_major_m: 0.05,
                semi_minor_m: 0.05,
                orientation_deg: 0.0
            })
        );
        assert_eq!(
            (m.vertical_uncertainty_m, m.level),
            (Some(0.1), ConfidenceLevel::Percent95)
        );
        assert_eq!(
            StaticSource::new(41.0, 2.0, None)
                .measure(None)
                .horizontal_uncertainty,
            None
        );
    }

    /// A receiver calibrated as 1σ, its estimates 1,5 × too small: PoTi gets
    /// ep* × 1,5 at 1σ.
    #[test]
    fn calibrated_receiver() {
        let tpv = r#"{"class":"TPV","mode":3,"lat":41.0,"lon":2.0,"epx":2.0,"epy":3.0,"epv":4.0,"eps":0.2,"epd":1.0}"#;
        let source = TpvSource::new(ConfidenceLevel::OneSigma, 1.5);
        let TpvReport::Fix(m) = source.report(tpv) else {
            panic!()
        };
        assert_eq!(m.level, ConfidenceLevel::OneSigma);
        assert_eq!(
            m.horizontal_uncertainty,
            Some(HorizontalUncertainty::Axes {
                east_m: 3.0,
                north_m: 4.5
            })
        );
        assert_eq!(
            (m.vertical_uncertainty_m, m.heading_uncertainty_deg),
            (Some(6.0), Some(1.5))
        );
        assert!((m.speed_uncertainty_mps.unwrap() - 0.3).abs() < 1e-12);
        assert_eq!(
            TpvSource::default().confidence_level(),
            ConfidenceLevel::Percent95PerAxis
        );
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! SI ↔ CDD (ETSI TS 102 894-2) encodings of the PoTi quantities, the one
//! place where PoTi values become message integers (inside PoTi they are SI).
//!
//! The rules follow the CDD definitions: values and confidences of the form
//! "n if the value is ≤ n × unit and > (n − 1) × unit" round **up** (e.g. a
//! 3,211 m semi-axis is 322 cm); latitude, longitude and angles round to the
//! nearest unit; every type has its "unavailable" (and where defined
//! "out of range") code. `None` stands for "unavailable" in both directions.
//!
//! Mirrors `flexstack/facilities/poti/units.py`.

/// Tolerance against binary floating point (e.g. 0,07 / 0,01 = 7,000000000000001).
const EPS: f64 = 1e-9;

fn ceil_units(value: f64, unit: f64) -> f64 {
    (value / unit - EPS).ceil()
}

// ── Latitude / Longitude (0,1 µdeg) ─────────────────────────────────────────

pub const LATITUDE_UNAVAILABLE: i32 = 900_000_001;
pub const LONGITUDE_UNAVAILABLE: i32 = 1_800_000_001;

/// Latitude (CDD, 10⁻⁷ degree).
pub fn latitude(deg: Option<f64>) -> i32 {
    match deg {
        Some(d) => (d * 1e7).round().clamp(-900_000_000.0, 900_000_000.0) as i32,
        None => LATITUDE_UNAVAILABLE,
    }
}

/// Longitude (CDD, 10⁻⁷ degree), normalised to (−180°, 180°]; −1 800 000 000
/// is not used.
pub fn longitude(deg: Option<f64>) -> i32 {
    match deg {
        Some(d) => {
            let v = ((d * 1e7).round() as i64 + 1_800_000_000).rem_euclid(3_600_000_000)
                - 1_800_000_000;
            if v == -1_800_000_000 {
                1_800_000_000
            } else {
                v as i32
            }
        }
        None => LONGITUDE_UNAVAILABLE,
    }
}

pub fn latitude_deg(value: i32) -> Option<f64> {
    (value != LATITUDE_UNAVAILABLE).then(|| f64::from(value) / 1e7)
}

pub fn longitude_deg(value: i32) -> Option<f64> {
    (value != LONGITUDE_UNAVAILABLE).then(|| f64::from(value) / 1e7)
}

// ── Altitude (0,01 m) and AltitudeConfidence ───────────────────────────────

pub const ALTITUDE_UNAVAILABLE: i32 = 800_001;

/// AltitudeValue (CDD, 0,01 m): −100 000 at or below −1 000 m, 800 000 above
/// 7 999,99 m.
pub fn altitude(m: Option<f64>) -> i32 {
    match m {
        None => ALTITUDE_UNAVAILABLE,
        Some(a) if a <= -1000.0 => -100_000,
        Some(a) if a > 7999.99 => 800_000,
        Some(a) => (ceil_units(a, 0.01) as i32).clamp(-99_999, 799_999),
    }
}

pub fn altitude_m(value: i32) -> Option<f64> {
    (value != ALTITUDE_UNAVAILABLE).then(|| f64::from(value) / 100.0)
}

/// Upper bounds (m) of AltitudeConfidence 0 (`alt-000-01`) to 13 (`alt-200-00`).
const ALTITUDE_CONFIDENCE_BOUNDS: [f64; 14] = [
    0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0,
];
pub const ALTITUDE_CONFIDENCE_OUT_OF_RANGE: u8 = 14;
pub const ALTITUDE_CONFIDENCE_UNAVAILABLE: u8 = 15;

/// AltitudeConfidence (CDD enumeration) of a 95 % confidence value in metres.
pub fn altitude_confidence(m: Option<f64>) -> u8 {
    match m {
        None => ALTITUDE_CONFIDENCE_UNAVAILABLE,
        Some(c) => ALTITUDE_CONFIDENCE_BOUNDS
            .iter()
            .position(|&bound| c <= bound + EPS)
            .map_or(ALTITUDE_CONFIDENCE_OUT_OF_RANGE, |i| i as u8),
    }
}

/// Upper bound (m) of an AltitudeConfidence; `None` for out of range / unavailable.
pub fn altitude_confidence_m(value: u8) -> Option<f64> {
    ALTITUDE_CONFIDENCE_BOUNDS.get(value as usize).copied()
}

// ── Position confidence ellipse ─────────────────────────────────────────────

pub const SEMI_AXIS_LENGTH_OUT_OF_RANGE: u16 = 4094;
pub const SEMI_AXIS_LENGTH_UNAVAILABLE: u16 = 4095;

/// SemiAxisLength (CDD, 0,01 m; 0 is not used; 4094 above 40,93 m).
pub fn semi_axis_length(m: Option<f64>) -> u16 {
    match m {
        None => SEMI_AXIS_LENGTH_UNAVAILABLE,
        Some(c) if c > 40.93 + EPS => SEMI_AXIS_LENGTH_OUT_OF_RANGE,
        Some(c) => (ceil_units(c, 0.01) as u16).max(1),
    }
}

/// Upper bound (m) of a SemiAxisLength; `None` for out of range / unavailable.
pub fn semi_axis_length_m(value: u16) -> Option<f64> {
    (1..SEMI_AXIS_LENGTH_OUT_OF_RANGE)
        .contains(&value)
        .then(|| f64::from(value) / 100.0)
}

// ── Angles: Wgs84AngleValue / HeadingValue (0,1°) ──────────────────────────

pub const ANGLE_UNAVAILABLE: u16 = 3601;

/// Wgs84AngleValue / HeadingValue (CDD, 0,1° from WGS84 North, clockwise; 3600
/// is not used: 359,95° and above become 0).
pub fn wgs84_angle(deg: Option<f64>) -> u16 {
    match deg {
        Some(d) => ((d.rem_euclid(360.0) * 10.0).round() as u16) % 3600,
        None => ANGLE_UNAVAILABLE,
    }
}

/// HeadingValue (same encoding as [`wgs84_angle`]).
pub fn heading_value(deg: Option<f64>) -> u16 {
    wgs84_angle(deg)
}

pub fn angle_deg(value: u16) -> Option<f64> {
    (value < 3600).then(|| f64::from(value) / 10.0)
}

// ── IEEE 1609.2 Elevation (generationLocation) ─────────────────────────────

/// The "unknown" Elevation of IEEE 1609.2-2012. Not sent any more: under
/// IEEE 1609.2-2016 (TS 103 097 V2) it reads as +5 734,5 m.
pub const ELEVATION_LEGACY_UNKNOWN: u16 = 0xF000;

/// Elevation sent when no altitude has ever been known: 0 m above the WGS84
/// ellipsoid. IEEE 1609.2-2016 has no "unknown" Elevation, so every value
/// claims a height; this one is in range and no further from the truth than
/// any other.
pub const ELEVATION_NO_ALTITUDE: u16 = 4095;

/// IEEE 1609.2-2016 Elevation (Uint16): decimetres above −409,5 m, i.e.
/// −409,5 m … 6 143,9 m → 0 … 65 534 (rounded to the nearest decimetre);
/// [`ELEVATION_NO_ALTITUDE`] without altitude (the GN router keeps the last
/// known one, so this is only before any).
pub fn elevation_1609(altitude_m: Option<f64>) -> u16 {
    match altitude_m {
        Some(a) => ((a + 409.5) * 10.0).round().clamp(0.0, 65_534.0) as u16,
        None => ELEVATION_NO_ALTITUDE,
    }
}

// ── Speed (0,01 m/s) and confidences ───────────────────────────────────────

pub const SPEED_VALUE_UNAVAILABLE: u16 = 16_383;
pub const CONFIDENCE_OUT_OF_RANGE: u8 = 126;
pub const CONFIDENCE_UNAVAILABLE: u8 = 127;

/// SpeedValue (CDD, 0,01 m/s; 0 in standstill, 16 382 above 163,81 m/s).
pub fn speed_value(mps: Option<f64>) -> u16 {
    match mps {
        None => SPEED_VALUE_UNAVAILABLE,
        Some(v) if v <= 0.0 => 0,
        Some(v) if v > 163.81 + EPS => 16_382,
        Some(v) => (ceil_units(v, 0.01) as u16).clamp(1, 16_381),
    }
}

pub fn speed_mps(value: u16) -> Option<f64> {
    (value != SPEED_VALUE_UNAVAILABLE).then(|| f64::from(value) / 100.0)
}

/// SpeedConfidence (CDD, 0,01 m/s at 95 %; 126 above 1,25 m/s).
pub fn speed_confidence(mps: Option<f64>) -> u8 {
    confidence_1_to_125(mps, 0.01)
}

/// HeadingConfidence / Wgs84AngleConfidence (CDD, 0,1° at 95 %; 126 above 12,5°).
pub fn heading_confidence(deg: Option<f64>) -> u8 {
    confidence_1_to_125(deg, 0.1)
}

fn confidence_1_to_125(value: Option<f64>, unit: f64) -> u8 {
    match value {
        None => CONFIDENCE_UNAVAILABLE,
        Some(c) if c > 125.0 * unit + EPS => CONFIDENCE_OUT_OF_RANGE,
        Some(c) => (ceil_units(c, unit) as u8).max(1),
    }
}

/// Upper bound of a SpeedConfidence (m/s) or HeadingConfidence (°);
/// `None` for out of range / unavailable.
pub fn confidence_value(value: u8, unit: f64) -> Option<f64> {
    (1..CONFIDENCE_OUT_OF_RANGE)
        .contains(&value)
        .then(|| f64::from(value) * unit)
}

// ── Release 2 quantities (EN 302 890-2 6.1, 6.3.2.5) ───────────────────────

pub const YAW_RATE_UNAVAILABLE: i16 = 32_767;

/// YawRateValue (CDD, 0,01 °/s, positive anticlockwise i.e. to the left;
/// ±32 766 beyond ±327,65 °/s).
pub fn yaw_rate_value(dps: Option<f64>) -> i16 {
    match dps {
        None => YAW_RATE_UNAVAILABLE,
        Some(v) => ceil_units(v, 0.01).clamp(-32_766.0, 32_766.0) as i16,
    }
}

pub fn yaw_rate_dps(value: i16) -> Option<f64> {
    (value != YAW_RATE_UNAVAILABLE).then(|| f64::from(value) / 100.0)
}

/// Upper bounds (°/s) of YawRateConfidence 0 (`degSec-000-01`) to 6 (`degSec-100-00`).
const YAW_RATE_CONFIDENCE_BOUNDS: [f64; 7] = [0.01, 0.05, 0.1, 1.0, 5.0, 10.0, 100.0];
pub const YAW_RATE_CONFIDENCE_OUT_OF_RANGE: u8 = 7;
pub const YAW_RATE_CONFIDENCE_UNAVAILABLE: u8 = 8;

/// YawRateConfidence (CDD enumeration) of a 95 % confidence value in °/s.
pub fn yaw_rate_confidence(dps: Option<f64>) -> u8 {
    bounded_enum(
        dps,
        &YAW_RATE_CONFIDENCE_BOUNDS,
        YAW_RATE_CONFIDENCE_OUT_OF_RANGE,
        YAW_RATE_CONFIDENCE_UNAVAILABLE,
    )
}

pub const ACCELERATION_UNAVAILABLE: i16 = 161;

/// AccelerationValue (CDD, 0,1 m/s²; −160 at or below −16 m/s², 160 above
/// 15,9 m/s²).
pub fn acceleration_value(mps2: Option<f64>) -> i16 {
    match mps2 {
        None => ACCELERATION_UNAVAILABLE,
        Some(a) if a <= -16.0 => -160,
        Some(a) if a > 15.9 + EPS => 160,
        Some(a) => ceil_units(a, 0.1).clamp(-159.0, 159.0) as i16,
    }
}

pub fn acceleration_mps2(value: i16) -> Option<f64> {
    (value != ACCELERATION_UNAVAILABLE).then(|| f64::from(value) / 10.0)
}

pub const ACCELERATION_CONFIDENCE_OUT_OF_RANGE: u8 = 101;
pub const ACCELERATION_CONFIDENCE_UNAVAILABLE: u8 = 102;

/// AccelerationConfidence (CDD, 0,1 m/s² at 95 %; 0 is not used; 101 above
/// 10 m/s²).
pub fn acceleration_confidence(mps2: Option<f64>) -> u8 {
    match mps2 {
        None => ACCELERATION_CONFIDENCE_UNAVAILABLE,
        Some(c) if c > 10.0 + EPS => ACCELERATION_CONFIDENCE_OUT_OF_RANGE,
        Some(c) => (ceil_units(c, 0.1) as u8).max(1),
    }
}

pub const CURVATURE_UNAVAILABLE: i16 = 1023;

/// CurvatureValue (CDD, 1 / radius × 10 000, positive to the left; −1023
/// below −1023, 1022 above 1021).
pub fn curvature_value(per_m: Option<f64>) -> i16 {
    match per_m {
        None => CURVATURE_UNAVAILABLE,
        Some(k) => {
            let v = k * 10_000.0;
            if v < -1023.0 {
                -1023
            } else if v > 1021.0 + EPS {
                1022
            } else {
                ceil_units(v, 1.0).clamp(-1022.0, 1021.0) as i16
            }
        }
    }
}

pub fn curvature_per_m(value: i16) -> Option<f64> {
    (value != CURVATURE_UNAVAILABLE).then(|| f64::from(value) / 10_000.0)
}

/// Upper bounds (m⁻¹) of CurvatureConfidence 0 (`onePerMeter-0-00002`) to 5
/// (`onePerMeter-0-1`).
const CURVATURE_CONFIDENCE_BOUNDS: [f64; 6] = [0.000_02, 0.000_1, 0.000_5, 0.002, 0.01, 0.1];
pub const CURVATURE_CONFIDENCE_OUT_OF_RANGE: u8 = 6;
pub const CURVATURE_CONFIDENCE_UNAVAILABLE: u8 = 7;

/// CurvatureConfidence (CDD enumeration) of a 95 % confidence value in m⁻¹.
pub fn curvature_confidence(per_m: Option<f64>) -> u8 {
    bounded_enum(
        per_m,
        &CURVATURE_CONFIDENCE_BOUNDS,
        CURVATURE_CONFIDENCE_OUT_OF_RANGE,
        CURVATURE_CONFIDENCE_UNAVAILABLE,
    )
}

/// CurvatureCalculationMode (CDD): 0 yawRateUsed, 1 yawRateNotUsed, 2 unavailable.
pub fn curvature_calculation_mode(from_yaw_rate: Option<bool>) -> u8 {
    match from_yaw_rate {
        Some(true) => 0,
        Some(false) => 1,
        None => 2,
    }
}

/// DriveDirection (CDD): 0 forward, 1 backward, 2 unavailable.
pub fn drive_direction(backward: Option<bool>) -> u8 {
    match backward {
        Some(false) => 0,
        Some(true) => 1,
        None => 2,
    }
}

/// The index of the first bound ≥ `value` (CDD confidence enumerations).
fn bounded_enum(value: Option<f64>, bounds: &[f64], out_of_range: u8, unavailable: u8) -> u8 {
    match value {
        None => unavailable,
        Some(c) => bounds
            .iter()
            .position(|&bound| c <= bound + EPS)
            .map_or(out_of_range, |i| i as u8),
    }
}

/// CartesianAngleValue (CDD, 0,1°, counted positive in a right-hand local
/// frame, 0 … 3599: "≤ n × 0,1° and > (n − 1) × 0,1°", rounding up; negative
/// angles wrap, e.g. a roll of −2° is 3580; 3601 unavailable). Its confidence
/// is an AngleConfidence, encoded as [`heading_confidence`].
pub fn cartesian_angle(deg: Option<f64>) -> u16 {
    match deg {
        Some(d) => (ceil_units(d.rem_euclid(360.0), 0.1) as u16) % 3600,
        None => ANGLE_UNAVAILABLE,
    }
}

// ── Relative positions (5.4.4; DeltaReferencePosition, e.g. DENM traces) ─────

pub const DELTA_LATITUDE_LONGITUDE_UNAVAILABLE: i32 = 131_072;
pub const DELTA_ALTITUDE_UNAVAILABLE: i16 = 12_800;

/// DeltaLatitude / DeltaLongitude (CDD, 10⁻⁷ degree, nearest unit); offsets
/// beyond ±131 071 units (about ±1,46 km of latitude) are not representable
/// and give "unavailable".
pub fn delta_latitude_longitude(deg: Option<f64>) -> i32 {
    match deg.map(|d| (d * 1e7).round()) {
        Some(v) if v.abs() <= 131_071.0 => v as i32,
        _ => DELTA_LATITUDE_LONGITUDE_UNAVAILABLE,
    }
}

/// PathDeltaTime (CDD, 0,01 s, 1 … 65 535; rounded up, 0 becomes 1): the
/// travel time between two path points; `None` beyond 655,35 s.
pub fn path_delta_time(seconds: f64) -> Option<u16> {
    let n = ceil_units(seconds.max(0.0), 0.01).max(1.0);
    (n <= 65_535.0).then_some(n as u16)
}

/// DeltaAltitude (CDD, 0,01 m; −12 700 at or below −127 m, 12 799 at or above
/// 127,99 m).
pub fn delta_altitude(m: Option<f64>) -> i16 {
    match m {
        None => DELTA_ALTITUDE_UNAVAILABLE,
        Some(a) if a <= -127.0 => -12_700,
        Some(a) if a >= 127.99 - EPS => 12_799,
        Some(a) => ceil_units(a, 0.01).clamp(-12_699.0, 12_798.0) as i16,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latitude_longitude() {
        assert_eq!(latitude(Some(41.3851)), 413_851_000);
        assert_eq!(latitude(Some(-90.0)), -900_000_000);
        assert_eq!(latitude(None), LATITUDE_UNAVAILABLE);
        assert_eq!(longitude(Some(2.17341)), 21_734_100);
        assert_eq!(longitude(Some(-180.0)), 1_800_000_000, "-180° is not used");
        assert_eq!(longitude(Some(181.0)), -1_790_000_000);
        assert_eq!(longitude(None), LONGITUDE_UNAVAILABLE);
        assert_eq!(latitude_deg(413_851_000), Some(41.3851));
        assert_eq!(longitude_deg(LONGITUDE_UNAVAILABLE), None);
    }

    #[test]
    fn altitude_and_confidence() {
        assert_eq!(altitude(Some(52.3)), 5230);
        assert_eq!(altitude(Some(52.301)), 5231, "≤ n × 0,01 m: round up");
        assert_eq!(altitude(Some(-1000.0)), -100_000);
        assert_eq!(altitude(Some(8000.0)), 800_000);
        assert_eq!(altitude(None), ALTITUDE_UNAVAILABLE);
        assert_eq!(altitude_m(5230), Some(52.3));
        assert_eq!(altitude_confidence(Some(0.01)), 0);
        assert_eq!(altitude_confidence(Some(0.011)), 1);
        assert_eq!(altitude_confidence(Some(3.0)), 8); // alt-005-00
        assert_eq!(altitude_confidence(Some(200.0)), 13);
        assert_eq!(
            altitude_confidence(Some(200.1)),
            ALTITUDE_CONFIDENCE_OUT_OF_RANGE
        );
        assert_eq!(altitude_confidence(None), ALTITUDE_CONFIDENCE_UNAVAILABLE);
        assert_eq!(altitude_confidence_m(8), Some(5.0));
    }

    #[test]
    fn semi_axis_length_rules() {
        assert_eq!(semi_axis_length(Some(3.2)), 320);
        assert_eq!(semi_axis_length(Some(3.211)), 322, "≤ n × 0,01 m: round up");
        assert_eq!(semi_axis_length(Some(0.07)), 7, "no float artefact");
        assert_eq!(semi_axis_length(Some(0.0)), 1, "0 is not used");
        assert_eq!(semi_axis_length(Some(40.93)), 4093);
        assert_eq!(semi_axis_length(Some(40.94)), SEMI_AXIS_LENGTH_OUT_OF_RANGE);
        assert_eq!(semi_axis_length(None), SEMI_AXIS_LENGTH_UNAVAILABLE);
        assert_eq!(semi_axis_length_m(320), Some(3.2));
        assert_eq!(semi_axis_length_m(SEMI_AXIS_LENGTH_OUT_OF_RANGE), None);
    }

    #[test]
    fn angles() {
        assert_eq!(wgs84_angle(Some(90.0)), 900);
        assert_eq!(wgs84_angle(Some(-90.0)), 2700);
        assert_eq!(wgs84_angle(Some(359.96)), 0, "3600 is not used");
        assert_eq!(heading_value(None), ANGLE_UNAVAILABLE);
        assert_eq!(angle_deg(900), Some(90.0));
        assert_eq!(angle_deg(ANGLE_UNAVAILABLE), None);
    }

    #[test]
    fn elevation_1609_2016() {
        assert_eq!(elevation_1609(Some(-409.5)), 0);
        assert_eq!(elevation_1609(Some(0.0)), 4095);
        assert_eq!(elevation_1609(Some(52.3)), 4618);
        assert_eq!(elevation_1609(Some(6143.9)), 65_534);
        assert_eq!(elevation_1609(Some(9000.0)), 65_534);
        assert_eq!(elevation_1609(None), ELEVATION_NO_ALTITUDE);
        assert_eq!(
            ELEVATION_NO_ALTITUDE,
            elevation_1609(Some(0.0)),
            "0 m above the ellipsoid"
        );
    }

    #[test]
    fn speed_and_confidences() {
        assert_eq!(speed_value(Some(13.89)), 1389);
        assert_eq!(speed_value(Some(0.0)), 0, "standstill");
        assert_eq!(speed_value(Some(0.001)), 1);
        assert_eq!(speed_value(Some(200.0)), 16_382);
        assert_eq!(speed_value(None), SPEED_VALUE_UNAVAILABLE);
        assert_eq!(speed_confidence(Some(0.3)), 30);
        assert_eq!(speed_confidence(Some(0.0)), 1);
        assert_eq!(speed_confidence(Some(1.26)), CONFIDENCE_OUT_OF_RANGE);
        assert_eq!(speed_confidence(None), CONFIDENCE_UNAVAILABLE);
        assert_eq!(heading_confidence(Some(2.0)), 20);
        assert_eq!(heading_confidence(Some(12.51)), CONFIDENCE_OUT_OF_RANGE);
        assert_eq!(confidence_value(20, 0.1), Some(2.0));
        assert_eq!(confidence_value(CONFIDENCE_UNAVAILABLE, 0.1), None);
    }

    /// Release 2 quantities (6.3.2.5): values and 95 % confidences in CDD units.
    #[test]
    fn release_2_encodings() {
        assert_eq!(yaw_rate_value(Some(12.345)), 1235, "≤ n × 0,01 °/s: up");
        assert_eq!(yaw_rate_value(Some(-12.345)), -1234);
        assert_eq!(yaw_rate_value(Some(400.0)), 32_766);
        assert_eq!(yaw_rate_value(Some(-400.0)), -32_766);
        assert_eq!(yaw_rate_value(None), YAW_RATE_UNAVAILABLE);
        assert_eq!(yaw_rate_dps(1235), Some(12.35));
        assert_eq!(yaw_rate_confidence(Some(0.01)), 0);
        assert_eq!(yaw_rate_confidence(Some(0.5)), 3);
        assert_eq!(yaw_rate_confidence(Some(100.0)), 6);
        assert_eq!(
            yaw_rate_confidence(Some(101.0)),
            YAW_RATE_CONFIDENCE_OUT_OF_RANGE
        );
        assert_eq!(yaw_rate_confidence(None), YAW_RATE_CONFIDENCE_UNAVAILABLE);
        assert_eq!(acceleration_value(Some(0.25)), 3);
        assert_eq!(acceleration_value(Some(-0.25)), -2, "> (n − 1) × 0,1: up");
        assert_eq!(acceleration_value(Some(0.0)), 0);
        assert_eq!(acceleration_value(Some(-20.0)), -160);
        assert_eq!(acceleration_value(Some(16.0)), 160);
        assert_eq!(acceleration_value(None), ACCELERATION_UNAVAILABLE);
        assert_eq!(acceleration_mps2(3), Some(0.3));
        assert_eq!(acceleration_confidence(Some(0.01)), 1, "0 is not used");
        assert_eq!(acceleration_confidence(Some(0.35)), 4);
        assert_eq!(
            acceleration_confidence(Some(10.5)),
            ACCELERATION_CONFIDENCE_OUT_OF_RANGE
        );
        assert_eq!(
            acceleration_confidence(None),
            ACCELERATION_CONFIDENCE_UNAVAILABLE
        );
        assert_eq!(curvature_value(Some(0.01)), 100, "radius 100 m, left");
        assert_eq!(curvature_value(Some(-0.004)), -40, "radius 250 m, right");
        assert_eq!(curvature_value(Some(0.0)), 0);
        assert_eq!(curvature_value(Some(0.2)), 1022);
        assert_eq!(curvature_value(Some(-0.2)), -1023);
        assert_eq!(curvature_value(None), CURVATURE_UNAVAILABLE);
        assert_eq!(curvature_per_m(100), Some(0.01));
        assert_eq!(curvature_confidence(Some(0.000_02)), 0);
        assert_eq!(curvature_confidence(Some(0.001)), 3);
        assert_eq!(
            curvature_confidence(Some(0.2)),
            CURVATURE_CONFIDENCE_OUT_OF_RANGE
        );
        assert_eq!(curvature_confidence(None), CURVATURE_CONFIDENCE_UNAVAILABLE);
        assert_eq!(curvature_calculation_mode(Some(true)), 0);
        assert_eq!(curvature_calculation_mode(None), 2);
        assert_eq!(drive_direction(Some(true)), 1);
        assert_eq!(cartesian_angle(Some(2.05)), 21, "≤ n × 0,1°: up");
        assert_eq!(cartesian_angle(Some(-2.0)), 3580, "negative: wraps");
        assert_eq!(cartesian_angle(Some(359.99)), 0);
        assert_eq!(cartesian_angle(None), ANGLE_UNAVAILABLE);
    }

    /// DeltaReferencePosition components (5.4.4).
    #[test]
    fn delta_encodings() {
        assert_eq!(delta_latitude_longitude(Some(0.000_123_45)), 1235);
        assert_eq!(delta_latitude_longitude(Some(-0.013_107_1)), -131_071);
        assert_eq!(
            delta_latitude_longitude(Some(0.02)),
            DELTA_LATITUDE_LONGITUDE_UNAVAILABLE
        );
        assert_eq!(delta_altitude(Some(1.234)), 124);
        assert_eq!(delta_altitude(Some(-200.0)), -12_700);
        assert_eq!(delta_altitude(Some(130.0)), 12_799);
        assert_eq!(delta_altitude(None), DELTA_ALTITUDE_UNAVAILABLE);
        assert_eq!(path_delta_time(1.0), Some(100));
        assert_eq!(path_delta_time(0.0), Some(1), "0 is not used");
        assert_eq!(path_delta_time(0.011), Some(2), "up");
        assert_eq!(path_delta_time(655.35), Some(65_535));
        assert_eq!(path_delta_time(655.36), None);
    }
}

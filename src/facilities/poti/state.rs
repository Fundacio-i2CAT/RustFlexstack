// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Kinematic state and confidences of the PoTi entity (ETSI EN 302 890-2 V2.1.1
//! clauses 5.4.2, 6.1 and 6.3).
//!
//! SI units and degrees; confidences at 95 % (6.3.2), converted
//! from the level their source declares ([`ConfidenceLevel`]).
//!
//! Mirrors `flexstack/facilities/poti/state.py`.

use super::geometry::{RefPoint, StationType};
use super::time::ItsTimestamp;
use super::units;

/// 1D 95 % / 1σ: the 97,5 % quantile of the normal distribution.
pub const K_1D_95: f64 = 1.959_963_985;
/// 2D 95 % / 1σ: √χ²₂(0,95) = √(−2 ln 0,05).
pub const K_2D_95: f64 = 2.447_746_831;

/// Confidence level of the uncertainties a position source reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfidenceLevel {
    /// Standard deviations (1σ, normal errors).
    OneSigma,
    /// 95 % values per axis (marginal; e.g. gpsd `epx` / `epy`): a 2D ellipse
    /// built from them is scaled by K_2D_95 / K_1D_95 ≈ 1,249 to contain the
    /// position with 95 % probability.
    Percent95PerAxis,
    /// 95 % intervals, and 95 % ellipses for 2D quantities.
    Percent95,
}

impl ConfidenceLevel {
    /// A 1D uncertainty as a 95 % confidence value.
    pub fn interval_95(&self, value: f64) -> f64 {
        match self {
            ConfidenceLevel::OneSigma => value * K_1D_95,
            ConfidenceLevel::Percent95PerAxis | ConfidenceLevel::Percent95 => value,
        }
    }

    /// A semi-axis of a horizontal uncertainty as a semi-axis of the 95 % ellipse.
    pub fn ellipse_95(&self, semi_axis: f64) -> f64 {
        match self {
            ConfidenceLevel::OneSigma => semi_axis * K_2D_95,
            ConfidenceLevel::Percent95PerAxis => semi_axis * K_2D_95 / K_1D_95,
            ConfidenceLevel::Percent95 => semi_axis,
        }
    }
}

/// Horizontal position confidence ellipse at 95 % (6.3.2.1, CDD
/// PositionConfidenceEllipse). The semi-minor axis may exceed the semi-major
/// one (6.3.2.1 NOTE 1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PosConfidenceEllipse {
    pub semi_major_m: f64,
    pub semi_minor_m: f64,
    /// Orientation of the semi-major axis from WGS84 North, clockwise, [0, 360).
    pub orientation_deg: f64,
}

impl PosConfidenceEllipse {
    /// A circle of radius `r`.
    pub fn circle(r: f64) -> Self {
        Self {
            semi_major_m: r,
            semi_minor_m: r,
            orientation_deg: 0.0,
        }
    }

    /// The ellipse grown by `d` metres on both axes: a conservative bound of
    /// the sum with an error of at most `d` in any direction (6.3.1 allows any
    /// enclosing ellipse).
    pub fn inflated(&self, d: f64) -> Self {
        Self {
            semi_major_m: self.semi_major_m + d,
            semi_minor_m: self.semi_minor_m + d,
            orientation_deg: self.orientation_deg,
        }
    }

    /// CDD encoding: (semiMajorAxisLength, semiMinorAxisLength,
    /// semiMajorAxisOrientation).
    pub fn to_cdd(&self) -> (u16, u16, u16) {
        (
            units::semi_axis_length(Some(self.semi_major_m)),
            units::semi_axis_length(Some(self.semi_minor_m)),
            units::wgs84_angle(Some(self.orientation_deg)),
        )
    }
}

/// Confidences of a kinematic state, all at 95 % (6.3.2); `None`: unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct StateConfidence {
    pub horizontal: Option<PosConfidenceEllipse>,
    pub vertical_m: Option<f64>,
    pub speed_mps: Option<f64>,
    /// Interpreted modulo 360° (6.3.2.4).
    pub heading_deg: Option<f64>,
}

// ── Release 2 quantities (6.1, 6.3.2.5) ──────────────────────────────────────

/// Direction of travel relative to the vehicle's x axis (CDD DriveDirection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveDirection {
    Forward,
    Backward,
}

/// Vehicle orientation (6.1): the vehicle coordinate system (ISO 8855)
/// relative to the ground plane of the WGS84 ellipsoid. Differs from the
/// heading, which is the direction of the horizontal velocity (e.g. reversing,
/// sliding).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Attitude {
    /// vehicleOrientationAngle: the x axis from WGS84 North, clockwise, [0, 360).
    pub yaw_deg: f64,
    /// Angle between the ground plane and the x axis, positive nose down.
    pub pitch_deg: Option<f64>,
    /// Angle between the ground plane and the y axis, positive rolling right.
    pub roll_deg: Option<f64>,
}

/// Accelerations and rotational velocities in the vehicle coordinate system
/// (ISO 8855: x forward, y left, z up) at the centre of gravity of the empty
/// vehicle (6.1). Rotational velocities are the same at every
/// point of a rigid body; accelerations are taken as delivered for the centre
/// of gravity (the source's responsibility).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Dynamics {
    /// Positive forward (m/s²).
    pub longitudinal_acceleration_mps2: Option<f64>,
    /// Positive to the left (m/s²).
    pub lateral_acceleration_mps2: Option<f64>,
    /// Positive upwards (m/s²).
    pub vertical_acceleration_mps2: Option<f64>,
    /// About z, positive anticlockwise seen from above, i.e. turning left (°/s).
    pub yaw_rate_dps: Option<f64>,
    /// About y, positive nose down (°/s).
    pub pitch_rate_dps: Option<f64>,
    /// About x, positive rolling right (°/s).
    pub roll_rate_dps: Option<f64>,
}

/// Curvature of the movement of reference point 0 (6.1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Curvature {
    /// 1 / radius (m⁻¹) on the ellipsoid, positive for left turns.
    pub per_m: f64,
    /// Derived from the yaw rate (CDD CurvatureCalculationMode `yawRateUsed`).
    pub from_yaw_rate: bool,
}

/// Confidences of the release 2 quantities, at 95 % (6.3.2.5); in a
/// [`super::PositionMeasurement`], uncertainties at the measurement's level.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct MotionConfidence {
    pub yaw_deg: Option<f64>,
    pub pitch_deg: Option<f64>,
    pub roll_deg: Option<f64>,
    pub longitudinal_acceleration_mps2: Option<f64>,
    pub lateral_acceleration_mps2: Option<f64>,
    pub vertical_acceleration_mps2: Option<f64>,
    pub yaw_rate_dps: Option<f64>,
    pub pitch_rate_dps: Option<f64>,
    pub roll_rate_dps: Option<f64>,
    pub curvature_per_m: Option<f64>,
}

impl MotionConfidence {
    /// Every uncertainty as a 95 % confidence value (`level` → 95 %).
    pub fn to_95(&self, level: ConfidenceLevel) -> Self {
        let f = |v: Option<f64>| v.map(|v| level.interval_95(v));
        Self {
            yaw_deg: f(self.yaw_deg),
            pitch_deg: f(self.pitch_deg),
            roll_deg: f(self.roll_deg),
            longitudinal_acceleration_mps2: f(self.longitudinal_acceleration_mps2),
            lateral_acceleration_mps2: f(self.lateral_acceleration_mps2),
            vertical_acceleration_mps2: f(self.vertical_acceleration_mps2),
            yaw_rate_dps: f(self.yaw_rate_dps),
            pitch_rate_dps: f(self.pitch_rate_dps),
            roll_rate_dps: f(self.roll_rate_dps),
            curvature_per_m: f(self.curvature_per_m),
        }
    }
}

/// Orientation, accelerations, rotational velocities and curvature of a state
/// (release 2, all optional) with their confidences.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Motion {
    pub drive_direction: Option<DriveDirection>,
    pub attitude: Option<Attitude>,
    pub dynamics: Dynamics,
    pub curvature: Option<Curvature>,
    pub confidence: MotionConfidence,
}

/// Why a state is not reliable (6.1: PoTi detects unreliable information).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreliability {
    /// The position source reports no fix.
    NoFix,
    /// The state is older than the configured maximum age (ms).
    Stale { age_ms: u64 },
    /// The station clock error reaches pPoTiMaxTimeDiff (6.3.4).
    ClockAccuracy,
    /// The horizontal confidence exceeds the configured limit.
    ConfidenceLimit,
    /// Dead reckoning has lasted longer than the configured limit (ms; 6.1).
    DeadReckoningLimit { duration_ms: u64 },
    /// Reactivated and not validated yet by fresh measurements
    /// (5.4.2 NOTE 2).
    NotValidated,
}

/// The kinematic state of the ITS-S at reference point 0 (6.1, 6.2), at one
/// instant (`timestamp`, 6.1).
#[derive(Debug, Clone, PartialEq)]
pub struct KinematicState {
    /// Instant all fields refer to.
    pub timestamp: ItsTimestamp,
    /// Acquisition time of the measurement the state comes from; differs from
    /// `timestamp` for a predicted state ([`super::Poti::state_at`]).
    pub measured_at: ItsTimestamp,
    pub station_type: StationType,
    /// WGS84 latitude / longitude of reference point 0 (degrees).
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// Height above the WGS84 ellipsoid of reference point 0 (m), never MSL.
    pub altitude_m: Option<f64>,
    /// Length of the horizontal velocity vector (m/s).
    pub horizontal_speed_mps: Option<f64>,
    /// Positive upwards (m/s).
    pub vertical_speed_mps: Option<f64>,
    /// Orientation of the horizontal velocity vector from North, clockwise.
    pub heading_deg: Option<f64>,
    pub confidence: StateConfidence,
    /// Orientation, accelerations, rotational velocities and curvature
    /// (release 2), with their 95 % confidences.
    pub motion: Motion,
    /// `Some(since)` while the state is dead reckoned, i.e. not from a position
    /// fix (6.1): the acquisition time of the last fix.
    pub dead_reckoned_since: Option<ItsTimestamp>,
    /// The station's reference points (ID 0 first; Tables 1 and 4).
    pub ref_points: Vec<RefPoint>,
    /// `None` when reliable (evaluated when the state is handed out).
    pub unreliable: Option<Unreliability>,
}

impl KinematicState {
    pub fn is_reliable(&self) -> bool {
        self.unreliable.is_none()
    }

    /// A state of reference point 0 at `timestamp` with a position only.
    pub fn new(
        timestamp: ItsTimestamp,
        station_type: StationType,
        latitude_deg: f64,
        longitude_deg: f64,
    ) -> Self {
        Self {
            timestamp,
            measured_at: timestamp,
            station_type,
            latitude_deg,
            longitude_deg,
            altitude_m: None,
            horizontal_speed_mps: None,
            vertical_speed_mps: None,
            heading_deg: None,
            confidence: StateConfidence::default(),
            motion: Motion::default(),
            dead_reckoned_since: None,
            ref_points: Vec::new(),
            unreliable: None,
        }
    }

    /// Orientation of the vehicle's x axis (degrees from North, clockwise):
    /// the attitude's vehicleOrientationAngle when known, otherwise the heading,
    /// reversed when driving backwards (6.1: orientation ≠ heading).
    pub fn orientation_deg(&self) -> Option<f64> {
        orientation_deg(&self.motion, self.heading_deg)
    }

    /// NF-SAP view (EN 302 890-2 Table 2): what the networking & transport
    /// layer (GeoNetworking) gets.
    pub fn network_position(&self) -> NetworkPosition {
        NetworkPosition {
            timestamp: self.timestamp,
            latitude_deg: self.latitude_deg,
            longitude_deg: self.longitude_deg,
            horizontal: self.confidence.horizontal,
            speed_mps: self.horizontal_speed_mps,
            heading_deg: self.heading_deg,
            reliable: self.is_reliable(),
        }
    }

    /// SF-SAP view (EN 302 890-2 Table 3): what the security entity gets.
    pub fn security_position(&self) -> SecurityPosition {
        SecurityPosition {
            timestamp: self.timestamp,
            latitude_deg: self.latitude_deg,
            longitude_deg: self.longitude_deg,
            altitude_m: self.altitude_m,
        }
    }
}

/// Orientation of the vehicle's x axis from a [`Motion`] and a heading: the
/// attitude's yaw, else the heading (+180° when driving backwards).
pub fn orientation_deg(motion: &Motion, heading_deg: Option<f64>) -> Option<f64> {
    if let Some(a) = motion.attitude {
        return Some(a.yaw_deg.rem_euclid(360.0));
    }
    heading_deg.map(|h| match motion.drive_direction {
        Some(DriveDirection::Backward) => (h + 180.0).rem_euclid(360.0),
        _ => h,
    })
}

/// NF-SAP data (EN 302 890-2 Table 2): timestamp, latitude, longitude and the
/// horizontal position confidence (mandatory); speed and heading added for the
/// GeoNetworking long position vector.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NetworkPosition {
    pub timestamp: ItsTimestamp,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub horizontal: Option<PosConfidenceEllipse>,
    pub speed_mps: Option<f64>,
    pub heading_deg: Option<f64>,
    pub reliable: bool,
}

impl NetworkPosition {
    /// GeoNetworking position accuracy indicator (ETSI EN 302 636-4-1): set when
    /// the semi-major confidence is below `itsGnPaiInterval / 2`. The larger axis
    /// is used, as PoTi allows the semi-minor axis to exceed the semi-major one
    /// (EN 302 890-2 6.3.2.1 NOTE 1). Unset without confidence or when the state
    /// is unreliable.
    pub fn pai(&self, its_gn_pai_interval_m: f64) -> bool {
        self.reliable
            && self
                .horizontal
                .is_some_and(|e| e.semi_major_m.max(e.semi_minor_m) < its_gn_pai_interval_m / 2.0)
    }
}

/// SF-SAP data (EN 302 890-2 Table 3): timestamp, latitude, longitude
/// (mandatory) and altitude (optional), e.g. for the IEEE 1609.2
/// `generationTime` / `generationLocation`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SecurityPosition {
    pub timestamp: ItsTimestamp,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inputs at other confidence levels become 95 % values (6.3.1–6.3.2).
    #[test]
    fn confidence_levels() {
        assert!((ConfidenceLevel::OneSigma.interval_95(1.0) - 1.96).abs() < 1e-3);
        assert_eq!(ConfidenceLevel::Percent95.interval_95(2.5), 2.5);
        assert_eq!(ConfidenceLevel::Percent95PerAxis.interval_95(2.5), 2.5);
        assert!((ConfidenceLevel::OneSigma.ellipse_95(1.0) - 2.4477).abs() < 1e-4);
        assert!((ConfidenceLevel::Percent95PerAxis.ellipse_95(1.0) - 1.2489).abs() < 1e-4);
        assert_eq!(ConfidenceLevel::Percent95.ellipse_95(3.0), 3.0);
        // √χ²₂(0,95) = √(−2 ln 0,05)
        assert!((K_2D_95 - (-2.0 * 0.05f64.ln()).sqrt()).abs() < 1e-9);
    }

    #[test]
    fn ellipse_inflation_and_encoding() {
        let e = PosConfidenceEllipse {
            semi_major_m: 3.2,
            semi_minor_m: 1.0,
            orientation_deg: 45.0,
        };
        let grown = e.inflated(0.5);
        assert_eq!((grown.semi_major_m, grown.semi_minor_m), (3.7, 1.5));
        assert_eq!(e.to_cdd(), (320, 100, 450));
        assert_eq!(PosConfidenceEllipse::circle(2.0).to_cdd(), (200, 200, 0));
    }
}

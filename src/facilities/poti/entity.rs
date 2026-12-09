// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! The PoTi entity of one ITS-S (ETSI EN 302 890-2 V2.1.1 clauses 5.4, 5.5, 6).
//!
//! [`Poti::update`] turns a source measurement into the kinematic state of
//! reference point 0:
//! 1. uncertainties of the source → 95 % confidences ([`ConfidenceLevel`]);
//! 2. adding the station clock error × speed (6.3.4: the clock accuracy is
//!    taken into account; an unknown accuracy counts as pPoTiMaxTimeDiff);
//! 3. adding the lever arm × orientation confidence of the antenna → reference
//!    shift (the orientation is the attitude's yaw, else the heading reversed
//!    when driving backwards: 6.1, orientation ≠ heading);
//! 4. antenna → reference point 0 ([`StationGeometry::antenna_to_reference`]);
//! 5. release 2 quantities (attitude, accelerations, rotational velocities) at
//!    95 %, and the curvature: from the source, else yaw rate / speed, else the
//!    heading change between fixes (6.1, 6.3.2.5).
//!
//! Release 2 functions: dead reckoning with motion sensors
//! ([`Poti::update_motion`], reliable while the confidence stays within
//! `max_dead_reckoning_confidence_m`, 6.1), validation after reactivation
//! ([`Poti::reactivate`], 5.4.2 NOTE 2)
//! and configuration through the management entity ([`Poti::configure`],
//! MF-SAP).
//!
//! Inflations are added to both ellipse axes: a conservative bound, which
//! clause 6.3.1 allows ("any more conservative confidence would also be a valid
//! confidence").
//!
//! The state is handed out by [`Poti::latest`] / [`Poti::state_at`] (on
//! request) and to subscribers on every update (on trigger), 5.5.1. Its
//! reliability is evaluated at that moment ([`Unreliability`]).
//!
//! Mirrors `flexstack/facilities/poti/entity.py`.

use std::f64::consts::PI;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use super::geodesy::{distance_m, offset_position};
use super::geometry::{GeometryError, StationGeometry};
use super::source::{HorizontalUncertainty, MotionMeasurement, PositionMeasurement};
use super::state::{
    orientation_deg, Curvature, DriveDirection, KinematicState, Motion, PosConfidenceEllipse,
    StateConfidence, Unreliability,
};
use super::time::{ClockAccuracy, ItsTimestamp, MaxTimeDiff, StationClock, P_POTI_MAX_TIME_DIFF};

/// Below this speed the curvature is not derived (m/s): 1 / radius from a yaw
/// rate or a heading change is ill-conditioned when standing.
pub const CURVATURE_MIN_SPEED_MPS: f64 = 1.0;
/// Shortest path between two fixes from which a curvature is derived (m).
pub const CURVATURE_MIN_DISTANCE_M: f64 = 1.0;
/// Longest gap between two fixes from which a curvature is derived.
pub const CURVATURE_MAX_GAP: Duration = Duration::from_secs(1);

/// Default of [`PotiConfig::max_dead_reckoning_confidence_m`]: the largest CDD
/// SemiAxisLength (40,93 m).
pub const MAX_DEAD_RECKONING_CONFIDENCE_M: f64 = 40.93;

/// Configuration of a PoTi entity (MF-SAP, 5.5.3: implementation specific).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PotiConfig {
    /// A state older than this is unreliable (6.1).
    pub max_age: Duration,
    /// pPoTiMaxTimeDiff the station is held to (6.3.4).
    pub max_time_diff: MaxTimeDiff,
    /// A state whose horizontal semi-major confidence exceeds this is
    /// unreliable (m); `None`: no limit.
    pub max_horizontal_confidence_m: Option<f64>,
    /// A dead-reckoned state (6.1) is reliable while its horizontal 95 %
    /// confidence (larger semi-axis) is at most this (m). Default: 40,93 m, the
    /// largest confidence a CAM / DENM SemiAxisLength can carry; beyond it the
    /// messages can only say "out of range".
    pub max_dead_reckoning_confidence_m: f64,
    /// Optional time limit after the last position fix for a dead-reckoned
    /// state to stay reliable; `None`: bounded by the confidence only.
    pub max_dead_reckoning: Option<Duration>,
    /// Consecutive consistent fixes needed to validate the state after a
    /// reactivation (5.4.2 NOTE 2).
    pub reactivation_fixes: u32,
}

impl Default for PotiConfig {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(1),
            max_time_diff: MaxTimeDiff::default(),
            max_horizontal_confidence_m: None,
            max_dead_reckoning_confidence_m: MAX_DEAD_RECKONING_CONFIDENCE_M,
            max_dead_reckoning: None,
            reactivation_fixes: 2,
        }
    }
}

/// The Position and Time management entity of an ITS-S.
pub struct Poti {
    geometry: StationGeometry,
    clock: Arc<dyn StationClock>,
    config: PotiConfig,
    state: Option<KinematicState>,
    /// The state of the last position fix (curvature from heading changes).
    last_fix: Option<KinematicState>,
    no_fix: bool,
    /// Last known orientation, for the reference shift at standstill.
    last_orientation_deg: Option<f64>,
    /// After a reactivation: consistent fixes seen so far (5.4.2).
    validation: Option<u32>,
    subscribers: Vec<Sender<KinematicState>>,
}

impl Poti {
    /// A PoTi entity for a station of `geometry`, timed by `clock`.
    pub fn new(
        geometry: StationGeometry,
        clock: Arc<dyn StationClock>,
        config: PotiConfig,
    ) -> Result<Self, GeometryError> {
        geometry.validate()?;
        Ok(Self {
            geometry,
            clock,
            config,
            state: None,
            last_fix: None,
            no_fix: false,
            last_orientation_deg: None,
            validation: None,
            subscribers: Vec::new(),
        })
    }

    pub fn geometry(&self) -> &StationGeometry {
        &self.geometry
    }

    pub fn clock(&self) -> &Arc<dyn StationClock> {
        &self.clock
    }

    /// The current configuration (MF-SAP, 5.5.3).
    pub fn config(&self) -> PotiConfig {
        self.config
    }

    /// Reconfigure the entity through the management entity (MF-SAP, 5.5.3;
    /// implementation specific). Applies from the next state handed out.
    pub fn configure(&mut self, config: PotiConfig) {
        self.config = config;
    }

    /// Receive every new state (5.5.1, provision on trigger).
    pub fn subscribe(&mut self) -> Receiver<KinematicState> {
        let (tx, rx) = mpsc::channel();
        self.subscribers.push(tx);
        rx
    }

    /// The source reports no fix: the last state is unreliable
    /// ([`Unreliability::NoFix`]) until the next fix or the next dead-reckoned
    /// state from the motion sensors ([`Self::update_motion`], 6.1). PoTi
    /// does not extrapolate without sensors: a receiver can do that from the
    /// last state it got, with its timestamp and confidences.
    pub fn report_no_fix(&mut self) {
        self.no_fix = true;
    }

    /// The system the ITS-S is part of is reactivated (5.4.2 NOTE 2;
    /// PoTi may have kept running meanwhile): the state is provided as
    /// [`Unreliability::NotValidated`] until `reactivation_fixes` consecutive
    /// fresh fixes, each meeting the clock and confidence requirements and
    /// consistent with the prediction from the previous one, have validated it.
    pub fn reactivate(&mut self) {
        self.validation = Some(0);
    }

    /// Process a position measurement; returns the new state (also sent to
    /// subscribers).
    pub fn update(&mut self, m: PositionMeasurement) -> KinematicState {
        self.no_fix = false;
        let timestamp = m.time.unwrap_or_else(|| self.clock.now());
        let orientation = orientation_deg(&m.motion, m.heading_deg);
        if orientation.is_some() {
            self.last_orientation_deg = orientation;
        }
        let confidence = self.confidence_of(&m);
        let (lat, lon, alt) = match orientation.or(self.last_orientation_deg) {
            Some(o) => self.geometry.antenna_to_reference(
                m.latitude_deg,
                m.longitude_deg,
                m.altitude_hae_m,
                o,
            ),
            // Unknown orientation: the antenna position, with the lever arm in
            // the confidence (confidence_of).
            None => (
                m.latitude_deg,
                m.longitude_deg,
                m.altitude_hae_m.map(|a| a - self.geometry.antenna.2),
            ),
        };
        let mut motion = m.motion;
        motion.confidence = m.motion.confidence.to_95(m.level);
        let mut state = KinematicState {
            timestamp,
            measured_at: timestamp,
            station_type: self.geometry.station_type,
            latitude_deg: lat,
            longitude_deg: lon,
            altitude_m: alt,
            horizontal_speed_mps: m.speed_mps,
            vertical_speed_mps: m.vertical_speed_mps,
            heading_deg: m.heading_deg,
            confidence,
            motion,
            dead_reckoned_since: None,
            ref_points: self.geometry.ref_points(),
            unreliable: None,
        };
        if state.motion.curvature.is_none() {
            let (curvature, conf) = curvature_from_yaw_rate(&state)
                .or_else(|| {
                    self.last_fix
                        .as_ref()
                        .and_then(|p| curvature_from_headings(p, &state))
                })
                .map_or((None, None), |(c, conf)| (Some(c), conf));
            state.motion.curvature = curvature;
            state.motion.confidence.curvature_per_m = conf;
        }
        self.validate(&state);
        self.last_fix = Some(state.clone());
        self.publish(state)
    }

    /// Dead reckoning with the motion sensors (6.1): the state is
    /// advanced from the last one to the measurement's time with its speed and
    /// yaw rate (constant turn rate), its confidences grown accordingly, and
    /// handed out like a fix, timestamped with the sensors' acquisition time.
    /// It stays reliable while its confidence is within
    /// `max_dead_reckoning_confidence_m` (and `max_dead_reckoning`, if set).
    /// `None` before the first fix.
    pub fn update_motion(&mut self, m: MotionMeasurement) -> Option<KinematicState> {
        let mut s = self.state.clone()?;
        let t = m.time.unwrap_or_else(|| self.clock.now());
        let since = s.dead_reckoned_since.unwrap_or(s.measured_at);
        if let Some(v) = m.speed_mps {
            s.horizontal_speed_mps = Some(v);
            s.confidence.speed_mps = m.speed_uncertainty_mps.map(|u| m.level.interval_95(u));
        }
        let sensed = Motion {
            confidence: m.motion.confidence.to_95(m.level),
            ..m.motion
        };
        if sensed.drive_direction.is_some() {
            s.motion.drive_direction = sensed.drive_direction;
        }
        if sensed.attitude.is_some() {
            s.motion.attitude = sensed.attitude;
            s.motion.confidence.yaw_deg = sensed.confidence.yaw_deg;
            s.motion.confidence.pitch_deg = sensed.confidence.pitch_deg;
            s.motion.confidence.roll_deg = sensed.confidence.roll_deg;
        }
        s.motion.dynamics = sensed.dynamics;
        if sensed.dynamics.yaw_rate_dps.is_none() {
            // Without a yaw rate the heading is not tracked: its error is unbounded.
            s.confidence.heading_deg = None;
        }
        let c = sensed.confidence;
        s.motion.confidence.longitudinal_acceleration_mps2 = c.longitudinal_acceleration_mps2;
        s.motion.confidence.lateral_acceleration_mps2 = c.lateral_acceleration_mps2;
        s.motion.confidence.vertical_acceleration_mps2 = c.vertical_acceleration_mps2;
        s.motion.confidence.yaw_rate_dps = c.yaw_rate_dps;
        s.motion.confidence.pitch_rate_dps = c.pitch_rate_dps;
        s.motion.confidence.roll_rate_dps = c.roll_rate_dps;
        let (curvature, conf) =
            curvature_from_yaw_rate(&s).map_or((None, None), |(c, conf)| (Some(c), conf));
        s.motion.curvature = curvature;
        s.motion.confidence.curvature_per_m = conf;
        let mut s = propagate(s, t);
        s.measured_at = t;
        s.dead_reckoned_since = Some(since);
        Some(self.publish(s))
    }

    /// The current state (5.5.1, provision on request), `None` before the
    /// first measurement.
    pub fn latest(&self) -> Option<KinematicState> {
        self.state.clone().map(|s| self.with_reliability(s))
    }

    /// The state predicted at `t` (6.1): moved along the heading at
    /// constant speed, turning at the yaw rate when known; the horizontal
    /// confidence grown by |Δt| × (speed confidence + speed × heading
    /// confidence in rad), the heading confidence by |Δt| × yaw rate
    /// confidence (speed and 1 rad when a confidence is unknown).
    pub fn state_at(&self, t: ItsTimestamp) -> Option<KinematicState> {
        let s = self.state.clone()?;
        Some(self.with_reliability(propagate(s, t)))
    }

    /// Store `state`, evaluate its reliability and send it to the subscribers.
    fn publish(&mut self, state: KinematicState) -> KinematicState {
        self.state = Some(state);
        let out = self.with_reliability(self.state.clone().expect("just set"));
        self.subscribers.retain(|tx| tx.send(out.clone()).is_ok());
        out
    }

    /// One step of the post-reactivation validation (5.4.2) with fix `s`.
    fn validate(&mut self, s: &KinematicState) {
        let Some(count) = self.validation else {
            return;
        };
        let fresh = self.clock.now().micros_since(s.measured_at).max(0) as u128
            <= self.config.max_age.as_micros();
        let clock_ok = self.clock.accuracy().meets(self.config.max_time_diff) != Some(false);
        let confidence_ok = s.confidence.horizontal.is_some_and(|e| {
            self.config
                .max_horizontal_confidence_m
                .is_none_or(|limit| e.semi_major_m.max(e.semi_minor_m) <= limit)
        });
        if !(fresh && clock_ok && confidence_ok) {
            self.validation = Some(0);
            return;
        }
        // Consistent with the prediction from the previous validating fix: the
        // two 95 % regions overlap.
        let consistent = count == 0
            || self.last_fix.as_ref().is_some_and(|prev| {
                let predicted = propagate(prev.clone(), s.timestamp);
                let radius = |st: &KinematicState| {
                    st.confidence
                        .horizontal
                        .map_or(f64::INFINITY, |e| e.semi_major_m.max(e.semi_minor_m))
                };
                distance_m(
                    predicted.latitude_deg,
                    predicted.longitude_deg,
                    s.latitude_deg,
                    s.longitude_deg,
                ) <= radius(&predicted) + radius(s)
            });
        let count = if consistent { count + 1 } else { 1 };
        self.validation = (count < self.config.reactivation_fixes.max(1)).then_some(count);
    }

    /// 95 % confidences of the state of measurement `m` (6.3.1, 6.3.2, 6.3.4).
    fn confidence_of(&self, m: &PositionMeasurement) -> StateConfidence {
        let level = m.level;
        let clock_error_s = match self.clock.accuracy() {
            ClockAccuracy::Known(d) => d.as_secs_f64(),
            ClockAccuracy::Unknown => P_POTI_MAX_TIME_DIFF.as_secs_f64(),
        };
        let heading_conf = m.heading_uncertainty_deg.map(|h| level.interval_95(h));
        // Lever arm of the reference shift: its error is bounded by the arm ×
        // the error of the orientation used (the attitude's yaw, otherwise the
        // heading); without orientation, by the arm itself.
        let arm = self.geometry.lever_arm_m();
        let orientation_conf = match m.motion.attitude {
            Some(_) => m.motion.confidence.yaw_deg.map(|y| level.interval_95(y)),
            None => heading_conf,
        };
        let known = orientation_deg(&m.motion, m.heading_deg).or(self.last_orientation_deg);
        let lever = match (known, orientation_conf) {
            (Some(_), Some(oc)) => arm * oc.to_radians().min(PI),
            (Some(_), None) => 0.0,
            (None, _) => arm,
        };
        let clock_term = m.speed_mps.unwrap_or(0.0) * clock_error_s;
        let horizontal = m.horizontal_uncertainty.map(|u| {
            let base = match u {
                HorizontalUncertainty::Axes { east_m, north_m } => {
                    let (major, minor, orientation) = if north_m >= east_m {
                        (north_m, east_m, 0.0)
                    } else {
                        (east_m, north_m, 90.0)
                    };
                    PosConfidenceEllipse {
                        semi_major_m: level.ellipse_95(major),
                        semi_minor_m: level.ellipse_95(minor),
                        orientation_deg: orientation,
                    }
                }
                HorizontalUncertainty::Ellipse {
                    semi_major_m,
                    semi_minor_m,
                    orientation_deg,
                } => PosConfidenceEllipse {
                    semi_major_m: level.ellipse_95(semi_major_m),
                    semi_minor_m: level.ellipse_95(semi_minor_m),
                    orientation_deg: orientation_deg.rem_euclid(360.0),
                },
            };
            base.inflated(clock_term + lever)
        });
        StateConfidence {
            horizontal,
            vertical_m: m.vertical_uncertainty_m.map(|v| {
                level.interval_95(v) + m.vertical_speed_mps.unwrap_or(0.0).abs() * clock_error_s
            }),
            speed_mps: m.speed_uncertainty_mps.map(|v| level.interval_95(v)),
            heading_deg: heading_conf,
        }
    }

    /// `s` with its reliability at the station clock's current time (6.1).
    fn with_reliability(&self, mut s: KinematicState) -> KinematicState {
        let now = self.clock.now();
        let age_ms = now.micros_since(s.measured_at).max(0) as u64 / 1_000;
        s.unreliable = if self.validation.is_some() {
            Some(Unreliability::NotValidated)
        } else if self.clock.accuracy().meets(self.config.max_time_diff) == Some(false) {
            Some(Unreliability::ClockAccuracy)
        } else if let Some(since) = s.dead_reckoned_since {
            // Dead reckoned: bounded by the confidence (and the time, if set).
            let duration_ms = s.timestamp.max(now).micros_since(since).max(0) as u64 / 1_000;
            let too_long = self
                .config
                .max_dead_reckoning
                .is_some_and(|limit| u128::from(duration_ms) > limit.as_millis());
            let too_uncertain = s.confidence.horizontal.is_none_or(|e| {
                e.semi_major_m.max(e.semi_minor_m) > self.config.max_dead_reckoning_confidence_m
            });
            if too_long || too_uncertain {
                Some(Unreliability::DeadReckoningLimit { duration_ms })
            } else {
                self.age_or_confidence(&s, age_ms)
            }
        } else if self.no_fix {
            Some(Unreliability::NoFix)
        } else {
            self.age_or_confidence(&s, age_ms)
        };
        s
    }

    fn age_or_confidence(&self, s: &KinematicState, age_ms: u64) -> Option<Unreliability> {
        if age_ms > self.config.max_age.as_millis() as u64 {
            Some(Unreliability::Stale { age_ms })
        } else if let (Some(limit), Some(e)) = (
            self.config.max_horizontal_confidence_m,
            s.confidence.horizontal,
        ) {
            (e.semi_major_m.max(e.semi_minor_m) > limit).then_some(Unreliability::ConfidenceLimit)
        } else {
            None
        }
    }
}

/// `s` moved to `t`: along its heading at its speed, turning at its yaw rate
/// (positive left, so the clockwise heading decreases) when known; position
/// and heading confidences grown (6.1 NOTE 1; added, conservative,
/// 6.3.1). The vertical position follows the vertical speed.
fn propagate(mut s: KinematicState, t: ItsTimestamp) -> KinematicState {
    let dt_s = t.micros_since(s.timestamp) as f64 / 1e6;
    let yaw_rate = s.motion.dynamics.yaw_rate_dps;
    if let (Some(v), Some(h)) = (s.horizontal_speed_mps, s.heading_deg) {
        let turn = yaw_rate.unwrap_or(0.0) * dt_s; // degrees, anticlockwise
                                                   // Chord of the arc: along the mean heading, length 2R sin(θ/2).
        let mean = (h - turn / 2.0).to_radians();
        let half = (turn / 2.0).to_radians();
        let chord = if half.abs() > 1e-9 {
            v * dt_s * half.sin() / half
        } else {
            v * dt_s
        };
        let (lat, lon) = offset_position(
            s.latitude_deg,
            s.longitude_deg,
            chord * mean.sin(),
            chord * mean.cos(),
        );
        s.latitude_deg = lat;
        s.longitude_deg = lon;
        s.heading_deg = Some((h - turn).rem_euclid(360.0));
        if let Some(a) = s.motion.attitude.as_mut() {
            a.yaw_deg = (a.yaw_deg - turn).rem_euclid(360.0);
        }
        // Along the heading: the speed error; across it: the heading error,
        // growing with the yaw rate error. Without confidences: v and 1 rad.
        let along = s.confidence.speed_mps.unwrap_or(v);
        let heading_err = match (
            s.confidence.heading_deg,
            yaw_rate,
            s.motion.confidence.yaw_rate_dps,
        ) {
            (Some(c), None, _) => Some(c),
            (Some(c), Some(_), Some(cw)) => Some(c + cw * dt_s.abs()),
            _ => None,
        };
        let across = v * heading_err.map_or(1.0, |c| c.to_radians().min(PI));
        let growth = dt_s.abs() * (along + across);
        s.confidence.horizontal = s.confidence.horizontal.map(|e| e.inflated(growth));
        if yaw_rate.is_some() {
            s.confidence.heading_deg = heading_err;
            if let Some(cy) = s.motion.confidence.yaw_deg.as_mut() {
                *cy += s
                    .motion
                    .confidence
                    .yaw_rate_dps
                    .map_or(f64::INFINITY, |cw| cw * dt_s.abs());
            }
        }
    }
    if let (Some(alt), Some(vz)) = (s.altitude_m, s.vertical_speed_mps) {
        s.altitude_m = Some(alt + vz * dt_s);
    }
    s.timestamp = t;
    s
}

/// The speed along the vehicle's x axis: negative when driving backwards.
fn longitudinal_speed(s: &KinematicState) -> Option<f64> {
    let v = s.horizontal_speed_mps?;
    Some(match s.motion.drive_direction {
        Some(DriveDirection::Backward) => -v,
        _ => v,
    })
}

/// Curvature = yaw rate / longitudinal speed (ISO 8855, positive left) with
/// its 95 % confidence (yaw rate and speed errors, first order).
fn curvature_from_yaw_rate(s: &KinematicState) -> Option<(Curvature, Option<f64>)> {
    let w = s.motion.dynamics.yaw_rate_dps?.to_radians();
    let vx = longitudinal_speed(s)?;
    if vx.abs() < CURVATURE_MIN_SPEED_MPS {
        return None;
    }
    let k = w / vx;
    let conf =
        s.motion.confidence.yaw_rate_dps.map(|cw| {
            (cw.to_radians() + k.abs() * s.confidence.speed_mps.unwrap_or(0.0)) / vx.abs()
        });
    Some((
        Curvature {
            per_m: k,
            from_yaw_rate: true,
        },
        conf,
    ))
}

/// Curvature from the heading change between two fixes over the path between
/// them (6.1, CurvatureCalculationMode `yawRateNotUsed`), positive left
/// (the clockwise heading decreases), sign reversed when driving backwards.
/// The path is the mean speed × the time between the fixes (the speeds are
/// far more precise than the difference of two positions); without speeds,
/// the distance between the positions. Its 95 % confidence: the two heading
/// confidences over the path, plus |κ| × the relative path error (speed
/// confidences, or the two position confidences over the distance).
fn curvature_from_headings(
    prev: &KinematicState,
    s: &KinematicState,
) -> Option<(Curvature, Option<f64>)> {
    let gap = s.timestamp.micros_since(prev.timestamp);
    if gap <= 0 || gap as u128 > CURVATURE_MAX_GAP.as_micros() {
        return None;
    }
    if s.horizontal_speed_mps? < CURVATURE_MIN_SPEED_MPS {
        return None;
    }
    let mean_speed = prev
        .horizontal_speed_mps
        .map(|v0| (v0 + s.horizontal_speed_mps.unwrap_or(v0)) / 2.0);
    let (path, relative_path_error) = match mean_speed {
        Some(v) => {
            let path = v * gap as f64 / 1e6;
            let error = match (prev.confidence.speed_mps, s.confidence.speed_mps) {
                (Some(c0), Some(c1)) => Some((c0 + c1) / 2.0 / v),
                _ => None,
            };
            (path, error)
        }
        None => {
            let path = distance_m(
                prev.latitude_deg,
                prev.longitude_deg,
                s.latitude_deg,
                s.longitude_deg,
            );
            let radius = |st: &KinematicState| {
                st.confidence
                    .horizontal
                    .map(|e| e.semi_major_m.max(e.semi_minor_m))
            };
            (
                path,
                radius(prev).zip(radius(s)).map(|(r0, r1)| (r0 + r1) / path),
            )
        }
    };
    if path < CURVATURE_MIN_DISTANCE_M {
        return None;
    }
    let change =
        ((s.heading_deg? - prev.heading_deg? + 540.0).rem_euclid(360.0) - 180.0).to_radians();
    let sign = match s.motion.drive_direction {
        Some(DriveDirection::Backward) => 1.0,
        _ => -1.0,
    };
    let k = sign * change / path;
    let conf = match (
        prev.confidence.heading_deg,
        s.confidence.heading_deg,
        relative_path_error,
    ) {
        (Some(h0), Some(h1), Some(e)) => Some((h0 + h1).to_radians().min(PI) / path + k.abs() * e),
        _ => None,
    };
    Some((
        Curvature {
            per_m: k,
            from_yaw_rate: false,
        },
        conf,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::poti::geodesy::{local_tangent_plane, offset_position};
    use crate::facilities::poti::geometry::StationType;
    use crate::facilities::poti::source::MotionMeasurement;
    use crate::facilities::poti::source::{TpvReport, TpvSource};
    use crate::facilities::poti::state::{ConfidenceLevel, K_1D_95, K_2D_95};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A settable station clock for tests.
    struct TestClock {
        now_us: AtomicU64,
        accuracy: ClockAccuracy,
    }

    impl StationClock for TestClock {
        fn now(&self) -> ItsTimestamp {
            ItsTimestamp::from_tai_micros(self.now_us.load(Ordering::SeqCst))
        }
        fn accuracy(&self) -> ClockAccuracy {
            self.accuracy
        }
    }

    const T0: u64 = 720_000_000_000_000; // 2026-10, TAI µs since the ITS epoch

    fn clock(accuracy: ClockAccuracy) -> Arc<TestClock> {
        Arc::new(TestClock {
            now_us: AtomicU64::new(T0),
            accuracy,
        })
    }

    fn car() -> StationGeometry {
        StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (-1.5, 0.0, 1.4))
    }

    fn poti_with(geometry: StationGeometry, clock: Arc<TestClock>) -> Poti {
        Poti::new(geometry, clock, PotiConfig::default()).unwrap()
    }

    fn measurement() -> PositionMeasurement {
        let mut m =
            PositionMeasurement::at(Some(ItsTimestamp::from_tai_micros(T0)), 41.3851, 2.1734);
        m.altitude_hae_m = Some(52.3);
        m.speed_mps = Some(10.0);
        m.heading_deg = Some(0.0);
        m.vertical_speed_mps = Some(0.0);
        m.horizontal_uncertainty = Some(HorizontalUncertainty::Axes {
            east_m: 2.0,
            north_m: 3.0,
        });
        m.vertical_uncertainty_m = Some(5.0);
        m.speed_uncertainty_mps = Some(0.3);
        m.heading_uncertainty_deg = Some(1.5);
        m.level = ConfidenceLevel::Percent95PerAxis;
        m
    }

    /// 3D position and 2D velocity of reference point 0, all at one instant
    /// (6.1).
    #[test]
    fn state_at_one_instant() {
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let mut poti = poti_with(car(), c.clone());
        assert!(poti.latest().is_none());
        let s = poti.update(measurement());
        assert_eq!(s.timestamp, ItsTimestamp::from_tai_micros(T0));
        assert_eq!(s.measured_at, s.timestamp);
        assert_eq!(
            (s.horizontal_speed_mps, s.heading_deg, s.vertical_speed_mps),
            (Some(10.0), Some(0.0), Some(0.0))
        );
        assert!(s.altitude_m.is_some());
        // Reference point 0: 1,5 m ahead of the antenna (heading North), at ground.
        let (e, n, _) = local_tangent_plane(
            (41.3851, 2.1734, 0.0),
            (s.latitude_deg, s.longitude_deg, 0.0),
        );
        assert!(e.abs() < 1e-3 && (n - 1.5).abs() < 1e-3, "{e} {n}");
        assert!((s.altitude_m.unwrap() - (52.3 - 1.4)).abs() < 1e-9);
        // Without acquisition time: the station clock at reception.
        let mut m = measurement();
        m.time = None;
        c.now_us.store(T0 + 40_000, Ordering::SeqCst);
        assert_eq!(
            poti.update(m).timestamp,
            ItsTimestamp::from_tai_micros(T0 + 40_000)
        );
    }

    /// The state is unreliable without fix, when stale, with a bad clock or
    /// beyond the confidence limit (6.1).
    #[test]
    fn unreliable_information() {
        let c = clock(ClockAccuracy::Known(Duration::from_millis(5)));
        let mut poti = poti_with(car(), c.clone());
        assert!(poti.update(measurement()).is_reliable());
        poti.report_no_fix();
        assert_eq!(
            poti.latest().unwrap().unreliable,
            Some(Unreliability::NoFix)
        );
        poti.update(measurement());
        c.now_us.store(T0 + 1_500_000, Ordering::SeqCst);
        assert_eq!(
            poti.latest().unwrap().unreliable,
            Some(Unreliability::Stale { age_ms: 1500 })
        );
        // Bad station clock (≥ 20 ms).
        let bad = clock(ClockAccuracy::Known(Duration::from_millis(25)));
        let mut poti = poti_with(car(), bad);
        assert_eq!(
            poti.update(measurement()).unreliable,
            Some(Unreliability::ClockAccuracy)
        );
        // Confidence limit.
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let config = PotiConfig {
            max_horizontal_confidence_m: Some(2.0),
            ..PotiConfig::default()
        };
        let mut poti = Poti::new(car(), c, config).unwrap();
        assert_eq!(
            poti.update(measurement()).unreliable,
            Some(Unreliability::ConfidenceLimit)
        );
    }

    /// Confidences kept with the state (5.4.2) and derived from the
    /// inputs' confidences (6.3.1); position ellipse, vertical, speed
    /// and heading at 95 % (6.3.2).
    #[test]
    fn confidences_from_inputs() {
        // Perfect clock and antenna at the reference: no inflation.
        let at_ref = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (0.0, 0.0, 1.4));
        let mut poti = poti_with(at_ref, clock(ClockAccuracy::Known(Duration::ZERO)));
        let c = poti.update(measurement()).confidence;
        let e = c.horizontal.unwrap();
        let k = K_2D_95 / K_1D_95;
        // epy (North) is the larger: semi-major along North.
        assert!((e.semi_major_m - 3.0 * k).abs() < 1e-9 && (e.semi_minor_m - 2.0 * k).abs() < 1e-9);
        assert_eq!(e.orientation_deg, 0.0);
        assert_eq!(
            (c.vertical_m, c.speed_mps, c.heading_deg),
            (Some(5.0), Some(0.3), Some(1.5))
        );
        // 1σ inputs.
        let mut m = measurement();
        m.level = ConfidenceLevel::OneSigma;
        m.horizontal_uncertainty = Some(HorizontalUncertainty::Ellipse {
            semi_major_m: 1.0,
            semi_minor_m: 0.5,
            orientation_deg: -30.0,
        });
        let c = poti.update(m).confidence;
        let e = c.horizontal.unwrap();
        assert!(
            (e.semi_major_m - K_2D_95).abs() < 1e-9 && (e.orientation_deg - 330.0).abs() < 1e-9
        );
        assert!((c.speed_mps.unwrap() - 0.3 * K_1D_95).abs() < 1e-9);
        // No input confidence: unavailable.
        let mut m = measurement();
        m.horizontal_uncertainty = None;
        m.speed_uncertainty_mps = None;
        let c = poti.update(m).confidence;
        assert_eq!((c.horizontal, c.speed_mps), (None, None));
    }

    /// The station clock accuracy enters the confidences: speed × clock error
    /// (6.3.4); unknown accuracy counts as 20 ms.
    #[test]
    fn clock_accuracy_in_confidences() {
        let at_ref = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (0.0, 0.0, 1.4));
        let perfect = poti_with(at_ref.clone(), clock(ClockAccuracy::Known(Duration::ZERO)))
            .confidence_of(&measurement());
        let ten_ms = poti_with(
            at_ref.clone(),
            clock(ClockAccuracy::Known(Duration::from_millis(10))),
        )
        .confidence_of(&measurement());
        let unknown =
            poti_with(at_ref, clock(ClockAccuracy::Unknown)).confidence_of(&measurement());
        let grow = |c: &StateConfidence| {
            c.horizontal.unwrap().semi_major_m - perfect.horizontal.unwrap().semi_major_m
        };
        assert!((grow(&ten_ms) - 10.0 * 0.010).abs() < 1e-9); // 10 m/s × 10 ms
        assert!((grow(&unknown) - 10.0 * 0.020).abs() < 1e-9); // 10 m/s × 20 ms
    }

    /// The lever arm of the antenna → reference shift enters the confidence.
    #[test]
    fn lever_arm_in_confidence() {
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let at_ref = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (0.0, 0.0, 1.4));
        let base = poti_with(at_ref, c.clone()).confidence_of(&measurement());
        let shifted = poti_with(car(), c.clone()).confidence_of(&measurement());
        let d = shifted.horizontal.unwrap().semi_major_m - base.horizontal.unwrap().semi_major_m;
        assert!((d - 1.5 * 1.5f64.to_radians()).abs() < 1e-9, "{d}"); // arm × heading confidence
                                                                      // No heading known at all: the antenna position, the arm as confidence.
        let mut m = measurement();
        m.heading_deg = None;
        let mut poti = poti_with(car(), c);
        let s = poti.update(m);
        assert_eq!((s.latitude_deg, s.longitude_deg), (41.3851, 2.1734));
        let d =
            s.confidence.horizontal.unwrap().semi_major_m - base.horizontal.unwrap().semi_major_m;
        assert!((d - 1.5).abs() < 1e-9);
    }

    /// Prediction at another instant (6.1): moved at constant velocity,
    /// confidence grown, timestamp set to the instant.
    #[test]
    fn prediction() {
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let mut poti = poti_with(car(), c);
        let s0 = poti.update(measurement());
        let t = ItsTimestamp::from_tai_micros(T0 + 200_000);
        let s = poti.state_at(t).unwrap();
        assert_eq!((s.timestamp, s.measured_at), (t, s0.timestamp));
        let (e, n, _) = local_tangent_plane(
            (s0.latitude_deg, s0.longitude_deg, 0.0),
            (s.latitude_deg, s.longitude_deg, 0.0),
        );
        assert!(e.abs() < 1e-3 && (n - 2.0).abs() < 1e-3, "{e} {n}"); // 10 m/s × 0,2 s North
        let grown = s.confidence.horizontal.unwrap().semi_major_m
            - s0.confidence.horizontal.unwrap().semi_major_m;
        // |Δt| × (speed confidence + speed × heading confidence): 0,2 × (0,3 + 10 × 1,5°).
        assert!((grown - 0.2 * (0.3 + 10.0 * 1.5f64.to_radians())).abs() < 1e-9);
    }

    /// Provision on trigger: subscribers get every state (5.5.1).
    #[test]
    fn subscribers_receive_updates() {
        let mut poti = poti_with(car(), clock(ClockAccuracy::Known(Duration::ZERO)));
        let rx = poti.subscribe();
        let s = poti.update(measurement());
        assert_eq!(rx.try_recv().unwrap(), s);
        drop(rx);
        poti.update(measurement()); // a dropped subscriber is removed
        assert!(poti.subscribers.is_empty());
    }

    /// The reference points travel with the state (Tables 1 and 4); an invalid
    /// geometry is refused.
    #[test]
    fn ref_points_in_state() {
        let mut g = car();
        g.trailers
            .push(crate::facilities::poti::geometry::TrailerData::basic(
                1, 3.0,
            ));
        let mut poti = poti_with(g, clock(ClockAccuracy::Known(Duration::ZERO)));
        let ids: Vec<u8> = poti
            .update(measurement())
            .ref_points
            .iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(ids, vec![0, 1]);
        let bad = StationGeometry::new(StationType::PassengerCar, -1.0, 1.8, (0.0, 0.0, 0.0));
        assert!(Poti::new(bad, clock(ClockAccuracy::Unknown), PotiConfig::default()).is_err());
    }

    /// gpsd TPV end to end: the entity consumes the TPV source.
    #[test]
    fn tpv_end_to_end() {
        let tpv = r#"{"class":"TPV","mode":3,"time":"2026-11-30T10:00:00.250Z","lat":41.3851,"lon":2.1734,"altHAE":52.3,"epx":2.0,"epy":3.0,"epv":5.0,"track":0.0,"speed":10.0,"eps":0.3,"epd":1.5}"#;
        let TpvReport::Fix(m) = TpvSource::default().report(tpv) else {
            panic!()
        };
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        c.now_us
            .store(m.time.unwrap().tai_micros(), Ordering::SeqCst);
        let mut poti = poti_with(car(), c);
        let s = poti.update(m);
        assert!(s.is_reliable());
        let e = s.confidence.horizontal.unwrap();
        assert_eq!(e.to_cdd().2, 0); // semi-major along North
        assert!(e.semi_major_m > 3.0 * 1.249);
    }

    fn at(ms: u64) -> ItsTimestamp {
        ItsTimestamp::from_tai_micros(T0 + ms * 1_000)
    }

    fn north_east_of(origin: &KinematicState, s: &KinematicState) -> (f64, f64) {
        let (e, n, _) = local_tangent_plane(
            (origin.latitude_deg, origin.longitude_deg, 0.0),
            (s.latitude_deg, s.longitude_deg, 0.0),
        );
        (n, e)
    }

    /// The vehicle orientation (attitude yaw), not the heading, places
    /// reference point 0; reversing reverses the heading (6.1).
    #[test]
    fn orientation_is_not_heading() {
        use crate::facilities::poti::state::{Attitude, DriveDirection};
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let antenna = KinematicState::new(at(0), StationType::PassengerCar, 41.3851, 2.1734);
        // Reversing South: the car points North, the front 1,5 m North of the antenna.
        let mut m = measurement();
        m.heading_deg = Some(180.0);
        m.motion.drive_direction = Some(DriveDirection::Backward);
        let s = poti_with(car(), c.clone()).update(m);
        assert_eq!(s.orientation_deg(), Some(0.0));
        let (n, e) = north_east_of(&antenna, &s);
        assert!((n - 1.5).abs() < 1e-3 && e.abs() < 1e-3, "{n} {e}");
        // Sliding: heading 20°, vehicleOrientationAngle 0°: the attitude decides,
        // and its confidence (not the heading's) enters the lever-arm term.
        let mut m = measurement();
        m.heading_deg = Some(20.0);
        m.motion.attitude = Some(Attitude {
            yaw_deg: 0.0,
            pitch_deg: Some(1.0),
            roll_deg: Some(-0.5),
        });
        m.motion.confidence.yaw_deg = Some(4.0);
        let s = poti_with(car(), c.clone()).update(m);
        let (n, e) = north_east_of(&antenna, &s);
        assert!((n - 1.5).abs() < 1e-3 && e.abs() < 1e-3, "{n} {e}");
        assert_eq!(s.heading_deg, Some(20.0));
        assert_eq!(s.motion.attitude.unwrap().pitch_deg, Some(1.0));
        let at_ref = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (0.0, 0.0, 1.4));
        let base = poti_with(at_ref, c)
            .update(measurement())
            .confidence
            .horizontal
            .unwrap();
        let lever = s.confidence.horizontal.unwrap().semi_major_m - base.semi_major_m;
        assert!((lever - 1.5 * 4.0f64.to_radians()).abs() < 1e-9, "{lever}");
    }

    /// Accelerations and rotational velocities pass with 95 % confidences
    /// (6.1, 6.3.2.5).
    #[test]
    fn dynamics() {
        let mut m = measurement();
        m.level = ConfidenceLevel::OneSigma;
        m.motion.dynamics.longitudinal_acceleration_mps2 = Some(-2.0);
        m.motion.dynamics.lateral_acceleration_mps2 = Some(0.5);
        m.motion.dynamics.yaw_rate_dps = Some(3.0);
        m.motion.dynamics.roll_rate_dps = Some(-1.0);
        m.motion.confidence.longitudinal_acceleration_mps2 = Some(0.1);
        m.motion.confidence.yaw_rate_dps = Some(0.2);
        let s = poti_with(car(), clock(ClockAccuracy::Known(Duration::ZERO))).update(m);
        let d = s.motion.dynamics;
        assert_eq!(
            (
                d.longitudinal_acceleration_mps2,
                d.lateral_acceleration_mps2
            ),
            (Some(-2.0), Some(0.5))
        );
        assert_eq!(
            (d.yaw_rate_dps, d.roll_rate_dps, d.pitch_rate_dps),
            (Some(3.0), Some(-1.0), None)
        );
        let c = s.motion.confidence;
        assert!((c.longitudinal_acceleration_mps2.unwrap() - 0.1 * K_1D_95).abs() < 1e-12);
        assert!((c.yaw_rate_dps.unwrap() - 0.2 * K_1D_95).abs() < 1e-12);
        assert_eq!(
            c.lateral_acceleration_mps2, None,
            "no input confidence: unavailable"
        );
    }

    /// Curvature of the reference point's movement, positive left (6.1):
    /// from the yaw rate, else from the heading change between fixes.
    #[test]
    fn curvature() {
        use crate::facilities::poti::state::DriveDirection;
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        // Yaw rate 0,1 rad/s left at 10 m/s: radius 100 m.
        let mut m = measurement();
        m.motion.dynamics.yaw_rate_dps = Some(0.1f64.to_degrees());
        m.motion.confidence.yaw_rate_dps = Some(0.1);
        let s = poti_with(car(), c.clone()).update(m.clone());
        let k = s.motion.curvature.unwrap();
        assert!((k.per_m - 0.01).abs() < 1e-12 && k.from_yaw_rate);
        // (0,1° in rad + κ × speed confidence) / speed
        let expected = (0.1f64.to_radians() + 0.01 * 0.3) / 10.0;
        assert!((s.motion.confidence.curvature_per_m.unwrap() - expected).abs() < 1e-12);
        // Reversing with the same yaw rate: the path curves to the right.
        m.motion.drive_direction = Some(DriveDirection::Backward);
        m.heading_deg = Some(180.0);
        let k = poti_with(car(), c.clone())
            .update(m)
            .motion
            .curvature
            .unwrap();
        assert!((k.per_m + 0.01).abs() < 1e-12);
        // Without yaw rate: heading −0,05 rad (left) over 5 m, 0,5 s apart.
        let at_ref = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (0.0, 0.0, 1.4));
        let mut poti = poti_with(at_ref, c.clone());
        let first = poti.update(measurement());
        assert_eq!(first.motion.curvature, None, "one fix: no curvature");
        let (lat, lon) = offset_position(41.3851, 2.1734, 0.0, 5.0);
        let mut m = measurement();
        m.time = Some(at(500));
        m.latitude_deg = lat;
        m.longitude_deg = lon;
        m.heading_deg = Some(360.0 - 0.05f64.to_degrees());
        let s = poti.update(m);
        let k = s.motion.curvature.unwrap();
        assert!((k.per_m - 0.01).abs() < 1e-6 && !k.from_yaw_rate, "{k:?}");
        assert!(s.motion.confidence.curvature_per_m.unwrap() > 0.0);
        // Too slow: no curvature.
        let mut m = measurement();
        m.speed_mps = Some(0.5);
        m.motion.dynamics.yaw_rate_dps = Some(10.0);
        assert_eq!(poti_with(car(), c).update(m).motion.curvature, None);
    }

    /// Dead reckoning through a fix outage with the motion sensors (6.1),
    /// turning at the yaw rate; reliable while the confidence stays
    /// within its limit (and an optional time limit). Without sensors PoTi
    /// does not extrapolate: the last state is flagged NoFix.
    #[test]
    fn dead_reckoning() {
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let at_ref = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (0.0, 0.0, 1.4));
        let config = PotiConfig {
            max_dead_reckoning: Some(Duration::from_secs(3)),
            ..PotiConfig::default()
        };
        let mut poti = Poti::new(at_ref.clone(), c.clone(), config).unwrap();
        assert!(
            poti.update_motion(MotionMeasurement::odometry(Some(at(0)), 10.0, None))
                .is_none(),
            "no fix yet"
        );
        let fix = poti.update(measurement());
        poti.report_no_fix();
        assert_eq!(
            poti.latest().unwrap().unreliable,
            Some(Unreliability::NoFix),
            "no extrapolation"
        );
        // 1 s at 10 m/s turning left at 18°/s: an arc of radius 10 / (π / 10).
        c.now_us.store(T0 + 1_000_000, Ordering::SeqCst);
        let mut odo = MotionMeasurement::odometry(Some(at(1_000)), 10.0, Some(18.0));
        odo.speed_uncertainty_mps = Some(0.1);
        odo.motion.confidence.yaw_rate_dps = Some(0.5);
        let s = poti.update_motion(odo).unwrap();
        let r = 10.0 / (std::f64::consts::PI / 10.0);
        let (n, e) = north_east_of(&fix, &s);
        let turn = 18f64.to_radians();
        assert!(
            (n - r * turn.sin()).abs() < 1e-3 && (e + r * (1.0 - turn.cos())).abs() < 1e-3,
            "{n} {e}"
        );
        assert!((s.heading_deg.unwrap() - 342.0).abs() < 1e-9);
        assert_eq!(
            (s.dead_reckoned_since, s.measured_at),
            (Some(fix.timestamp), at(1_000))
        );
        assert!(s.is_reliable());
        let k = s.motion.curvature.unwrap();
        assert!((k.per_m - 1.0 / r).abs() < 1e-9 && k.from_yaw_rate);
        // Confidence: 1 s × (0,1 + 10 × (1,5° + 0,5°/s × 1 s) in rad); heading 2°.
        let grown = s.confidence.horizontal.unwrap().semi_major_m
            - fix.confidence.horizontal.unwrap().semi_major_m;
        assert!(
            (grown - (0.1 + 10.0 * 2.0f64.to_radians())).abs() < 1e-9,
            "{grown}"
        );
        assert!((s.confidence.heading_deg.unwrap() - 2.0).abs() < 1e-9);
        // Beyond max_dead_reckoning (3 s since the fix).
        c.now_us.store(T0 + 3_500_000, Ordering::SeqCst);
        let s = poti
            .update_motion(MotionMeasurement::odometry(
                Some(at(3_500)),
                10.0,
                Some(0.0),
            ))
            .unwrap();
        assert_eq!(
            s.unreliable,
            Some(Unreliability::DeadReckoningLimit { duration_ms: 3_500 })
        );
        // A new fix ends the dead reckoning.
        let mut m = measurement();
        m.time = Some(at(3_500));
        let s = poti.update(m);
        assert_eq!((s.dead_reckoned_since, s.unreliable), (None, None));
        // Default: no time limit, bounded by the confidence (40,93 m). Odometry
        // without yaw rate or speed confidence grows it by 10 + 10 m/s (speed and
        // 1 rad × speed): reliable after 1 s, beyond the limit after 2 s.
        let mut poti = poti_with(at_ref, c.clone());
        let fix = poti.update(measurement());
        let start = fix.confidence.horizontal.unwrap().semi_major_m;
        assert!(
            start + 20.0 <= MAX_DEAD_RECKONING_CONFIDENCE_M
                && start + 40.0 > MAX_DEAD_RECKONING_CONFIDENCE_M
        );
        c.now_us.store(T0 + 1_000_000, Ordering::SeqCst);
        let s = poti
            .update_motion(MotionMeasurement::odometry(Some(at(1_000)), 10.0, None))
            .unwrap();
        assert!(s.is_reliable(), "{:?}", s.unreliable);
        c.now_us.store(T0 + 2_000_000, Ordering::SeqCst);
        let s = poti
            .update_motion(MotionMeasurement::odometry(Some(at(2_000)), 10.0, None))
            .unwrap();
        assert_eq!(
            s.unreliable,
            Some(Unreliability::DeadReckoningLimit { duration_ms: 2_000 })
        );
    }

    /// After a reactivation the state is provided only when validated by
    /// consecutive consistent fixes (5.4.2 NOTE 2).
    #[test]
    fn validation_after_reactivation() {
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let mut poti = poti_with(car(), c.clone());
        poti.update(measurement());
        poti.reactivate();
        assert_eq!(
            poti.latest().unwrap().unreliable,
            Some(Unreliability::NotValidated)
        );
        let fix = |ms: u64, north_m: f64| {
            let mut m = measurement();
            m.time = Some(at(ms));
            let (lat, lon) = offset_position(41.3851, 2.1734, 0.0, north_m);
            (m.latitude_deg, m.longitude_deg) = (lat, lon);
            m
        };
        c.now_us.store(T0 + 100_000, Ordering::SeqCst);
        assert_eq!(
            poti.update(fix(100, 1.0)).unreliable,
            Some(Unreliability::NotValidated)
        );
        // A jump of 100 m in 100 ms (receiver still converging): not consistent.
        c.now_us.store(T0 + 200_000, Ordering::SeqCst);
        assert_eq!(
            poti.update(fix(200, 101.0)).unreliable,
            Some(Unreliability::NotValidated)
        );
        // 10 m/s North: consistent with the previous fix.
        c.now_us.store(T0 + 300_000, Ordering::SeqCst);
        let s = poti.update(fix(300, 102.0));
        assert_eq!(s.unreliable, None);
        // A stale fix does not validate.
        let mut poti = poti_with(car(), c.clone());
        poti.reactivate();
        c.now_us.store(T0 + 5_000_000, Ordering::SeqCst);
        poti.update(fix(0, 0.0));
        assert_eq!(
            poti.update(fix(100, 1.0)).unreliable,
            Some(Unreliability::NotValidated)
        );
    }

    /// The entity is reconfigured through the management entity
    /// (5.5.3).
    #[test]
    fn configuration() {
        let mut poti = poti_with(car(), clock(ClockAccuracy::Known(Duration::ZERO)));
        assert!(poti.update(measurement()).is_reliable());
        let config = PotiConfig {
            max_horizontal_confidence_m: Some(2.0),
            ..poti.config()
        };
        poti.configure(config);
        assert_eq!(poti.config(), config);
        assert_eq!(
            poti.latest().unwrap().unreliable,
            Some(Unreliability::ConfidenceLimit)
        );
    }

    /// Applications get the state on request (`latest`, `state_at`) and on
    /// trigger (`subscribe`, every update), with the same data set: timestamp,
    /// position, altitude, speed, heading and their confidences (5.5.1,
    /// Tables 1 and 4).
    #[test]
    fn provision_on_request_and_on_trigger() {
        let mut poti = poti_with(car(), clock(ClockAccuracy::Known(Duration::ZERO)));
        let rx = poti.subscribe();
        let s = poti.update(measurement());
        let pushed = rx.try_recv().expect("on trigger");
        let pulled = poti.latest().expect("on request");
        assert_eq!(pushed, s);
        assert_eq!(pulled, s);
        let predicted = poti
            .state_at(s.timestamp)
            .expect("on request, at an instant");
        assert_eq!(
            (predicted.latitude_deg, predicted.longitude_deg),
            (s.latitude_deg, s.longitude_deg)
        );
        for state in [&pushed, &pulled, &predicted] {
            assert!(
                state.altitude_m.is_some()
                    && state.horizontal_speed_mps.is_some()
                    && state.heading_deg.is_some()
            );
            let c = state.confidence;
            assert!(
                c.horizontal.is_some()
                    && c.vertical_m.is_some()
                    && c.speed_mps.is_some()
                    && c.heading_deg.is_some()
            );
        }
    }

    /// Confidences are kept with every kinematic and attitude quantity of the
    /// state, also when predicted and dead reckoned (5.4.2).
    #[test]
    fn confidences_kept_with_the_state() {
        use crate::facilities::poti::state::Attitude;
        let c = clock(ClockAccuracy::Known(Duration::ZERO));
        let mut poti = poti_with(car(), c.clone());
        let mut m = measurement();
        m.motion.attitude = Some(Attitude {
            yaw_deg: 0.0,
            pitch_deg: Some(1.0),
            roll_deg: Some(0.5),
        });
        m.motion.dynamics.yaw_rate_dps = Some(2.0);
        m.motion.dynamics.longitudinal_acceleration_mps2 = Some(0.3);
        m.motion.confidence.yaw_deg = Some(1.0);
        m.motion.confidence.pitch_deg = Some(0.5);
        m.motion.confidence.roll_deg = Some(0.5);
        m.motion.confidence.yaw_rate_dps = Some(0.1);
        m.motion.confidence.longitudinal_acceleration_mps2 = Some(0.1);
        let s = poti.update(m);
        let predicted = poti.state_at(at(500)).unwrap();
        c.now_us.store(T0 + 500_000, Ordering::SeqCst);
        let mut odo = MotionMeasurement::odometry(Some(at(500)), 10.0, Some(2.0));
        odo.speed_uncertainty_mps = Some(0.1);
        odo.motion.confidence.yaw_rate_dps = Some(0.1);
        let reckoned = poti.update_motion(odo).unwrap();
        for state in [&s, &predicted, &reckoned] {
            let (k, mc) = (state.confidence, state.motion.confidence);
            assert!(
                k.horizontal.is_some()
                    && k.vertical_m.is_some()
                    && k.speed_mps.is_some()
                    && k.heading_deg.is_some()
            );
            assert!(
                mc.yaw_deg.is_some() && mc.yaw_rate_dps.is_some() && mc.curvature_per_m.is_some()
            );
        }
        assert!(mc_pitch_roll(&s) && mc_pitch_roll(&predicted));
        fn mc_pitch_roll(s: &KinematicState) -> bool {
            s.motion.confidence.pitch_deg.is_some() && s.motion.confidence.roll_deg.is_some()
        }
        // Predicting and dead reckoning grow them.
        let r = |s: &KinematicState| s.confidence.horizontal.unwrap().semi_major_m;
        assert!(r(&predicted) > r(&s) && r(&reckoned) > r(&s));
        assert!(
            predicted.motion.confidence.yaw_deg.unwrap() > s.motion.confidence.yaw_deg.unwrap()
        );
    }
}

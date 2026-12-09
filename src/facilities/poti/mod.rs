// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Position and Time management (PoTi), ETSI EN 302 890-2 V2.1.1.
//!
//! - [`time`]: ITS time with leap seconds, its encodings, the station clock (5.4.5 to 5.4.7).
//! - [`entity`]: the PoTi entity of an ITS-S: kinematic state of reference point
//!   0 with 95 % confidences, reliability, prediction, subscriptions (5.4.2, 5.5, 6).
//! - [`state`], [`geometry`], [`source`], [`geodesy`], [`units`]: its state,
//!   reference positions of all station types, position inputs (gpsd TPV),
//!   WGS84 geodesy and the SI ↔ CDD encodings.
//!
//! Mirrors `flexstack.facilities.poti`.

pub mod entity;
pub mod geodesy;
pub mod geometry;
pub mod gpsd;
pub mod path;
pub mod source;
pub mod state;
pub mod time;
pub mod units;

pub use entity::{
    Poti, PotiConfig, CURVATURE_MAX_GAP, CURVATURE_MIN_DISTANCE_M, CURVATURE_MIN_SPEED_MPS,
    MAX_DEAD_RECKONING_CONFIDENCE_M,
};
pub use geometry::{
    DrivingEnd, GeometryError, RefPoint, ReferenceRule, StationGeometry, StationType, TrailerData,
    TrailerKind,
};
pub use path::{chained_path, PathHistory, PathStep, Waypoint};
pub use source::{
    HorizontalUncertainty, MotionMeasurement, PositionMeasurement, PositionSource, StaticSource,
    TpvReport, TpvSource, TPV_SYNC_LATENCY_BOUND,
};
pub use state::{
    Attitude, ConfidenceLevel, Curvature, DriveDirection, Dynamics, KinematicState, Motion,
    MotionConfidence, NetworkPosition, PosConfidenceEllipse, SecurityPosition, StateConfidence,
    Unreliability,
};
pub use time::{
    chrony_tracking_accuracy, install_gnss_clock, leap_seconds_at_unix_us, ChronyClock,
    ClockAccuracy, GnssClock, GnssClockConfig, ItsTimestamp, MaxTimeDiff, StationClock,
    SyncOutcome, SystemClock, TimeError, TimeSample, UtcParts, LEAP_SECONDS, P_POTI_MAX_TIME_DIFF,
};

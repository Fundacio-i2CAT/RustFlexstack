// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Path histories and traces: relative positioning (ETSI EN 302 890-2 V2.1.1
//! clause 5.4.4, "as e.g. used in DENM traces").
//!
//! A CDD `Path` (ETSI TS 102 894-2) is a list of `PathPoint`s: the first one
//! is an offset from an external reference position (the CAM reference
//! position, the DENM event position), each next one an offset from the
//! previous point, optionally with the travel time between them
//! (`PathDeltaTime`). [`chained_path`] builds one from absolute waypoints;
//! [`PathHistory`] records a station's trajectory.
//!
//! Uses: the CAM path history (low frequency container, up to 23 points) and
//! the DENM `detectionZonesToEventPosition` (ETSI TS 103 831 clause 6.1.3.3 and
//! Annex A: from a vehicle, the first path is its recent trajectory with all
//! `pathDeltaTime` present, the point closest in time to the event first).
//!
//! Mirrors `flexstack/facilities/poti/path.py`.

use std::collections::VecDeque;

use super::geodesy::{distance_m, DeltaPosition};
use super::state::KinematicState;
use super::time::ItsTimestamp;
use super::units;

/// An absolute position of a trajectory, with the instant it was at it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Waypoint {
    pub time: Option<ItsTimestamp>,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// Height above the WGS84 ellipsoid (m).
    pub altitude_m: Option<f64>,
}

impl Waypoint {
    /// The position and instant of a PoTi state.
    pub fn of(state: &KinematicState) -> Self {
        Self {
            time: Some(state.timestamp),
            latitude_deg: state.latitude_deg,
            longitude_deg: state.longitude_deg,
            altitude_m: state.altitude_m,
        }
    }
}

/// One CDD `PathPoint`: the offset from the previous point (or the reference)
/// and the travel time from it (s), when both instants are known.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathStep {
    pub delta: DeltaPosition,
    pub delta_time_s: Option<f64>,
}

impl PathStep {
    /// CDD encoding: ((DeltaLatitude, DeltaLongitude, DeltaAltitude),
    /// PathDeltaTime).
    pub fn to_cdd(&self) -> ((i32, i32, i16), Option<u16>) {
        (
            self.delta.to_cdd(),
            self.delta_time_s.and_then(units::path_delta_time),
        )
    }
}

/// The CDD `Path` from `reference` through `points`, in the given order (for a
/// path history or a trace: newest first, going back along the trajectory).
/// The first step is relative to `reference`, each next one to the previous
/// point. Travel times are given when `with_time` and both instants are known.
/// The path ends before a point whose offset or travel time is not
/// representable (DeltaLatitude / DeltaLongitude beyond ±131 071 × 10⁻⁷°,
/// PathDeltaTime beyond 655,35 s), or after `max_points`.
pub fn chained_path(
    reference: &Waypoint,
    points: &[Waypoint],
    max_points: usize,
    with_time: bool,
) -> Vec<PathStep> {
    let mut steps = Vec::new();
    let mut previous = reference;
    for point in points.iter().take(max_points) {
        let delta = DeltaPosition::between(
            (
                previous.latitude_deg,
                previous.longitude_deg,
                previous.altitude_m,
            ),
            (point.latitude_deg, point.longitude_deg, point.altitude_m),
        );
        let (dlat, dlon, _) = delta.to_cdd();
        if dlat == units::DELTA_LATITUDE_LONGITUDE_UNAVAILABLE
            || dlon == units::DELTA_LATITUDE_LONGITUDE_UNAVAILABLE
        {
            break;
        }
        let delta_time_s = match (with_time, previous.time, point.time) {
            (true, Some(a), Some(b)) => {
                let dt = a.micros_since(b).unsigned_abs() as f64 / 1e6;
                if units::path_delta_time(dt).is_none() {
                    break;
                }
                Some(dt)
            }
            _ => None,
        };
        steps.push(PathStep {
            delta,
            delta_time_s,
        });
        previous = point;
    }
    steps
}

/// The recent trajectory of a station: waypoints at least `min_spacing_m`
/// apart, at most `max_points` (the oldest dropped).
#[derive(Debug, Clone, PartialEq)]
pub struct PathHistory {
    min_spacing_m: f64,
    max_points: usize,
    points: VecDeque<Waypoint>,
}

impl PathHistory {
    pub fn new(min_spacing_m: f64, max_points: usize) -> Self {
        Self {
            min_spacing_m,
            max_points,
            points: VecDeque::new(),
        }
    }

    /// Record `point` if it is at least `min_spacing_m` from the last one.
    pub fn record(&mut self, point: Waypoint) {
        if let Some(last) = self.points.back() {
            let d = distance_m(
                last.latitude_deg,
                last.longitude_deg,
                point.latitude_deg,
                point.longitude_deg,
            );
            if d < self.min_spacing_m {
                return;
            }
        }
        self.points.push_back(point);
        while self.points.len() > self.max_points {
            self.points.pop_front();
        }
    }

    /// The waypoints, newest first; only those at or before `until` when given.
    pub fn newest_first(&self, until: Option<ItsTimestamp>) -> Vec<Waypoint> {
        self.points
            .iter()
            .rev()
            .filter(|p| match (until, p.time) {
                (Some(limit), Some(t)) => t <= limit,
                _ => true,
            })
            .copied()
            .collect()
    }

    pub fn clear(&mut self) {
        self.points.clear();
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::poti::geodesy::offset_position;

    const T0: u64 = 720_000_000_000_000;

    fn at(north_m: f64, east_m: f64, ms: u64) -> Waypoint {
        let (lat, lon) = offset_position(41.3851, 2.1734, east_m, north_m);
        Waypoint {
            time: Some(ItsTimestamp::from_tai_micros(T0 + ms * 1_000)),
            latitude_deg: lat,
            longitude_deg: lon,
            altitude_m: Some(10.0),
        }
    }

    /// The first PathPoint is relative to the reference position, each next one
    /// to the previous point, with the travel time between them (CDD Path; TS
    /// 103 831 Annex A; EN 302 890-2 5.4.4).
    #[test]
    fn chained_path_offsets_and_times() {
        let reference = at(30.0, 0.0, 3_000);
        let history = [at(20.0, 0.0, 2_000), at(10.0, 0.0, 1_000), at(0.0, 0.0, 0)];
        let path = chained_path(&reference, &history, 40, true);
        assert_eq!(path.len(), 3);
        for step in &path {
            let ((dlat, dlon, dalt), dt) = step.to_cdd();
            // 10 m South: about −899 × 10⁻⁷° of latitude, every step, not cumulated.
            assert!((-901..=-897).contains(&dlat), "{dlat}");
            assert_eq!((dlon, dalt, dt), (0, 0, Some(100)));
        }
        // Without times, or beyond max_points.
        assert!(chained_path(&reference, &history, 40, false)
            .iter()
            .all(|s| s.delta_time_s.is_none()));
        assert_eq!(chained_path(&reference, &history, 2, true).len(), 2);
        // A point 2 km away is not representable: the path ends before it.
        let far = [
            at(20.0, 0.0, 2_000),
            at(-2_000.0, 0.0, 1_000),
            at(-2_010.0, 0.0, 0),
        ];
        assert_eq!(chained_path(&reference, &far, 40, true).len(), 1);
    }

    /// The history keeps points at least the minimum spacing apart, the newest
    /// `max_points`, and can be cut at an instant.
    #[test]
    fn path_history_records_the_trajectory() {
        let mut h = PathHistory::new(5.0, 3);
        for (i, north) in [0.0, 2.0, 6.0, 12.0, 18.0].into_iter().enumerate() {
            h.record(at(north, 0.0, i as u64 * 100));
        }
        // 2 m is skipped (< 5 m), 0 is dropped (max 3).
        let points = h.newest_first(None);
        assert_eq!(points.len(), 3);
        assert_eq!(points[0], at(18.0, 0.0, 400));
        assert_eq!(points[2], at(6.0, 0.0, 200));
        let until = h.newest_first(Some(ItsTimestamp::from_tai_micros(T0 + 300_000)));
        assert_eq!(until[0], at(12.0, 0.0, 300));
    }
}

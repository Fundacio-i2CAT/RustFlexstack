// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! ITS-S reference position (ETSI EN 302 890-2 V2.1.1 clause 6.2).
//!
//! A [`StationGeometry`] describes the bounding box of the station, where its
//! GNSS antenna is, and for multi-part vehicles (trailers, articulated buses,
//! trams, truck combinations) the further reference points (RefPoint IDs,
//! hitch offsets, overhangs, angles). It provides:
//! - the reference-position rule of each station type ([`ReferenceRule`]);
//! - the transform of an antenna position to reference point 0
//!   ([`StationGeometry::antenna_to_reference`]);
//! - the reference points of the station ([`StationGeometry::ref_points`]) and
//!   the checks of the data the standard requires ([`StationGeometry::validate`]).
//!
//! Frames: the **bounding-box frame** has its origin on the ground at the centre
//! of the front side of the bounding box (end A for trams), x forward, y left,
//! z up (ISO 8855). Lengths are in metres, angles in degrees.
//!
//! Positions of RefPoints other than 0 are described by their geometric
//! relation to RefPoint 0 (clause 6.2.2: "not expressed in terms of a WGS84
//! position"); this module does not compute their WGS84 positions.
//!
//! Mirrors `flexstack/facilities/poti/geometry.py`.

use super::geodesy::offset_position;

/// Type of ITS-S, with the codes of the CDD TrafficParticipantType
/// (TS 102 894-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StationType {
    Unknown = 0,
    Pedestrian = 1,
    Cyclist = 2,
    Moped = 3,
    Motorcycle = 4,
    PassengerCar = 5,
    Bus = 6,
    LightTruck = 7,
    HeavyTruck = 8,
    Trailer = 9,
    SpecialVehicle = 10,
    Tram = 11,
    LightVruVehicle = 12,
    Animal = 13,
    Agricultural = 14,
    /// Static infrastructure, e.g. an R-ITS-S (TrafficParticipantType 15).
    Infrastructure = 15,
}

impl StationType {
    /// From a CDD TrafficParticipantType code.
    pub fn from_code(code: u8) -> Option<Self> {
        use StationType::*;
        Some(match code {
            0 => Unknown,
            1 => Pedestrian,
            2 => Cyclist,
            3 => Moped,
            4 => Motorcycle,
            5 => PassengerCar,
            6 => Bus,
            7 => LightTruck,
            8 => HeavyTruck,
            9 => Trailer,
            10 => SpecialVehicle,
            11 => Tram,
            12 => LightVruVehicle,
            13 => Animal,
            14 => Agricultural,
            15 => Infrastructure,
            _ => return None,
        })
    }

    pub fn code(&self) -> u8 {
        *self as u8
    }

    /// The reference-position rule of the station type (clause 6.2).
    pub fn reference_rule(&self) -> ReferenceRule {
        use StationType::*;
        match self {
            // 6.2.2 cars / vans, 6.2.3 trucks, 6.2.4 buses, 6.2.3 trailers with
            // ITS-S, 6.2.8 trams. Special vehicles (6.2.7, none defined yet),
            // agricultural and unknown stations: same rule, as for road vehicles.
            PassengerCar | LightTruck | HeavyTruck | Bus | Trailer | Tram | SpecialVehicle
            | Agricultural | Unknown => ReferenceRule::FrontCentre,
            // 6.2.5 motorcycles, mopeds and bicycles.
            Cyclist | Moped | Motorcycle => ReferenceRule::BoxCentre,
            // 6.2.6 pedestrians. Light VRU vehicles (skates, skateboards) and
            // animals are not covered by EN 302 890-2: treated as pedestrians.
            Pedestrian | LightVruVehicle | Animal => ReferenceRule::FaceSide,
            // 6.2.9 R-ITS-S.
            Infrastructure => ReferenceRule::Antenna,
        }
    }
}

/// Where the reference position of a station type is (clause 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceRule {
    /// Ground, centre of the front side of the bounding box (6.2.2–6.2.4, 6.2.8).
    FrontCentre,
    /// Ground, centre of the (non-tilted) bounding box (6.2.5).
    BoxCentre,
    /// Ground, centre of the face side of the bounding box (6.2.6).
    FaceSide,
    /// Ground position of the communication antenna (6.2.9).
    Antenna,
}

/// Active driving end of a tram (6.2.8): the reference position follows the driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DrivingEnd {
    /// Driven from end A (the front of the bounding-box frame).
    #[default]
    A,
    /// Driven from end B (the rear of the bounding-box frame).
    B,
}

/// Kind of a towed or articulated part (6.2.2–6.2.5, 6.2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrailerKind {
    /// Small or 4+ wheeled trailer, articulation of a bus or tram part: its
    /// reference is the centre of its front side (Figures 7, 13).
    Basic,
    /// Overhanging (semi-)trailer: its reference is the overhanging turning
    /// point (Figure 14).
    Overhanging,
}

/// A towed / articulated part: RefPoint ID `ref_point_id` (6.2.2–6.2.5, 6.2.8).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrailerData {
    pub ref_point_id: u8,
    pub kind: TrailerKind,
    /// Total length of the part (m).
    pub length_m: f64,
    pub width_m: Option<f64>,
    /// HitchOffset: shift of this RefPoint from the towing RefPoint along the
    /// towing part's x axis (m, Figure 7).
    pub hitch_offset_m: f64,
    /// FrontOverhang / RearOverhang / ExtRearOverhang of an overhanging trailer (m).
    pub front_overhang_m: Option<f64>,
    pub rear_overhang_m: Option<f64>,
    pub ext_rear_overhang_m: Option<f64>,
    /// RefPointAngle (degrees) of this RefPoint relative to the x axis of the
    /// previous RefPoint (6.2.3), when measured.
    pub angle_deg: Option<f64>,
}

impl TrailerData {
    /// A basic trailer / articulated part of `length_m`.
    pub fn basic(ref_point_id: u8, length_m: f64) -> Self {
        Self {
            ref_point_id,
            kind: TrailerKind::Basic,
            length_m,
            width_m: None,
            hitch_offset_m: 0.0,
            front_overhang_m: None,
            rear_overhang_m: None,
            ext_rear_overhang_m: None,
            angle_deg: None,
        }
    }

    /// An overhanging trailer: overhangs in front of / behind its turning point.
    pub fn overhanging(ref_point_id: u8, front_overhang_m: f64, rear_overhang_m: f64) -> Self {
        Self {
            kind: TrailerKind::Overhanging,
            front_overhang_m: Some(front_overhang_m),
            rear_overhang_m: Some(rear_overhang_m),
            ..Self::basic(ref_point_id, front_overhang_m + rear_overhang_m)
        }
    }
}

/// A reference point of the station (6.2): RefPoint ID 0 is the reference
/// position; the others are described relative to the previous one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RefPoint {
    pub id: u8,
    /// Distance behind the previous RefPoint along its x axis (m): the vehicle
    /// length / HitchPointOffset for ID 1, plus the HitchOffset of a trailer.
    pub offset_from_previous_m: f64,
    /// RefPointAngle (degrees), when known.
    pub angle_deg: Option<f64>,
}

/// A violation of the data the standard requires for a geometry (6.2).
#[derive(Debug, Clone, PartialEq)]
pub enum GeometryError {
    /// RefPoint IDs of the parts are not 1, 2, 3 …
    RefPointIds,
    /// An overhanging trailer without FrontOverhang / RearOverhang (6.2.3).
    MissingOverhang(u8),
    /// Front + rear (+ ext rear) overhang ≠ trailer length (6.2.3).
    OverhangSum(u8),
    /// A trailer that tows an overhanging trailer without ExtRearOverhang (6.2.3).
    MissingExtRearOverhang(u8),
    /// An articulated bus / two-wheeler trailer without length or RefPointAngle
    /// (6.2.4, 6.2.5).
    MissingTrailerAngle(u8),
    /// A towing vehicle without the position of RefPoint ID 1 (HitchPointOffset).
    MissingHitchPointOffset,
    /// A non-positive or non-finite length.
    Dimensions,
}

/// Geometry of an ITS-S (6.2).
#[derive(Debug, Clone, PartialEq)]
pub struct StationGeometry {
    pub station_type: StationType,
    /// Bounding-box length and width (m), mirrors excluded. For a tram, the
    /// length of the whole combination (6.2.8).
    pub length_m: f64,
    pub width_m: f64,
    /// GNSS antenna in the bounding-box frame (x forward from the front side,
    /// y left, z up from the ground), m. Usually x < 0.
    pub antenna: (f64, f64, f64),
    /// Trams: the end the tram is driven from (6.2.8).
    pub driving_end: DrivingEnd,
    /// HitchPointOffset ID 0: distance from RefPoint 0 to RefPoint 1 (rear of a
    /// rigid truck, overhanging turning point of a tractor; vehicle length by
    /// default).
    pub hitch_point_offset_m: Option<f64>,
    /// Towed / articulated parts, RefPoint IDs 1, 2, … (6.2.2–6.2.5, 6.2.8).
    pub trailers: Vec<TrailerData>,
}

impl StationGeometry {
    /// A single-part station of `length_m` × `width_m` with its antenna at
    /// `antenna` in the bounding-box frame.
    pub fn new(
        station_type: StationType,
        length_m: f64,
        width_m: f64,
        antenna: (f64, f64, f64),
    ) -> Self {
        Self {
            station_type,
            length_m,
            width_m,
            antenna,
            driving_end: DrivingEnd::A,
            hitch_point_offset_m: None,
            trailers: Vec::new(),
        }
    }

    /// Check the data the standard requires for this geometry (6.2).
    pub fn validate(&self) -> Result<(), GeometryError> {
        let positive = |v: f64| v.is_finite() && v > 0.0;
        if !positive(self.length_m) || !positive(self.width_m) {
            return Err(GeometryError::Dimensions);
        }
        for (i, t) in self.trailers.iter().enumerate() {
            if usize::from(t.ref_point_id) != i + 1 {
                return Err(GeometryError::RefPointIds);
            }
            if !positive(t.length_m) {
                return Err(GeometryError::Dimensions);
            }
            if t.kind == TrailerKind::Overhanging {
                let (Some(front), Some(rear)) = (t.front_overhang_m, t.rear_overhang_m) else {
                    return Err(GeometryError::MissingOverhang(t.ref_point_id));
                };
                let sum = front + rear + t.ext_rear_overhang_m.unwrap_or(0.0);
                if (sum - t.length_m).abs() > 0.01 {
                    return Err(GeometryError::OverhangSum(t.ref_point_id));
                }
            }
            let next_overhanging = self
                .trailers
                .get(i + 1)
                .is_some_and(|n| n.kind == TrailerKind::Overhanging);
            if next_overhanging && t.ext_rear_overhang_m.is_none() {
                return Err(GeometryError::MissingExtRearOverhang(t.ref_point_id));
            }
        }
        if let Some(first) = self.trailers.first() {
            use StationType::*;
            let needs_angle = matches!(self.station_type, Bus | Cyclist | Moped | Motorcycle);
            if needs_angle && first.angle_deg.is_none() {
                return Err(GeometryError::MissingTrailerAngle(first.ref_point_id));
            }
            let tractor = first.kind == TrailerKind::Overhanging;
            if tractor && self.hitch_point_offset_m.is_none() {
                return Err(GeometryError::MissingHitchPointOffset);
            }
        }
        Ok(())
    }

    /// Reference position in the bounding-box frame (x, y), clause 6.2.
    pub fn reference_in_box(&self) -> (f64, f64) {
        match self.station_type.reference_rule() {
            ReferenceRule::FrontCentre | ReferenceRule::FaceSide => match self.driving_end {
                DrivingEnd::A => (0.0, 0.0),
                DrivingEnd::B => (-self.length_m, 0.0),
            },
            ReferenceRule::BoxCentre => (-self.length_m / 2.0, 0.0),
            ReferenceRule::Antenna => (self.antenna.0, self.antenna.1),
        }
    }

    /// Horizontal distance (m) between the antenna and the reference position:
    /// the lever arm of the antenna → reference transform.
    pub fn lever_arm_m(&self) -> f64 {
        let (rx, ry) = self.reference_in_box();
        (rx - self.antenna.0).hypot(ry - self.antenna.1)
    }

    /// The reference position (latitude, longitude, altitude at ground) of an
    /// antenna position, given the orientation of the vehicle's x axis
    /// (degrees from North, clockwise: the vehicleOrientationAngle, or the
    /// heading when driving forwards, see [`super::KinematicState::orientation_deg`]).
    /// Trams driven from end B move towards −x of the box frame.
    pub fn antenna_to_reference(
        &self,
        latitude_deg: f64,
        longitude_deg: f64,
        altitude_m: Option<f64>,
        orientation_deg: f64,
    ) -> (f64, f64, Option<f64>) {
        let (rx, ry) = self.reference_in_box();
        let (dx, dy) = (rx - self.antenna.0, ry - self.antenna.1);
        // Orientation of the box frame's x axis.
        let yaw = match (self.station_type, self.driving_end) {
            (StationType::Tram, DrivingEnd::B) => orientation_deg + 180.0,
            _ => orientation_deg,
        };
        let (d_east, d_north) = super::geodesy::vehicle_to_east_north(dx, dy, yaw);
        let (lat, lon) = offset_position(latitude_deg, longitude_deg, d_east, d_north);
        (lat, lon, altitude_m.map(|a| a - self.antenna.2))
    }

    /// The reference points of the station (Tables 1 and 4): ID 0 and, for
    /// multi-part stations, the hitch / turning point and the parts.
    pub fn ref_points(&self) -> Vec<RefPoint> {
        let mut points = vec![RefPoint {
            id: 0,
            offset_from_previous_m: 0.0,
            angle_deg: None,
        }];
        let mut previous_offset = self.hitch_point_offset_m.unwrap_or(self.length_m);
        for t in &self.trailers {
            points.push(RefPoint {
                id: t.ref_point_id,
                offset_from_previous_m: previous_offset + t.hitch_offset_m,
                angle_deg: t.angle_deg,
            });
            previous_offset = match t.kind {
                TrailerKind::Basic => t.length_m,
                TrailerKind::Overhanging => t.rear_overhang_m.unwrap_or(t.length_m),
            };
        }
        points
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::poti::geodesy::local_tangent_plane;

    /// East / North (m) of the reference position from the antenna.
    fn shift(g: &StationGeometry, heading: f64) -> (f64, f64, Option<f64>) {
        let (lat, lon, alt) = g.antenna_to_reference(41.0, 2.0, Some(10.0), heading);
        let (e, n, _) = local_tangent_plane((41.0, 2.0, 0.0), (lat, lon, 0.0));
        (e, n, alt)
    }

    fn close(a: (f64, f64), b: (f64, f64)) -> bool {
        (a.0 - b.0).abs() < 1e-3 && (a.1 - b.1).abs() < 1e-3
    }

    /// A reference position is defined for every station type (6.2.1).
    #[test]
    fn every_station_type_has_a_reference() {
        for code in 0..=15 {
            let t = StationType::from_code(code).unwrap();
            assert_eq!(t.code(), code);
            let _ = t.reference_rule();
        }
        assert_eq!(StationType::from_code(16), None);
    }

    /// Passenger car: ground, front centre; antenna 1,5 m behind it, 1,4 m up (6.2.2).
    #[test]
    fn passenger_car_front_centre() {
        let g = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (-1.5, 0.0, 1.4));
        assert_eq!(g.station_type.reference_rule(), ReferenceRule::FrontCentre);
        // Heading North: the reference is 1,5 m North of the antenna, at ground.
        let (e, n, alt) = shift(&g, 0.0);
        assert!(close((e, n), (0.0, 1.5)), "{e} {n}");
        assert_eq!(alt, Some(10.0 - 1.4));
        // Heading East.
        let (e, n, _) = shift(&g, 90.0);
        assert!(close((e, n), (1.5, 0.0)), "{e} {n}");
        // Antenna 0,3 m left of the axis, heading North: reference 0,3 m East.
        let g = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (-1.5, 0.3, 1.4));
        let (e, n, _) = shift(&g, 0.0);
        assert!(close((e, n), (0.3, 1.5)), "{e} {n}");
        // RefPoint ID 1 one vehicle length behind (6.2.2).
        assert_eq!(g.ref_points()[0].id, 0);
        assert!(g.validate().is_ok());
    }

    /// Trailer behind a car: its RefPoint after the car's, shifted by HitchOffset (6.2.2).
    #[test]
    fn trailer() {
        let mut g = StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (-1.5, 0.0, 1.4));
        let mut trailer = TrailerData::basic(1, 3.0);
        trailer.hitch_offset_m = 0.4;
        g.trailers.push(trailer);
        assert!(g.validate().is_ok());
        let points = g.ref_points();
        assert_eq!(points.iter().map(|p| p.id).collect::<Vec<_>>(), vec![0, 1]);
        assert!((points[1].offset_from_previous_m - 4.9).abs() < 1e-9);
        // A trailer equipped with its own ITS-S: front centre (6.2.3, Figure 7).
        assert_eq!(
            StationType::Trailer.reference_rule(),
            ReferenceRule::FrontCentre
        );
    }

    /// Trucks: front centre; RefPoint 1 at the rear (rigid) or the turning point (tractor) (6.2.3).
    #[test]
    fn trucks() {
        let rigid = StationGeometry::new(StationType::HeavyTruck, 12.0, 2.55, (-2.0, 0.0, 3.5));
        assert_eq!(rigid.reference_in_box(), (0.0, 0.0));
        assert!((rigid.ref_points()[0].offset_from_previous_m).abs() < 1e-9);
        let mut tractor = rigid.clone();
        tractor.length_m = 6.0;
        tractor.hitch_point_offset_m = Some(4.2);
        tractor
            .trailers
            .push(TrailerData::overhanging(1, 1.6, 12.0));
        assert!(tractor.validate().is_ok());
        assert!((tractor.ref_points()[1].offset_from_previous_m - 4.2).abs() < 1e-9);
        tractor.hitch_point_offset_m = None;
        assert_eq!(
            tractor.validate(),
            Err(GeometryError::MissingHitchPointOffset)
        );
    }

    /// Overhanging trailers: overhangs sum to the length; a second overhanging
    /// trailer needs ExtRearOverhang (6.2.3).
    #[test]
    fn overhanging_trailers() {
        let mut g = StationGeometry::new(StationType::HeavyTruck, 6.0, 2.55, (-2.0, 0.0, 3.5));
        g.hitch_point_offset_m = Some(4.2);
        let mut first = TrailerData::overhanging(1, 1.5, 8.0);
        first.length_m = 10.0;
        g.trailers.push(first);
        assert_eq!(g.validate(), Err(GeometryError::OverhangSum(1)));
        g.trailers[0].ext_rear_overhang_m = Some(0.5);
        assert!(g.validate().is_ok());
        g.trailers[0].ext_rear_overhang_m = None;
        g.trailers[0].length_m = 9.5;
        g.trailers.push(TrailerData::overhanging(2, 1.0, 7.0));
        assert_eq!(g.validate(), Err(GeometryError::MissingExtRearOverhang(1)));
        g.trailers[0].ext_rear_overhang_m = Some(1.0);
        g.trailers[0].length_m = 10.5;
        assert!(g.validate().is_ok());
        let mut missing = TrailerData::overhanging(1, 1.0, 7.0);
        missing.front_overhang_m = None;
        g.trailers = vec![missing];
        assert_eq!(g.validate(), Err(GeometryError::MissingOverhang(1)));
    }

    /// RefPointAngles are kept per RefPoint, relative to the previous one (6.2.3).
    #[test]
    fn ref_point_angles() {
        let mut g = StationGeometry::new(StationType::HeavyTruck, 6.0, 2.55, (-2.0, 0.0, 3.5));
        g.hitch_point_offset_m = Some(4.2);
        let mut t1 = TrailerData::overhanging(1, 1.5, 8.0);
        t1.angle_deg = Some(-12.0);
        t1.ext_rear_overhang_m = Some(0.5);
        t1.length_m = 10.0;
        let mut t2 = TrailerData::overhanging(2, 1.0, 7.0);
        t2.angle_deg = Some(5.0);
        g.trailers = vec![t1, t2];
        assert!(g.validate().is_ok());
        let angles: Vec<_> = g.ref_points().iter().map(|p| p.angle_deg).collect();
        assert_eq!(angles, vec![None, Some(-12.0), Some(5.0)]);
        // IDs of the parts must be 1, 2, …
        g.trailers[1].ref_point_id = 3;
        assert_eq!(g.validate(), Err(GeometryError::RefPointIds));
    }

    /// Buses: front centre; an articulated bus provides trailer length and angle (6.2.4).
    #[test]
    fn bus() {
        let mut bus = StationGeometry::new(StationType::Bus, 18.0, 2.55, (-3.0, 0.0, 3.0));
        assert_eq!(bus.reference_in_box(), (0.0, 0.0));
        bus.hitch_point_offset_m = Some(11.0);
        bus.trailers.push(TrailerData::basic(1, 7.0));
        assert_eq!(bus.validate(), Err(GeometryError::MissingTrailerAngle(1)));
        bus.trailers[0].angle_deg = Some(3.0);
        assert!(bus.validate().is_ok());
    }

    /// Two-wheelers: ground centre of the bounding box; with a trailer, its
    /// length and angle (6.2.5).
    #[test]
    fn two_wheelers() {
        for t in [
            StationType::Cyclist,
            StationType::Moped,
            StationType::Motorcycle,
        ] {
            let g = StationGeometry::new(t, 2.0, 0.8, (-1.0, 0.0, 1.0));
            assert_eq!(g.reference_in_box(), (-1.0, 0.0));
            // Antenna at the centre: the reference is under it.
            let (e, n, alt) = shift(&g, 30.0);
            assert!(close((e, n), (0.0, 0.0)) && alt == Some(9.0), "{t:?}");
            let mut with_trailer = g.clone();
            with_trailer.trailers.push(TrailerData::basic(1, 1.2));
            assert_eq!(
                with_trailer.validate(),
                Err(GeometryError::MissingTrailerAngle(1))
            );
        }
    }

    /// Pedestrians: ground centre of the face side (6.2.6).
    #[test]
    fn pedestrian() {
        // Phone in a pocket 0,1 m behind the face side, heading North.
        let g = StationGeometry::new(StationType::Pedestrian, 0.4, 0.6, (-0.1, 0.0, 1.0));
        assert_eq!(g.station_type.reference_rule(), ReferenceRule::FaceSide);
        let (e, n, _) = shift(&g, 0.0);
        assert!(close((e, n), (0.0, 0.1)), "{e} {n}");
    }

    /// Trams: front centre of the active driving end; length of the combination (6.2.8).
    #[test]
    fn tram_follows_the_driver() {
        // 30 m tram, antenna 10 m behind end A.
        let mut g = StationGeometry::new(StationType::Tram, 30.0, 2.65, (-10.0, 0.0, 3.5));
        // Driven from end A, heading North: reference 10 m North of the antenna.
        let (e, n, _) = shift(&g, 0.0);
        assert!(close((e, n), (0.0, 10.0)), "{e} {n}");
        // Driven from end B, heading South (towards end B): reference 20 m South.
        g.driving_end = DrivingEnd::B;
        assert_eq!(g.reference_in_box(), (-30.0, 0.0));
        let (e, n, _) = shift(&g, 180.0);
        assert!(close((e, n), (0.0, -20.0)), "{e} {n}");
    }

    /// R-ITS-S: the ground position of its antenna (6.2.9).
    #[test]
    fn roadside_unit() {
        let g = StationGeometry::new(StationType::Infrastructure, 1.0, 1.0, (0.0, 0.0, 6.0));
        let (e, n, alt) = shift(&g, 123.0);
        assert!(close((e, n), (0.0, 0.0)));
        assert_eq!(alt, Some(4.0));
        assert_eq!(g.lever_arm_m(), 0.0);
    }

    #[test]
    fn dimensions_are_checked() {
        let g = StationGeometry::new(StationType::PassengerCar, 0.0, 1.8, (0.0, 0.0, 0.0));
        assert_eq!(g.validate(), Err(GeometryError::Dimensions));
    }
}

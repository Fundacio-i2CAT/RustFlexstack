// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! WGS84 geodesy of the PoTi entity (ETSI EN 302 890-2 V2.1.1 clauses 5.4.4,
//! 6.1 and 6.3.3.1).
//!
//! - [`distance_m`]: distance between two absolute positions with the radii of
//!   curvature of the WGS84 ellipsoid. Within 0,001 % of the geodesic for ITS
//!   ranges (tested against GeographicLib), well inside the 0,55 % of clause
//!   6.3.3.1; a sphere of 6 371 km is 0,56 % off along a meridian at the equator.
//! - [`local_tangent_plane`]: exact East-North-Up coordinates of a position
//!   relative to an origin (ECEF → ENU), the "local tangent plane" method
//!   recommended by clause 5.4.4 for relevance areas (ETSI EN 302 931).
//! - [`offset_position`]: a position moved by metric East / North offsets.
//! - Reference coordinate system conversion (5.4.4): the vehicle
//!   coordinate system (ISO 8855, x forward, y left) ↔ local East / North
//!   ([`vehicle_to_east_north`], [`east_north_to_vehicle`]), a WGS84 position ↔
//!   vehicle coordinates of a station ([`to_vehicle_frame`],
//!   [`from_vehicle_frame`]) and relative positions as in DeltaReferencePosition
//!   ([`DeltaPosition`], e.g. DENM traces). ITRF14 / ETRS89 are not converted:
//!   WGS84 is taken as aligned with the current ITRF (6.1 NOTE 4); the
//!   ETRS89 drift (6.1 NOTE 7) matters with augmentation services only.
//!
//! Mirrors `flexstack/facilities/poti/geodesy.py`.

/// WGS84 semi-major axis (m).
pub const WGS84_A: f64 = 6_378_137.0;
/// WGS84 flattening.
pub const WGS84_F: f64 = 1.0 / 298.257_223_563;
/// WGS84 first eccentricity squared.
pub const WGS84_E2: f64 = WGS84_F * (2.0 - WGS84_F);

/// Meridian (M) and prime-vertical (N) radii of curvature at latitude `lat_rad`.
pub fn radii_of_curvature(lat_rad: f64) -> (f64, f64) {
    let s = lat_rad.sin();
    let w = 1.0 - WGS84_E2 * s * s;
    let n = WGS84_A / w.sqrt();
    let m = WGS84_A * (1.0 - WGS84_E2) / (w * w.sqrt());
    (m, n)
}

/// Distance in metres between two WGS84 positions (degrees), on the ellipsoid
/// with the radii of curvature at the mean latitude (EN 302 890-2 6.3.3.1).
/// Meant for ITS ranges (up to some tens of km).
pub fn distance_m(lat1_deg: f64, lon1_deg: f64, lat2_deg: f64, lon2_deg: f64) -> f64 {
    let (p1, p2) = (lat1_deg.to_radians(), lat2_deg.to_radians());
    let pm = (p1 + p2) / 2.0;
    let (m, n) = radii_of_curvature(pm);
    let d_north = (p2 - p1) * m;
    let d_east = wrap_longitude_deg(lon2_deg - lon1_deg).to_radians() * n * pm.cos();
    d_north.hypot(d_east)
}

/// Longitude difference normalised to (−180°, 180°].
fn wrap_longitude_deg(d: f64) -> f64 {
    let w = (d + 180.0).rem_euclid(360.0) - 180.0;
    if w == -180.0 {
        180.0
    } else {
        w
    }
}

/// ECEF coordinates (m) of a WGS84 position (degrees, height above the ellipsoid).
pub fn to_ecef(lat_deg: f64, lon_deg: f64, alt_m: f64) -> (f64, f64, f64) {
    let (lat, lon) = (lat_deg.to_radians(), lon_deg.to_radians());
    let (_, n) = radii_of_curvature(lat);
    (
        (n + alt_m) * lat.cos() * lon.cos(),
        (n + alt_m) * lat.cos() * lon.sin(),
        (n * (1.0 - WGS84_E2) + alt_m) * lat.sin(),
    )
}

/// East, North, Up (m) of a position in the local tangent plane at `origin`
/// (both WGS84 degrees and heights above the ellipsoid), EN 302 890-2 5.4.4.
pub fn local_tangent_plane(origin: (f64, f64, f64), point: (f64, f64, f64)) -> (f64, f64, f64) {
    let (ox, oy, oz) = to_ecef(origin.0, origin.1, origin.2);
    let (px, py, pz) = to_ecef(point.0, point.1, point.2);
    let (dx, dy, dz) = (px - ox, py - oy, pz - oz);
    let (lat, lon) = (origin.0.to_radians(), origin.1.to_radians());
    let (sl, cl, so, co) = (lat.sin(), lat.cos(), lon.sin(), lon.cos());
    let east = -so * dx + co * dy;
    let north = -sl * co * dx - sl * so * dy + cl * dz;
    let up = cl * co * dx + cl * so * dy + sl * dz;
    (east, north, up)
}

/// The position `d_east_m` East and `d_north_m` North of `(lat, lon)` (degrees),
/// with the radii of curvature at the start latitude (offsets of metres to
/// kilometres: reference-point shifts, short predictions).
pub fn offset_position(lat_deg: f64, lon_deg: f64, d_east_m: f64, d_north_m: f64) -> (f64, f64) {
    let lat = lat_deg.to_radians();
    let (m, n) = radii_of_curvature(lat);
    let new_lat = lat_deg + (d_north_m / m).to_degrees();
    let new_lon = lon_deg + (d_east_m / (n * lat.cos())).to_degrees();
    (new_lat, wrap_longitude_deg(new_lon))
}

// ── Reference coordinate system conversion (5.4.4) ───────────────────────────

/// East / North (m) of a vector given in the vehicle coordinate system
/// (ISO 8855: `x` forward, `y` left) of a vehicle whose x axis points
/// `yaw_deg` from North, clockwise (vehicleOrientationAngle).
pub fn vehicle_to_east_north(x: f64, y: f64, yaw_deg: f64) -> (f64, f64) {
    let yaw = yaw_deg.to_radians();
    // x forward → (sin, cos) in (East, North); y left → (−cos, sin).
    (x * yaw.sin() - y * yaw.cos(), x * yaw.cos() + y * yaw.sin())
}

/// The inverse of [`vehicle_to_east_north`].
pub fn east_north_to_vehicle(east: f64, north: f64, yaw_deg: f64) -> (f64, f64) {
    let yaw = yaw_deg.to_radians();
    (
        east * yaw.sin() + north * yaw.cos(),
        -east * yaw.cos() + north * yaw.sin(),
    )
}

/// Vehicle coordinates (x forward, y left, m) of a WGS84 position relative to
/// a station at `origin` (latitude, longitude) oriented `yaw_deg`, through the
/// local tangent plane at the station (ground plane on the ellipsoid, 6.1).
pub fn to_vehicle_frame(origin: (f64, f64), yaw_deg: f64, point: (f64, f64)) -> (f64, f64) {
    let (e, n, _) = local_tangent_plane((origin.0, origin.1, 0.0), (point.0, point.1, 0.0));
    east_north_to_vehicle(e, n, yaw_deg)
}

/// The WGS84 position (latitude, longitude) at vehicle coordinates (x, y) of a
/// station at `origin` oriented `yaw_deg`.
pub fn from_vehicle_frame(origin: (f64, f64), yaw_deg: f64, x: f64, y: f64) -> (f64, f64) {
    let (e, n) = vehicle_to_east_north(x, y, yaw_deg);
    offset_position(origin.0, origin.1, e, n)
}

/// A position relative to a reference position (CDD DeltaReferencePosition):
/// differences of latitude and longitude (degrees, the longitude wrapped to
/// ±180°) and of height (m, `None` when either height is unknown).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeltaPosition {
    pub delta_latitude_deg: f64,
    pub delta_longitude_deg: f64,
    pub delta_altitude_m: Option<f64>,
}

impl DeltaPosition {
    /// `point` relative to `reference` (latitude, longitude, height).
    pub fn between(reference: (f64, f64, Option<f64>), point: (f64, f64, Option<f64>)) -> Self {
        Self {
            delta_latitude_deg: point.0 - reference.0,
            delta_longitude_deg: wrap_longitude_deg(point.1 - reference.1),
            delta_altitude_m: point.2.zip(reference.2).map(|(p, r)| p - r),
        }
    }

    /// CDD encoding: (DeltaLatitude, DeltaLongitude, DeltaAltitude).
    pub fn to_cdd(&self) -> (i32, i32, i16) {
        use super::units;
        (
            units::delta_latitude_longitude(Some(self.delta_latitude_deg)),
            units::delta_latitude_longitude(Some(self.delta_longitude_deg)),
            units::delta_altitude(self.delta_altitude_m),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference geodesic distances (m): GeographicLib `Geodesic.WGS84.Inverse`
    /// (Karney), computed 2026-11-30 with geographiclib 2.x.
    const GEODESICS: [((f64, f64, f64, f64), f64); 9] = [
        ((0.0, 0.0, 0.01, 0.0), 1105.7428),
        ((0.0, 0.0, 0.0, 0.01), 1113.1949),
        ((41.3851, 2.1734, 41.3852, 2.1735), 13.9035),
        ((41.3851, 2.1734, 41.39, 2.18), 775.1699),
        ((41.3851, 2.1734, 41.8, 2.6), 58211.4477),
        ((60.0, 10.0, 60.05, 10.1), 7881.7121),
        ((-33.9, 151.2, -33.85, 151.25), 7222.0502),
        ((70.0, 25.0, 70.2, 25.0), 22312.6572),
        ((45.0, 0.0, 45.0, 0.5), 39423.3550),
    ];

    /// Distances between absolute positions better than 0,55 % (6.3.3.1).
    #[test]
    fn distance_accuracy() {
        for ((a, b, c, d), reference) in GEODESICS {
            let error = (distance_m(a, b, c, d) - reference).abs() / reference;
            assert!(error < 0.0055, "{a},{b} → {c},{d}: {:.4} %", error * 100.0);
            // In fact within 0,001 % (and 1 mm rounding of the references).
            assert!(
                error < 1e-5 + 1e-3 / reference,
                "{a},{b} → {c},{d}: {:.6} %",
                error * 100.0
            );
        }
        // Across the antimeridian.
        assert!((distance_m(0.0, 179.995, 0.0, -179.995) - 2.0 * 556.597).abs() < 0.01);
    }

    /// Local tangent plane (5.4.4, EN 302 931): East / North of a point match the
    /// geodesic distance and azimuth (GeographicLib) within 0,01 %.
    #[test]
    fn local_tangent_plane_matches_geographiclib() {
        // (origin, point, reference east, reference north) from
        // GeographicLib: s12 · sin(azi1), s12 · cos(azi1).
        type Case = ((f64, f64), (f64, f64), f64, f64);
        let cases: [Case; 5] = [
            ((41.3851, 2.1734), (41.3852, 2.1735), 8.3643, 11.1061),
            ((41.3851, 2.1734), (41.39, 2.18), 552.0062, 544.2219),
            ((60.0, 10.0), (60.05, 10.1), 5571.5766, 5574.8470),
            ((-33.9, 151.2), (-33.85, 151.25), 4627.3432, 5544.8809),
            ((0.0, 0.0), (0.01, 0.0), 0.0, 1105.7428),
        ];
        for (o, p, e_ref, n_ref) in cases {
            let (e, n, u) = local_tangent_plane((o.0, o.1, 0.0), (p.0, p.1, 0.0));
            let s = e_ref.hypot(n_ref);
            assert!((e - e_ref).abs() < 1e-4 * s + 1e-3, "east {e} vs {e_ref}");
            assert!((n - n_ref).abs() < 1e-4 * s + 1e-3, "north {n} vs {n_ref}");
            // The plane lies below the curved surface: up ≈ −s² / (2 R).
            assert!(
                u <= 0.0 && u > -s * s / (2.0 * 6.3e6) * 1.1 - 1e-6,
                "up {u}"
            );
        }
        assert_eq!(
            local_tangent_plane((10.0, 20.0, 5.0), (10.0, 20.0, 5.0)),
            (0.0, 0.0, 0.0)
        );
        let (_, _, up) = local_tangent_plane((10.0, 20.0, 0.0), (10.0, 20.0, 7.5));
        assert!((up - 7.5).abs() < 1e-6);
    }

    #[test]
    fn offset_position_round_trip() {
        let (lat, lon) = offset_position(41.3851, 2.1734, 30.0, -40.0);
        let (e, n, _) = local_tangent_plane((41.3851, 2.1734, 0.0), (lat, lon, 0.0));
        assert!(
            (e - 30.0).abs() < 1e-3 && (n + 40.0).abs() < 1e-3,
            "{e} {n}"
        );
        assert!((distance_m(41.3851, 2.1734, lat, lon) - 50.0).abs() < 1e-3);
    }

    /// Vehicle frame ↔ East / North ↔ WGS84, and relative positions (5.4.4).
    #[test]
    fn reference_system_conversion() {
        // Heading East (90°): forward is East, left is North.
        let (e, n) = vehicle_to_east_north(10.0, 2.0, 90.0);
        assert!((e - 10.0).abs() < 1e-9 && (n - 2.0).abs() < 1e-9, "{e} {n}");
        let (x, y) = east_north_to_vehicle(e, n, 90.0);
        assert!((x - 10.0).abs() < 1e-9 && (y - 2.0).abs() < 1e-9);
        // Heading North: left is West.
        let (e, n) = vehicle_to_east_north(0.0, 1.0, 0.0);
        assert!((e + 1.0).abs() < 1e-9 && n.abs() < 1e-9);
        // WGS84 round trip at 30° yaw, 50 m ahead and 5 m to the right.
        let origin = (41.3851, 2.1734);
        let p = from_vehicle_frame(origin, 30.0, 50.0, -5.0);
        let (x, y) = to_vehicle_frame(origin, 30.0, p);
        assert!((x - 50.0).abs() < 1e-3 && (y + 5.0).abs() < 1e-3, "{x} {y}");
        // DeltaReferencePosition, across the antimeridian too.
        let d = DeltaPosition::between(
            (41.0, 179.9999, Some(10.0)),
            (41.0001, -179.9999, Some(11.5)),
        );
        assert!((d.delta_latitude_deg - 0.0001).abs() < 1e-12);
        assert!((d.delta_longitude_deg - 0.0002).abs() < 1e-9);
        assert_eq!(d.to_cdd(), (1000, 2000, 150));
        assert_eq!(
            DeltaPosition::between((0.0, 0.0, None), (0.0, 0.0, Some(1.0))).delta_altitude_m,
            None
        );
    }
}

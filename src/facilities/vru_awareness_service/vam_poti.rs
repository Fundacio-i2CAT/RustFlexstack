// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! VAM content from the PoTi entity (ETSI EN 302 890-2 V2.1.1 clause 5.5.5,
//! Table 4; ETSI TS 103 300-3).
//!
//! [`apply_poti_state`] writes the reference position (for a pedestrian, the
//! face side of the bounding box, EN 302 890-2 6.2.6), altitude, heading,
//! speed, their 95 % confidences and the generation time of a PoTi state into a
//! VAM, through the CDD encodings of [`crate::facilities::poti::units`], and
//! the release 2 quantities the state has (EN 302 890-2 6.1, 6.3.2.5): longitudinal,
//! lateral and vertical acceleration, curvature and its calculation mode, yaw
//! rate, orientation (the attitude's vehicleOrientationAngle) and roll angle,
//! with their 95 % confidences; those the state lacks keep the VAM's values.
//!
//! Mirrors `flexstack/facilities/vru_awareness_service/vam_poti.py`.

use super::vam_bindings::etsi_its_cdd::{
    AccelerationConfidence, AltitudeConfidence, AltitudeValue, AngleConfidence, CartesianAngle,
    CartesianAngleValue, Curvature, CurvatureCalculationMode, CurvatureConfidence, CurvatureValue,
    GenerationDeltaTime, LateralAcceleration, LateralAccelerationValue, Latitude, Longitude,
    LongitudinalAcceleration, LongitudinalAccelerationValue, PositionConfidenceEllipse,
    SemiAxisLength, SpeedConfidence, SpeedValue, VerticalAcceleration, VerticalAccelerationValue,
    Wgs84Angle, Wgs84AngleConfidence, Wgs84AngleValue, YawRate, YawRateConfidence, YawRateValue,
};
use super::vam_coder::Vam;
use crate::facilities::location_service::GpsFix;
use crate::facilities::poti::{units, KinematicState};

/// AltitudeConfidence of a CDD code (0 … 15).
fn altitude_confidence_of_code(code: u8) -> AltitudeConfidence {
    use AltitudeConfidence::*;
    match code {
        0 => alt_000_01,
        1 => alt_000_02,
        2 => alt_000_05,
        3 => alt_000_10,
        4 => alt_000_20,
        5 => alt_000_50,
        6 => alt_001_00,
        7 => alt_002_00,
        8 => alt_005_00,
        9 => alt_010_00,
        10 => alt_020_00,
        11 => alt_050_00,
        12 => alt_100_00,
        13 => alt_200_00,
        14 => outOfRange,
        _ => unavailable,
    }
}

/// Write the PoTi state into the basic container (reference position, its
/// confidence ellipse, altitude and its confidence), the VRU high-frequency
/// container (heading, speed and their confidences) and `generationDeltaTime`.
pub fn apply_poti_state(vam: &mut Vam, state: &KinematicState) {
    let c = &state.confidence;
    vam.vam.generation_delta_time = GenerationDeltaTime(state.timestamp.generation_delta_time());
    let reference = &mut vam.vam.vam_parameters.basic_container.reference_position;
    reference.latitude = Latitude(units::latitude(Some(state.latitude_deg)));
    reference.longitude = Longitude(units::longitude(Some(state.longitude_deg)));
    let (major, minor, orientation) = match c.horizontal {
        Some(e) => e.to_cdd(),
        None => (
            units::SEMI_AXIS_LENGTH_UNAVAILABLE,
            units::SEMI_AXIS_LENGTH_UNAVAILABLE,
            units::ANGLE_UNAVAILABLE,
        ),
    };
    reference.position_confidence_ellipse = PositionConfidenceEllipse::new(
        SemiAxisLength(major),
        SemiAxisLength(minor),
        Wgs84AngleValue(orientation),
    );
    reference.altitude.altitude_value = AltitudeValue(units::altitude(state.altitude_m));
    reference.altitude.altitude_confidence =
        altitude_confidence_of_code(units::altitude_confidence(c.vertical_m));
    let hf = &mut vam.vam.vam_parameters.vru_high_frequency_container;
    hf.heading.value = Wgs84AngleValue(units::wgs84_angle(state.heading_deg));
    hf.heading.confidence = Wgs84AngleConfidence(units::heading_confidence(c.heading_deg));
    hf.speed.speed_value = SpeedValue(units::speed_value(state.horizontal_speed_mps));
    hf.speed.speed_confidence = SpeedConfidence(units::speed_confidence(c.speed_mps));

    // Release 2 quantities the state has.
    let m = &state.motion;
    let (d, mc) = (&m.dynamics, &m.confidence);
    let acc_conf = |v: Option<f64>| AccelerationConfidence(units::acceleration_confidence(v));
    if let Some(a) = d.longitudinal_acceleration_mps2 {
        hf.longitudinal_acceleration = LongitudinalAcceleration::new(
            LongitudinalAccelerationValue(units::acceleration_value(Some(a))),
            acc_conf(mc.longitudinal_acceleration_mps2),
        );
    }
    if let Some(a) = d.lateral_acceleration_mps2 {
        hf.lateral_acceleration = Some(LateralAcceleration::new(
            LateralAccelerationValue(units::acceleration_value(Some(a))),
            acc_conf(mc.lateral_acceleration_mps2),
        ));
    }
    if let Some(a) = d.vertical_acceleration_mps2 {
        hf.vertical_acceleration = Some(VerticalAcceleration::new(
            VerticalAccelerationValue(units::acceleration_value(Some(a))),
            acc_conf(mc.vertical_acceleration_mps2),
        ));
    }
    if let Some(k) = m.curvature {
        hf.curvature = Some(Curvature::new(
            CurvatureValue(units::curvature_value(Some(k.per_m))),
            curvature_confidence_of_code(units::curvature_confidence(mc.curvature_per_m)),
        ));
        hf.curvature_calculation_mode = Some(if k.from_yaw_rate {
            CurvatureCalculationMode::yawRateUsed
        } else {
            CurvatureCalculationMode::yawRateNotUsed
        });
    }
    if let Some(w) = d.yaw_rate_dps {
        hf.yaw_rate = Some(YawRate::new(
            YawRateValue(units::yaw_rate_value(Some(w))),
            yaw_rate_confidence_of_code(units::yaw_rate_confidence(mc.yaw_rate_dps)),
        ));
    }
    if let Some(a) = m.attitude {
        hf.orientation = Some(Wgs84Angle::new(
            Wgs84AngleValue(units::wgs84_angle(Some(a.yaw_deg))),
            Wgs84AngleConfidence(units::heading_confidence(mc.yaw_deg)),
        ));
        if let Some(roll) = a.roll_deg {
            hf.roll_angle = Some(CartesianAngle::new(
                CartesianAngleValue(units::cartesian_angle(Some(roll))),
                AngleConfidence(units::heading_confidence(mc.roll_deg)),
            ));
        }
    }
}

/// CurvatureConfidence of a CDD code (0 … 7).
fn curvature_confidence_of_code(code: u8) -> CurvatureConfidence {
    use CurvatureConfidence::*;
    match code {
        0 => onePerMeter_0_00002,
        1 => onePerMeter_0_0001,
        2 => onePerMeter_0_0005,
        3 => onePerMeter_0_002,
        4 => onePerMeter_0_01,
        5 => onePerMeter_0_1,
        6 => outOfRange,
        _ => unavailable,
    }
}

/// YawRateConfidence of a CDD code (0 … 8).
fn yaw_rate_confidence_of_code(code: u8) -> YawRateConfidence {
    use YawRateConfidence::*;
    match code {
        0 => degSec_000_01,
        1 => degSec_000_05,
        2 => degSec_000_10,
        3 => degSec_001_00,
        4 => degSec_005_00,
        5 => degSec_010_00,
        6 => degSec_100_00,
        7 => outOfRange,
        _ => unavailable,
    }
}

/// The [`GpsFix`] view of a PoTi state, for the VAM generation conditions.
pub fn fix_of(state: &KinematicState) -> GpsFix {
    crate::facilities::ca_basic_service::cam_poti::fix_of(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::poti::{
        ItsTimestamp, PosConfidenceEllipse, StateConfidence, StationType,
    };
    use crate::facilities::vru_awareness_service::vam_transmission::{
        build_vam_for_test, DeviceData,
    };

    fn state() -> KinematicState {
        let t = ItsTimestamp::parse_iso8601_utc("2026-11-30T10:00:00.250Z").unwrap();
        KinematicState {
            timestamp: t,
            measured_at: t,
            station_type: StationType::Pedestrian,
            latitude_deg: 41.3851,
            longitude_deg: 2.1734,
            altitude_m: Some(52.3),
            horizontal_speed_mps: Some(1.4),
            vertical_speed_mps: Some(0.0),
            heading_deg: Some(270.0),
            confidence: StateConfidence {
                horizontal: Some(PosConfidenceEllipse {
                    semi_major_m: 4.0,
                    semi_minor_m: 2.5,
                    orientation_deg: 0.0,
                }),
                vertical_m: Some(6.0),
                speed_mps: Some(0.2),
                heading_deg: Some(10.0),
            },
            motion: Default::default(),
            dead_reckoned_since: None,
            ref_points: vec![],
            unreliable: None,
        }
    }

    /// The VAM carries the PoTi position, time and 95 % confidences in CDD
    /// units (EN 302 890-2 5.5.5, 6.3.2).
    #[test]
    fn vam_from_poti_state() {
        let s = state();
        let mut vam = build_vam_for_test(&fix_of(&s), &DeviceData::default());
        apply_poti_state(&mut vam, &s);
        assert_eq!(
            vam.vam.generation_delta_time.0,
            s.timestamp.generation_delta_time()
        );
        let r = &vam.vam.vam_parameters.basic_container.reference_position;
        assert_eq!((r.latitude.0, r.longitude.0), (413_851_000, 21_734_000));
        let e = &r.position_confidence_ellipse;
        assert_eq!(
            (
                e.semi_major_axis_length.0,
                e.semi_minor_axis_length.0,
                e.semi_major_axis_orientation.0
            ),
            (400, 250, 0)
        );
        assert_eq!(r.altitude.altitude_value.0, 5230);
        assert_eq!(
            r.altitude.altitude_confidence,
            AltitudeConfidence::alt_010_00
        );
        let hf = &vam.vam.vam_parameters.vru_high_frequency_container;
        assert_eq!((hf.heading.value.0, hf.heading.confidence.0), (2700, 100));
        assert_eq!(
            (hf.speed.speed_value.0, hf.speed.speed_confidence.0),
            (140, 20)
        );
    }

    /// Release 2 quantities of the state in the VRU high-frequency container
    /// (EN 302 890-2 5.5.5, 6.1, 6.3.2.5); those the state lacks keep the VAM's.
    #[test]
    fn vam_release_2_quantities() {
        use crate::facilities::poti::{Attitude, Curvature as K};
        let s = state();
        let mut vam = build_vam_for_test(&fix_of(&s), &DeviceData::default());
        let before = vam.vam.vam_parameters.vru_high_frequency_container.clone();
        apply_poti_state(&mut vam, &s);
        let hf = &vam.vam.vam_parameters.vru_high_frequency_container;
        assert_eq!(
            (&hf.yaw_rate, &hf.curvature, &hf.orientation),
            (&before.yaw_rate, &before.curvature, &before.orientation)
        );
        assert_eq!(
            hf.longitudinal_acceleration,
            before.longitudinal_acceleration
        );
        let mut s = state();
        s.motion.dynamics.longitudinal_acceleration_mps2 = Some(0.55);
        s.motion.confidence.longitudinal_acceleration_mps2 = Some(0.2);
        s.motion.dynamics.lateral_acceleration_mps2 = Some(-0.31);
        s.motion.dynamics.yaw_rate_dps = Some(12.5);
        s.motion.confidence.yaw_rate_dps = Some(2.0);
        s.motion.curvature = Some(K {
            per_m: 0.2,
            from_yaw_rate: false,
        });
        s.motion.confidence.curvature_per_m = Some(0.05);
        s.motion.attitude = Some(Attitude {
            yaw_deg: 265.0,
            pitch_deg: None,
            roll_deg: Some(-8.0),
        });
        s.motion.confidence.yaw_deg = Some(5.0);
        s.motion.confidence.roll_deg = Some(1.0);
        apply_poti_state(&mut vam, &s);
        let hf = &vam.vam.vam_parameters.vru_high_frequency_container;
        assert_eq!(
            hf.longitudinal_acceleration,
            LongitudinalAcceleration::new(
                LongitudinalAccelerationValue(6),
                AccelerationConfidence(2)
            )
        );
        assert_eq!(
            hf.lateral_acceleration,
            Some(LateralAcceleration::new(
                LateralAccelerationValue(-3),
                AccelerationConfidence(102)
            ))
        );
        assert_eq!(hf.vertical_acceleration, None);
        assert_eq!(
            hf.yaw_rate,
            Some(YawRate::new(
                YawRateValue(1250),
                YawRateConfidence::degSec_005_00
            ))
        );
        assert_eq!(
            hf.curvature,
            Some(Curvature::new(
                CurvatureValue(1022),
                CurvatureConfidence::onePerMeter_0_1
            ))
        );
        assert_eq!(
            hf.curvature_calculation_mode,
            Some(CurvatureCalculationMode::yawRateNotUsed)
        );
        assert_eq!(
            hf.orientation,
            Some(Wgs84Angle::new(
                Wgs84AngleValue(2650),
                Wgs84AngleConfidence(50)
            ))
        );
        assert_eq!(
            hf.roll_angle,
            Some(CartesianAngle::new(
                CartesianAngleValue(3520),
                AngleConfidence(10)
            ))
        );
        assert!(
            crate::facilities::vru_awareness_service::vam_coder::VamCoder::new()
                .encode(&vam)
                .is_ok()
        );
    }
}

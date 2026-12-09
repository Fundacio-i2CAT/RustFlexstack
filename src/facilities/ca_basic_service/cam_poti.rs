// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! CAM content from the PoTi entity (ETSI EN 302 890-2 V2.1.1 clause 5.5.5,
//! Table 4; ETSI EN 302 637-2).
//!
//! [`apply_poti_state`] writes the position, altitude, heading, speed, their
//! 95 % confidences (EN 302 890-2 6.3.2) and the generation time of a PoTi
//! state into a CAM, and the release 2 quantities the state has (drive
//! direction, curvature and its calculation mode, yaw rate, longitudinal,
//! lateral and vertical accelerations with their 95 % confidences, 6.1 and
//! 6.3.2.5); those the state lacks keep the CAM's values, through the CDD encodings of [`crate::facilities::poti::units`].
//! `generationDeltaTime` is the time of the reference position (EN 302 637-2),
//! i.e. the instant of the state, so position and time of the CAM refer to the
//! same moment (EN 302 890-2 6.1).
//!
//! [`fix_of`] gives the [`GpsFix`] view of a state, for the generation
//! conditions, path history and low-frequency container of the transmission
//! management, which still work on fixes.
//!
//! Mirrors `flexstack/facilities/ca_basic_service/cam_poti.py`.

use super::cam_coder::{
    AccelerationComponent, AccelerationConfidence, AccelerationValue, AltitudeConfidence,
    AltitudeValue, BasicVehicleContainerHighFrequency, Cam, Curvature, CurvatureCalculationMode,
    CurvatureConfidence, CurvatureValue, DriveDirection, GenerationDeltaTime, HeadingConfidence,
    HeadingValue, HighFrequencyContainer, Latitude, Longitude, PositionConfidenceEllipse,
    SemiAxisLength, SpeedConfidence, SpeedValue, Wgs84AngleValue, YawRate, YawRateConfidence,
    YawRateValue,
};
use crate::facilities::location_service::GpsFix;
use crate::facilities::poti::{self, units, KinematicState};

/// AltitudeConfidence of a CDD code (0 … 15).
pub fn altitude_confidence_of_code(code: u8) -> AltitudeConfidence {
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
/// confidence ellipse, altitude and its confidence), the high-frequency
/// container (heading, speed and their confidences) and `generationDeltaTime`.
pub fn apply_poti_state(cam: &mut Cam, state: &KinematicState) {
    let c = &state.confidence;
    cam.cam.generation_delta_time = GenerationDeltaTime(state.timestamp.generation_delta_time());
    let reference = &mut cam.cam.cam_parameters.basic_container.reference_position;
    reference.latitude = Latitude(units::latitude(Some(state.latitude_deg)));
    reference.longitude = Longitude(units::longitude(Some(state.longitude_deg)));
    reference.position_confidence_ellipse = match c.horizontal {
        Some(e) => {
            let (major, minor, orientation) = e.to_cdd();
            PositionConfidenceEllipse::new(
                SemiAxisLength(major),
                SemiAxisLength(minor),
                Wgs84AngleValue(orientation),
            )
        }
        None => PositionConfidenceEllipse::new(
            SemiAxisLength(units::SEMI_AXIS_LENGTH_UNAVAILABLE),
            SemiAxisLength(units::SEMI_AXIS_LENGTH_UNAVAILABLE),
            Wgs84AngleValue(units::ANGLE_UNAVAILABLE),
        ),
    };
    reference.altitude.altitude_value = AltitudeValue(units::altitude(state.altitude_m));
    reference.altitude.altitude_confidence =
        altitude_confidence_of_code(units::altitude_confidence(c.vertical_m));
    if let HighFrequencyContainer::basicVehicleContainerHighFrequency(ref mut hf) =
        cam.cam.cam_parameters.high_frequency_container
    {
        hf.heading.heading_value = HeadingValue(units::heading_value(state.heading_deg));
        hf.heading.heading_confidence = HeadingConfidence(units::heading_confidence(c.heading_deg));
        hf.speed.speed_value = SpeedValue(units::speed_value(state.horizontal_speed_mps));
        hf.speed.speed_confidence = SpeedConfidence(units::speed_confidence(c.speed_mps));
        apply_motion(hf, &state.motion);
    }
}

/// The release 2 quantities of the state into the high-frequency container
/// (only those the state has).
fn apply_motion(hf: &mut BasicVehicleContainerHighFrequency, motion: &poti::Motion) {
    let c = &motion.confidence;
    let d = &motion.dynamics;
    if let Some(direction) = motion.drive_direction {
        hf.drive_direction = match direction {
            poti::DriveDirection::Forward => DriveDirection::forward,
            poti::DriveDirection::Backward => DriveDirection::backward,
        };
    }
    if let Some(k) = motion.curvature {
        hf.curvature = Curvature::new(
            CurvatureValue(units::curvature_value(Some(k.per_m))),
            curvature_confidence_of_code(units::curvature_confidence(c.curvature_per_m)),
        );
        hf.curvature_calculation_mode = if k.from_yaw_rate {
            CurvatureCalculationMode::yawRateUsed
        } else {
            CurvatureCalculationMode::yawRateNotUsed
        };
    }
    if let Some(w) = d.yaw_rate_dps {
        hf.yaw_rate = YawRate::new(
            YawRateValue(units::yaw_rate_value(Some(w))),
            yaw_rate_confidence_of_code(units::yaw_rate_confidence(c.yaw_rate_dps)),
        );
    }
    let acceleration = |value: f64, conf: Option<f64>| {
        AccelerationComponent::new(
            AccelerationValue(units::acceleration_value(Some(value))),
            AccelerationConfidence(units::acceleration_confidence(conf)),
        )
    };
    if let Some(a) = d.longitudinal_acceleration_mps2 {
        hf.longitudinal_acceleration = acceleration(a, c.longitudinal_acceleration_mps2);
    }
    if let Some(a) = d.lateral_acceleration_mps2 {
        hf.lateral_acceleration = Some(acceleration(a, c.lateral_acceleration_mps2));
    }
    if let Some(a) = d.vertical_acceleration_mps2 {
        hf.vertical_acceleration = Some(acceleration(a, c.vertical_acceleration_mps2));
    }
}

/// CurvatureConfidence of a CDD code (0 … 7).
pub fn curvature_confidence_of_code(code: u8) -> CurvatureConfidence {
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
pub fn yaw_rate_confidence_of_code(code: u8) -> YawRateConfidence {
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

/// The [`GpsFix`] view of a PoTi state (reference point 0), for the
/// generation conditions, path history and low-frequency container.
pub fn fix_of(state: &KinematicState) -> GpsFix {
    GpsFix {
        latitude: state.latitude_deg,
        longitude: state.longitude_deg,
        altitude_m: state.altitude_m.unwrap_or(0.0),
        speed_mps: state.horizontal_speed_mps.unwrap_or(0.0),
        heading_deg: state.heading_deg.unwrap_or(0.0),
        pai: state.is_reliable(),
        fix_time_ms: Some(state.timestamp.to_unix_utc_micros() / 1_000),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::facilities::ca_basic_service::cam_coder::generate_white_cam_static;
    use crate::facilities::poti::{
        ItsTimestamp, PosConfidenceEllipse, StateConfidence, StationType,
    };

    pub(crate) fn state() -> KinematicState {
        KinematicState {
            timestamp: ItsTimestamp::parse_iso8601_utc("2026-11-30T10:00:00.250Z").unwrap(),
            measured_at: ItsTimestamp::parse_iso8601_utc("2026-11-30T10:00:00.250Z").unwrap(),
            station_type: StationType::PassengerCar,
            latitude_deg: 41.3851,
            longitude_deg: 2.1734,
            altitude_m: Some(52.3),
            horizontal_speed_mps: Some(13.89),
            vertical_speed_mps: Some(0.0),
            heading_deg: Some(90.0),
            confidence: StateConfidence {
                horizontal: Some(PosConfidenceEllipse {
                    semi_major_m: 3.211,
                    semi_minor_m: 1.0,
                    orientation_deg: 30.0,
                }),
                vertical_m: Some(3.0),
                speed_mps: Some(0.3),
                heading_deg: Some(1.5),
            },
            motion: Default::default(),
            dead_reckoned_since: None,
            ref_points: vec![],
            unreliable: None,
        }
    }

    /// The CAM carries the PoTi position, time and 95 % confidences in CDD
    /// units (EN 302 890-2 5.5.5, 6.3.2).
    #[test]
    fn cam_from_poti_state() {
        let s = state();
        let mut cam = generate_white_cam_static();
        apply_poti_state(&mut cam, &s);
        assert_eq!(
            cam.cam.generation_delta_time.0,
            s.timestamp.generation_delta_time()
        );
        let r = &cam.cam.cam_parameters.basic_container.reference_position;
        assert_eq!((r.latitude.0, r.longitude.0), (413_851_000, 21_734_000));
        let e = &r.position_confidence_ellipse;
        assert_eq!(
            (
                e.semi_major_axis_length.0,
                e.semi_minor_axis_length.0,
                e.semi_major_axis_orientation.0
            ),
            (322, 100, 300)
        );
        assert_eq!(r.altitude.altitude_value.0, 5230);
        assert_eq!(
            r.altitude.altitude_confidence,
            AltitudeConfidence::alt_005_00
        );
        let HighFrequencyContainer::basicVehicleContainerHighFrequency(hf) =
            &cam.cam.cam_parameters.high_frequency_container
        else {
            panic!("vehicle HF container expected");
        };
        assert_eq!(
            (hf.heading.heading_value.0, hf.heading.heading_confidence.0),
            (900, 15)
        );
        assert_eq!(
            (hf.speed.speed_value.0, hf.speed.speed_confidence.0),
            (1389, 30)
        );
    }

    /// Unavailable PoTi quantities become the CDD "unavailable" codes.
    #[test]
    fn unavailable_quantities() {
        let mut s = state();
        s.confidence = StateConfidence::default();
        s.altitude_m = None;
        s.heading_deg = None;
        s.horizontal_speed_mps = None;
        let mut cam = generate_white_cam_static();
        apply_poti_state(&mut cam, &s);
        let r = &cam.cam.cam_parameters.basic_container.reference_position;
        assert_eq!(r.position_confidence_ellipse.semi_major_axis_length.0, 4095);
        assert_eq!(
            r.position_confidence_ellipse.semi_major_axis_orientation.0,
            3601
        );
        assert_eq!(r.altitude.altitude_value.0, 800_001);
        assert_eq!(
            r.altitude.altitude_confidence,
            AltitudeConfidence::unavailable
        );
        let HighFrequencyContainer::basicVehicleContainerHighFrequency(hf) =
            &cam.cam.cam_parameters.high_frequency_container
        else {
            panic!()
        };
        assert_eq!(
            (hf.heading.heading_value.0, hf.heading.heading_confidence.0),
            (3601, 127)
        );
        assert_eq!(
            (hf.speed.speed_value.0, hf.speed.speed_confidence.0),
            (16_383, 127)
        );
        for code in 0..=15u8 {
            assert_eq!(altitude_confidence_of_code(code) as u8, code);
        }
    }

    /// The transmission management builds CAMs from PoTi states (poti_callback),
    /// with the state's confidences and time; the deprecated fix input still
    /// sends "unavailable" confidences (EN 302 890-2 5.5.5).
    #[test]
    fn transmission_from_poti_state() {
        use crate::facilities::ca_basic_service::cam_coder::CamCoder;
        use crate::facilities::ca_basic_service::cam_transmission::{
            CAMTransmissionManagement, VehicleData,
        };
        let (btp_handle, _) = crate::btp::router::Router::spawn(crate::geonet::mib::Mib::new());
        let vd = VehicleData {
            station_id: 1,
            station_type: 5,
            ..VehicleData::default()
        };
        let ctm = CAMTransmissionManagement::new(btp_handle, CamCoder::new(), vd, None);
        ctm.start();
        let s = state();
        ctm.poti_callback(s.clone());
        let cam = ctm
            .evaluate_and_maybe_send(s.timestamp.to_unix_utc_micros() / 1_000)
            .unwrap();
        assert_eq!(
            cam.cam.generation_delta_time.0,
            s.timestamp.generation_delta_time()
        );
        let r = &cam.cam.cam_parameters.basic_container.reference_position;
        assert_eq!(r.position_confidence_ellipse.semi_major_axis_length.0, 322);
        // Deprecated input: no confidences.
        let legacy = ctm.generate_and_send_cam(&fix_of(&s), 0, 1).unwrap();
        let r = &legacy.cam.cam_parameters.basic_container.reference_position;
        assert_eq!(r.position_confidence_ellipse.semi_major_axis_length.0, 4095);
        // A fix after a state replaces it.
        ctm.location_service_callback(fix_of(&s));
        assert!(ctm.state.lock().unwrap().current_state.is_none());
    }

    #[test]
    fn fix_view_of_state() {
        let s = state();
        let f = fix_of(&s);
        assert_eq!(
            (f.latitude, f.longitude, f.altitude_m),
            (41.3851, 2.1734, 52.3)
        );
        assert_eq!((f.speed_mps, f.heading_deg, f.pai), (13.89, 90.0, true));
        assert_eq!(
            f.fix_time_ms,
            Some(s.timestamp.to_unix_utc_micros() / 1_000)
        );
    }

    /// Release 2 quantities of the state in the high-frequency container
    /// (EN 302 890-2 5.5.5, 6.1, 6.3.2.5); quantities the state lacks keep the
    /// CAM's values.
    #[test]
    fn cam_release_2_quantities() {
        use crate::facilities::poti::{Curvature as K, DriveDirection as D};
        let mut cam = generate_white_cam_static();
        let untouched = cam.clone();
        apply_poti_state(&mut cam, &state());
        let hf = |cam: &Cam| match &cam.cam.cam_parameters.high_frequency_container {
            HighFrequencyContainer::basicVehicleContainerHighFrequency(hf) => hf.clone(),
            _ => panic!(),
        };
        let before = hf(&untouched);
        let after = hf(&cam);
        assert_eq!(
            (after.curvature, after.yaw_rate, after.drive_direction),
            (before.curvature, before.yaw_rate, before.drive_direction)
        );
        let mut s = state();
        s.motion.drive_direction = Some(D::Backward);
        s.motion.curvature = Some(K {
            per_m: -0.004,
            from_yaw_rate: true,
        });
        s.motion.confidence.curvature_per_m = Some(0.001);
        s.motion.dynamics.yaw_rate_dps = Some(-3.21);
        s.motion.confidence.yaw_rate_dps = Some(0.5);
        s.motion.dynamics.longitudinal_acceleration_mps2 = Some(-2.05);
        s.motion.confidence.longitudinal_acceleration_mps2 = Some(0.2);
        s.motion.dynamics.lateral_acceleration_mps2 = Some(0.31);
        apply_poti_state(&mut cam, &s);
        let hf = hf(&cam);
        assert_eq!(hf.drive_direction, DriveDirection::backward);
        assert_eq!(
            hf.curvature,
            Curvature::new(CurvatureValue(-40), CurvatureConfidence::onePerMeter_0_002)
        );
        assert_eq!(
            hf.curvature_calculation_mode,
            CurvatureCalculationMode::yawRateUsed
        );
        assert_eq!(
            hf.yaw_rate,
            YawRate::new(YawRateValue(-321), YawRateConfidence::degSec_001_00)
        );
        assert_eq!(
            hf.longitudinal_acceleration,
            AccelerationComponent::new(AccelerationValue(-20), AccelerationConfidence(2))
        );
        assert_eq!(
            hf.lateral_acceleration,
            Some(AccelerationComponent::new(
                AccelerationValue(4),
                AccelerationConfidence(102)
            ))
        );
        assert_eq!(hf.vertical_acceleration, None);
        // The CAM still encodes.
        assert!(
            crate::facilities::ca_basic_service::cam_coder::CamCoder::new()
                .encode(&cam)
                .is_ok()
        );
    }

    /// The horizontal confidence goes out complete (semi-major, semi-minor and
    /// orientation) or entirely unavailable (EN 302 890-2 Tables 1 and 4).
    #[test]
    fn ellipse_complete_or_unavailable() {
        let ellipse = |s: &KinematicState| {
            let mut cam = generate_white_cam_static();
            apply_poti_state(&mut cam, s);
            let e = cam
                .cam
                .cam_parameters
                .basic_container
                .reference_position
                .position_confidence_ellipse;
            (
                e.semi_major_axis_length.0,
                e.semi_minor_axis_length.0,
                e.semi_major_axis_orientation.0,
            )
        };
        let (major, minor, orientation) = ellipse(&state());
        assert!(
            major < units::SEMI_AXIS_LENGTH_OUT_OF_RANGE
                && minor < units::SEMI_AXIS_LENGTH_OUT_OF_RANGE
        );
        assert!(orientation < 3600);
        let mut none = state();
        none.confidence.horizontal = None;
        assert_eq!(
            ellipse(&none),
            (
                units::SEMI_AXIS_LENGTH_UNAVAILABLE,
                units::SEMI_AXIS_LENGTH_UNAVAILABLE,
                units::ANGLE_UNAVAILABLE
            )
        );
    }
}

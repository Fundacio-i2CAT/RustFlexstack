// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! The stack's time source (`security::time_service::set_time_source`) drives
//! every clock read: message generation times, the IEEE 1609.2 generation
//! time, LDM timestamps and the position-vector TST.
//!
//! An integration test (its own process): the time source is process-wide and
//! would otherwise leak into the unit tests running in parallel.

use rustflexstack::facilities::ca_basic_service::cam_coder;
use rustflexstack::facilities::decentralized_environmental_notification_service::denm_coder;
use rustflexstack::facilities::local_dynamic_map::ldm_constants::now_its_ms;
use rustflexstack::facilities::poti::{ItsTimestamp, StationClock, SystemClock};
use rustflexstack::facilities::vru_awareness_service::vam_coder;
use rustflexstack::geonet::position_vector::{LongPositionVector, Tst};
use rustflexstack::security::certificate_library::CertificateLibrary;
use rustflexstack::security::ecdsa_backend::EcdsaBackend;
use rustflexstack::security::sign_service::SignService;
use rustflexstack::security::time_service::{
    self, reset_time_source, set_time_source, ELAPSED_SECONDS, ITS_EPOCH,
};

/// 2026-01-01T00:00:00.250123Z
const UNIX_US: u64 = 1_767_225_600_250_123;
const UNIX_MS: u64 = UNIX_US / 1_000;

#[test]
fn installed_source_drives_every_clock_read() {
    set_time_source(|| UNIX_US);

    // time_service
    assert_eq!(time_service::unix_time_us(), UNIX_US);
    assert_eq!(time_service::unix_time_ms(), UNIX_MS);
    assert_eq!(time_service::unix_time_secs(), UNIX_US as f64 / 1e6);
    let its_us = UNIX_US + ELAPSED_SECONDS * 1_000_000 - ITS_EPOCH * 1_000_000;
    assert_eq!(time_service::timestamp_its_microseconds(), its_us);
    assert_eq!(time_service::timestamp_its(), its_us / 1_000);

    // CAM / VAM generationDeltaTime, DENM TimestampIts
    assert_eq!(
        cam_coder::generation_delta_time_now(),
        cam_coder::generation_delta_time_from_unix_ms(UNIX_MS)
    );
    assert_eq!(
        vam_coder::generation_delta_time_now(),
        vam_coder::generation_delta_time_from_unix_ms(UNIX_MS)
    );
    assert_eq!(
        denm_coder::timestamp_its_now().0,
        time_service::unix_ms_to_its_ms(UNIX_MS)
    );

    // LDM clock: TimestampIts (TAI ms since the ITS epoch, leap seconds included)
    assert_eq!(now_its_ms(), its_us / 1_000);

    // Position-vector TST of a fix without acquisition time
    let mut lpv = LongPositionVector::decode([0u8; 24]);
    lpv.update_from_gps_at(41.0, 2.0, 0.0, 0.0, true, None);
    assert_eq!(lpv.tst, Tst::set_in_normal_timestamp_milliseconds(UNIX_MS));

    // Sign service (IEEE 1609.2 generationTime) without its own clock
    let backend = EcdsaBackend::new();
    let library = CertificateLibrary::new(&backend, vec![], vec![], vec![]);
    let sign = SignService::new(backend, library);
    assert_eq!(sign.now_its_us(), its_us);

    // PoTi station clock (EN 302 890-2 6.3.4): the system clock is the installed source.
    let station_clock = SystemClock::default();
    assert_eq!(
        station_clock.now(),
        ItsTimestamp::from_unix_utc_micros(UNIX_US).unwrap()
    );
    assert_eq!(station_clock.now().time64_micros(), its_us);

    reset_time_source();
    assert!(
        time_service::unix_time_us() > UNIX_US,
        "back on the system clock"
    );
}

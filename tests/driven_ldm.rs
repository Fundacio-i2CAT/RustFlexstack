// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! A driven LDM (`LdmFacility::new_driven`, no maintenance thread) on the stack's
//! time source: records expire and subscriptions fire only when the owner calls
//! `maintain`, by the time source's clock, never by the host clock (discrete-event
//! simulation). In its own test binary because the time source is process-wide.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rustflexstack::facilities::local_dynamic_map::ldm_constants::now_its_ms;
use rustflexstack::facilities::local_dynamic_map::ldm_types::{
    AddDataProviderReq, RequestDataObjectsReq, SubscribeDataObjectsReq,
};
use rustflexstack::facilities::local_dynamic_map::{ItsDataObject, LdmFacility};
use rustflexstack::security::time_service::{reset_time_source, set_time_source};

/// 2026-01-01T00:00:00Z, µs since the Unix epoch.
const START_US: u64 = 1_767_225_600_000_000;

#[test]
fn driven_ldm_runs_on_the_time_source() {
    let clock = Arc::new(AtomicU64::new(START_US));
    let c = Arc::clone(&clock);
    set_time_source(move || c.load(Ordering::SeqCst));
    let at_ms = |ms: u64| clock.store(START_US + ms * 1_000, Ordering::SeqCst);

    let ldm = LdmFacility::new_driven(415_520_000, 21_340_000, 5_000.0);
    ldm.if_ldm_3.add_provider_data(AddDataProviderReq {
        application_id: 36,
        timestamp_its: now_its_ms(),
        lat_etsi: 415_520_000,
        lon_etsi: 21_340_000,
        altitude_cm: 0,
        time_validity_s: 2,
        data_object: ItsDataObject::Unknown {
            its_aid: 36,
            raw: vec![1],
        },
    });
    let (_, notifications) = ldm
        .if_ldm_4
        .subscribe_data_consumer(SubscribeDataObjectsReq {
            application_id: 36,
            data_object_types: vec![],
            filter: None,
            notify_interval_ms: 500,
            max_results: None,
        });
    let stored = || {
        ldm.if_ldm_4
            .request_data_objects(RequestDataObjectsReq {
                application_id: 36,
                data_object_types: vec![],
                filter: None,
                order: None,
                max_results: None,
            })
            .data_objects
            .len()
    };

    ldm.maintain();
    assert!(
        notifications.try_recv().is_err(),
        "interval not elapsed at t = 0"
    );
    at_ms(499);
    ldm.maintain();
    assert!(notifications.try_recv().is_err(), "499 ms < 500 ms");
    at_ms(500);
    assert!(notifications.try_recv().is_err(), "only maintain notifies");
    ldm.maintain();
    assert_eq!(
        notifications
            .try_recv()
            .expect("notified at 500 ms")
            .data_objects
            .len(),
        1
    );

    at_ms(2_000);
    ldm.maintain();
    assert_eq!(stored(), 1, "valid up to timestamp + 2 s");
    assert_eq!(
        notifications
            .try_recv()
            .expect("notified at 2 000 ms")
            .data_objects
            .len(),
        1
    );
    at_ms(2_001);
    ldm.maintain();
    assert_eq!(stored(), 0, "expired on the time source");
    assert!(
        notifications.try_recv().is_err(),
        "1 ms since the last notification"
    );
    at_ms(2_500);
    ldm.maintain();
    assert!(notifications
        .try_recv()
        .expect("notified at 2 500 ms")
        .data_objects
        .is_empty());

    reset_time_source();
}

/// The area of maintenance follows the station's PoTi state; records outside
/// it are removed by the next maintenance (EN 302 895 5.3.2; FlexStack mirror in
/// test_ldm_driven.py).
#[test]
fn area_follows_the_station() {
    use rustflexstack::facilities::poti::{ItsTimestamp, KinematicState, StationType};
    let ldm = LdmFacility::new_driven(415_520_000, 21_340_000, 1_000.0);
    ldm.if_ldm_3.add_provider_data(AddDataProviderReq {
        application_id: 36,
        timestamp_its: now_its_ms(),
        lat_etsi: 415_520_000,
        lon_etsi: 21_340_000,
        altitude_cm: 0,
        // Valid far beyond any clock the other test of this binary sets.
        time_validity_s: 1_000_000_000,
        data_object: ItsDataObject::Unknown {
            its_aid: 36,
            raw: vec![1],
        },
    });
    let stored = || {
        ldm.if_ldm_4
            .request_data_objects(RequestDataObjectsReq {
                application_id: 36,
                data_object_types: vec![],
                filter: None,
                order: None,
                max_results: None,
            })
            .data_objects
            .len()
    };
    ldm.maintain();
    assert_eq!(stored(), 1, "at the centre");
    // The station moved 2 km North: the record is now outside the 1 km area.
    let t = ItsTimestamp::from_tai_micros(720_000_000_000_000);
    ldm.update_area_from_poti(&KinematicState::new(
        t,
        StationType::PassengerCar,
        41.552 + 0.018,
        2.134,
    ));
    ldm.maintain();
    assert_eq!(stored(), 0, "outside the area after the station moved");
}

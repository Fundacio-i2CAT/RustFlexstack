// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! A GNSS-disciplined clock installed as the stack's one station clock
//! (EN 302 890-2 5.4.6):
//! everything that reads the stack's time source (security generationTime,
//! certificate checks, timers, LDM) follows the GNSS samples. In its own test
//! binary because the time source is process-wide.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustflexstack::facilities::poti::{
    install_gnss_clock, ClockAccuracy, GnssClockConfig, ItsTimestamp, StationClock, TimeSample,
};
use rustflexstack::security::time_service::{reset_time_source, unix_time_us};

fn host_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

#[test]
fn installed_gnss_clock_is_the_stack_time_source() {
    let clock = install_gnss_clock(GnssClockConfig::default());
    // Unsynchronised: the host clock, accuracy unknown.
    assert!(unix_time_us().abs_diff(host_us()) < 1_000_000);
    assert_eq!(clock.accuracy(), ClockAccuracy::Unknown);
    // A PPS sample saying the host clock is 3 s slow.
    let local = host_us();
    let gnss = ItsTimestamp::from_unix_utc_micros(local + 3_000_000).unwrap();
    clock.sync(TimeSample {
        gnss,
        local_unix_us: local,
        uncertainty: Duration::from_micros(1),
    });
    let stack = unix_time_us();
    assert!(
        stack.abs_diff(host_us() + 3_000_000) < 100_000,
        "stack time follows GNSS"
    );
    assert!(
        clock.now().to_unix_utc_micros().abs_diff(stack) < 100_000,
        "PoTi and stack agree"
    );
    assert!(matches!(clock.accuracy(), ClockAccuracy::Known(d) if d < Duration::from_millis(1)));
    reset_time_source();
    assert!(unix_time_us().abs_diff(host_us()) < 1_000_000);
}

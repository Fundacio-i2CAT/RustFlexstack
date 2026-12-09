// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! gpsd as the PoTi input of a real station (EN 302 890-2 5.4.2) and source of
//! its station clock synchronisation (5.4.6).
//!
//! [`watch`] connects to gpsd and starts its JSON stream; [`feed`] passes the
//! reports to a PoTi entity through a [`TpvSource`] (fix → `update`, no fix →
//! `report_no_fix`) and, when the station clock is a [`GnssClock`]
//! ([`super::install_gnss_clock`]), the PPS and TPV time samples to
//! that clock; [`run`] does both for ever, reconnecting when the connection
//! drops (meanwhile the state is flagged as without fix).
//!
//! Mirrors `flexstack/facilities/poti/gpsd.py`.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use super::entity::Poti;
use super::source::{TpvReport, TpvSource};
use super::time::GnssClock;

/// The `?WATCH` command: JSON reports, and PPS reports when `pps`.
pub fn watch_command(pps: bool) -> &'static [u8] {
    if pps {
        b"?WATCH={\"enable\":true,\"json\":true,\"pps\":true}\n"
    } else {
        b"?WATCH={\"enable\":true,\"json\":true}\n"
    }
}

/// Connect to gpsd at `addr` and start the JSON stream (with PPS reports when
/// `pps`).
pub fn watch(addr: &str, pps: bool) -> std::io::Result<BufReader<TcpStream>> {
    let sock_addr = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad address"))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))?;
    stream.write_all(watch_command(pps))?;
    stream.flush()?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(BufReader::new(stream))
}

/// Pass gpsd JSON `lines` to `poti` (and their time samples to `clock`) until
/// they end; returns the number of fixes.
pub fn feed(
    lines: impl Iterator<Item = String>,
    poti: &mut Poti,
    source: &TpvSource,
    clock: Option<&GnssClock>,
) -> usize {
    let mut fixes = 0;
    for line in lines {
        if let Some(clock) = clock {
            // The arrival time of a TPV report, on the clock's local clock.
            if let Some(sample) = source.time_sample(&line, clock.local_now()) {
                clock.sync(sample);
            }
        }
        match source.report(&line) {
            TpvReport::Fix(m) => {
                poti.update(m);
                fixes += 1;
            }
            TpvReport::NoFix => poti.report_no_fix(),
            TpvReport::Ignored => {}
        }
    }
    fixes
}

/// Feed `poti` (and `clock`) from gpsd at `addr` for ever, reconnecting every
/// 2 s when the connection drops or cannot be made.
pub fn run(addr: &str, poti: &mut Poti, source: &TpvSource, clock: Option<&GnssClock>) -> ! {
    loop {
        match watch(addr, clock.is_some()) {
            Ok(reader) => {
                feed(reader.lines().map_while(Result::ok), poti, source, clock);
            }
            Err(e) => eprintln!("gpsd {addr}: {e}"),
        }
        poti.report_no_fix();
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::poti::{
        ClockAccuracy, GnssClockConfig, ItsTimestamp, PotiConfig, StationClock, StationGeometry,
        StationType, SystemClock, Unreliability,
    };
    use std::net::TcpListener;
    use std::sync::Arc;

    fn poti(clock: Arc<dyn StationClock>) -> Poti {
        Poti::new(
            StationGeometry::new(StationType::PassengerCar, 4.5, 1.8, (-1.5, 0.0, 1.4)),
            clock,
            PotiConfig::default(),
        )
        .unwrap()
    }

    /// A fake gpsd: the station sends ?WATCH, gets a fix and then a report
    /// without fix; PoTi turns them into a state with 95 % confidences and the
    /// GNSS fix epoch as timestamp, then flags it as without fix.
    #[test]
    fn gpsd_reports_feed_poti() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut watch = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut watch)
                .unwrap();
            stream.write_all(br#"{"class":"VERSION","release":"3.25"}
{"class":"TPV","mode":3,"time":"2026-12-01T10:00:00.200Z","lat":41.3851,"lon":2.1734,"altHAE":52.3,"epx":2.0,"epy":3.0,"epv":5.0,"track":90.0,"speed":13.89,"eps":0.3,"epd":1.5}
{"class":"TPV","mode":1}
"#).unwrap();
            watch
        });
        let mut p = poti(Arc::new(SystemClock::new(ClockAccuracy::Known(
            Duration::ZERO,
        ))));
        let states = p.subscribe();
        let reader = watch(&addr, false).unwrap();
        assert_eq!(
            feed(
                reader.lines().map_while(Result::ok),
                &mut p,
                &TpvSource::default(),
                None
            ),
            1
        );
        assert_eq!(server.join().unwrap().as_bytes(), watch_command(false));
        let s = states.try_recv().unwrap();
        assert_eq!(
            s.timestamp,
            ItsTimestamp::parse_iso8601_utc("2026-12-01T10:00:00.200Z").unwrap()
        );
        assert_eq!(s.altitude_m, Some(52.3 - 1.4));
        assert!(s.confidence.horizontal.is_some() && s.confidence.speed_mps.is_some());
        assert_eq!(p.latest().unwrap().unreliable, Some(Unreliability::NoFix));
    }

    /// With a GNSS clock, PPS reports synchronise it (1 µs) while TPV fixes
    /// feed PoTi.
    #[test]
    fn pps_reports_synchronise_the_gnss_clock() {
        let local_us = Arc::new(std::sync::atomic::AtomicU64::new(1_764_583_200_300_000));
        let l = Arc::clone(&local_us);
        let clock = Arc::new(GnssClock::with_local_clock(
            move || l.load(std::sync::atomic::Ordering::SeqCst),
            GnssClockConfig::default(),
        ));
        let mut p = poti(clock.clone());
        let lines = vec![
            // Pulse at 2025-12-01T10:00:00Z, local clock 300 ms fast.
            r#"{"class":"PPS","real_sec":1764583200,"real_nsec":0,"clock_sec":1764583200,"clock_nsec":300000000,"precision":-20}"#.to_string(),
            r#"{"class":"TPV","mode":3,"time":"2025-12-01T10:00:00.000Z","lat":41.0,"lon":2.0,"epx":1.0,"epy":1.0}"#.to_string(),
        ];
        assert_eq!(
            feed(
                lines.into_iter(),
                &mut p,
                &TpvSource::default(),
                Some(&clock)
            ),
            1
        );
        assert_eq!(
            clock.now(),
            ItsTimestamp::from_unix_utc_micros(1_764_583_200_000_000).unwrap(),
            "local 300 ms fast, corrected"
        );
        assert!(
            matches!(clock.accuracy(), ClockAccuracy::Known(d) if d < Duration::from_micros(10))
        );
        assert!(p.latest().unwrap().is_reliable());
    }
}

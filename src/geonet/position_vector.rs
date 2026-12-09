// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

use std::cmp::{PartialEq, PartialOrd};
use std::ops::{Add, Sub};

use super::gn_address::GNAddress;

#[derive(Clone, Copy, Debug)]
pub struct Tst {
    msec: u32,
}

impl Tst {
    /// TST of a Unix (UTC) timestamp in ms: TAI milliseconds since the ITS
    /// epoch 2004-01-01T00:00:00Z, modulo 2^32 (ETSI TS 103 836-4-1).
    pub fn set_in_normal_timestamp_milliseconds(msec: u64) -> Self {
        let its_ms = crate::security::time_service::unix_ms_to_its_ms(msec);
        Tst {
            msec: (its_ms & 0xFFFF_FFFF) as u32,
        }
    }

    /// TST of an ITS time instant: TimestampIts mod 2³² (EN 302 636-4-1).
    pub fn from_its_timestamp(t: crate::facilities::poti::ItsTimestamp) -> Self {
        Tst {
            msec: t.tst_millis(),
        }
    }

    /// TST in milliseconds (TAI, mod 2³²).
    pub fn millis(&self) -> u32 {
        self.msec
    }

    pub fn set_in_normal_timestamp_seconds(sec: u64) -> Self {
        Self::set_in_normal_timestamp_milliseconds(sec * 1000)
    }

    pub fn encode(&self) -> [u8; 4] {
        self.msec.to_be_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Self {
        let mut msec: u32 = 0;
        for (i, &byte) in bytes.iter().enumerate().take(4) {
            msec |= (byte as u32) << (8 * (3 - i));
        }
        Tst { msec }
    }
}

impl Sub for Tst {
    type Output = u32;

    fn sub(self, other: Self) -> u32 {
        self.msec.wrapping_sub(other.msec)
    }
}

impl Add for Tst {
    type Output = Tst;

    fn add(self, other: Self) -> Tst {
        Tst {
            msec: self.msec + other.msec,
        }
    }
}

impl PartialEq for Tst {
    fn eq(&self, other: &Self) -> bool {
        self.msec == other.msec
    }
}

impl PartialOrd for Tst {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        // 2^31 is the serial-number half-range used for TAI ms wraparound comparison
        // (RFC 1982 / ETSI TS 103 836-4-1 V2.2.1, Annex C.2).
        // We must NOT use 2u32.pow(32) — that overflows u32 in debug builds.
        const HALF: u32 = 0x8000_0000;
        if (self.msec > other.msec && self.msec - other.msec <= HALF)
            || (other.msec > self.msec && other.msec - self.msec > HALF)
        {
            Some(std::cmp::Ordering::Greater)
        } else if self == other {
            Some(std::cmp::Ordering::Equal)
        } else {
            Some(std::cmp::Ordering::Less)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LongPositionVector {
    pub gn_addr: GNAddress,
    pub tst: Tst,
    pub latitude: u32,
    pub longitude: u32,
    pub pai: bool,
    pub s: u16,
    pub h: u16,
}

impl LongPositionVector {
    pub fn encode(&self) -> [u8; 24] {
        let mut bytes: [u8; 24] = [0; 24];
        bytes[0..8].clone_from_slice(&self.gn_addr.encode());
        bytes[8..12].clone_from_slice(&self.tst.encode());
        bytes[12..16].clone_from_slice(&self.latitude.to_be_bytes());
        bytes[16..20].clone_from_slice(&self.longitude.to_be_bytes());
        // Byte 20: PAI flag (bit 7) | speed high byte (bits 0-6)
        bytes[20] = ((self.pai as u8) << 7) | ((self.s >> 8) as u8 & 0x7F);
        bytes[21] = (self.s & 0xFF) as u8;
        bytes[22..24].clone_from_slice(&self.h.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: [u8; 24]) -> Self {
        let gn_addr = GNAddress::decode(&bytes[0..8]);
        let tst = Tst::decode(&bytes[8..12]);
        let mut latitude: u32 = 0;
        for i in 0..4 {
            latitude |= (bytes[12 + i] as u32) << (8 * (3 - i));
        }
        let mut longitude: u32 = 0;
        for i in 0..4 {
            longitude |= (bytes[16 + i] as u32) << (8 * (3 - i));
        }
        let pai = (bytes[20] >> 7) == 1;
        // Speed is 15 bits: lower 7 bits of byte 20 + all of byte 21
        let s: u16 = (((bytes[20] & 0x7F) as u16) << 8) | (bytes[21] as u16);
        let mut h: u16 = 0;
        for i in 0..2 {
            h |= (bytes[22 + i] as u16) << (8 * (1 - i));
        }
        LongPositionVector {
            gn_addr,
            tst,
            latitude,
            longitude,
            pai,
            s,
            h,
        }
    }
}

impl PartialEq for LongPositionVector {
    fn eq(&self, other: &Self) -> bool {
        self.gn_addr == other.gn_addr
            && self.tst == other.tst
            && self.latitude == other.latitude
            && self.longitude == other.longitude
            && self.pai == other.pai
            && self.s == other.s
            && self.h == other.h
    }
}

impl LongPositionVector {
    /// The long position vector of `gn_addr` from the PoTi NF-SAP data (ETSI
    /// EN 302 890-2 Table 2): position of reference point 0, TST from the
    /// instant of the state (TimestampIts mod 2³²), speed (0,01 m/s, 15 bits) and
    /// heading (0,1°), and PAI set when the horizontal confidence is below
    /// `itsGnPaiInterval / 2` ([`NetworkPosition::pai`]).
    ///
    /// [`NetworkPosition::pai`]: crate::facilities::poti::NetworkPosition::pai
    pub fn from_poti(
        position: &crate::facilities::poti::NetworkPosition,
        gn_addr: GNAddress,
        its_gn_pai_interval_m: f64,
    ) -> Self {
        use crate::facilities::poti::units;
        LongPositionVector {
            gn_addr,
            tst: Tst::from_its_timestamp(position.timestamp),
            latitude: units::latitude(Some(position.latitude_deg)) as u32,
            longitude: units::longitude(Some(position.longitude_deg)) as u32,
            pai: position.pai(its_gn_pai_interval_m),
            s: position
                .speed_mps
                .map_or(0, |v| ((v.max(0.0) / 0.01) as u16).min(0x7FFF)),
            h: position
                .heading_deg
                .map_or(0, |h| ((h.rem_euclid(360.0) * 10.0) as u16) % 3600),
        }
    }

    /// Update position, speed, heading and accuracy from a GPS measurement.
    ///
    /// * `latitude_deg`  – latitude in degrees (positive = North)
    /// * `longitude_deg` – longitude in degrees (positive = East)
    /// * `speed_mps`     – speed in m/s (0.01 m/s resolution, max 163.82 m/s)
    /// * `heading_deg`   – heading in degrees (0 = North, clockwise)
    /// * `pai`           – position accuracy indicator
    pub fn update_from_gps(
        &mut self,
        latitude_deg: f64,
        longitude_deg: f64,
        speed_mps: f64,
        heading_deg: f64,
        pai: bool,
    ) {
        self.update_from_gps_at(
            latitude_deg,
            longitude_deg,
            speed_mps,
            heading_deg,
            pai,
            None,
        );
    }

    /// [`LongPositionVector::update_from_gps`] with the UTC acquisition time
    /// of the position (ms since the Unix epoch) as TST (clause 9.5.2.2);
    /// the current time when `None`.
    pub fn update_from_gps_at(
        &mut self,
        latitude_deg: f64,
        longitude_deg: f64,
        speed_mps: f64,
        heading_deg: f64,
        pai: bool,
        fix_time_ms: Option<u64>,
    ) {
        // Encode latitude and longitude as 1/10 microdegrees (i32, cast to u32)
        self.latitude = ((latitude_deg * 1e7) as i32) as u32;
        self.longitude = ((longitude_deg * 1e7) as i32) as u32;
        // Speed in units of 0.01 m/s, 15-bit value
        self.s = ((speed_mps / 0.01) as u16).min(0x7FFF);
        // Heading in units of 0.1 degrees, 16-bit value
        self.h = ((heading_deg * 10.0) as u16) % 3600;
        self.pai = pai;
        // TST: acquisition time of the position (TAI), the current time if unknown
        let unix_ms = fix_time_ms.unwrap_or_else(crate::security::time_service::unix_time_ms);
        self.tst = Tst::set_in_normal_timestamp_milliseconds(unix_ms);
    }
}

#[derive(Clone, Debug)]
pub struct ShortPositionVector {
    pub gn_address: GNAddress,
    pub tst: Tst,
    pub latitude: u32,
    pub longitude: u32,
}

impl ShortPositionVector {
    pub fn encode(&self) -> [u8; 20] {
        let mut bytes: [u8; 20] = [0; 20];
        bytes[0..8].clone_from_slice(&self.gn_address.encode());
        bytes[8..12].clone_from_slice(&self.tst.encode());
        bytes[12..16].clone_from_slice(&self.latitude.to_be_bytes());
        bytes[16..20].clone_from_slice(&self.longitude.to_be_bytes());
        bytes
    }

    pub fn decode(bytes: [u8; 20]) -> Self {
        let gn_address = GNAddress::decode(&bytes[0..8]);
        let tst = Tst::decode(&bytes[8..12]);
        let mut latitude: u32 = 0;
        for i in 0..4 {
            latitude |= (bytes[12 + i] as u32) << (8 * (3 - i));
        }
        let mut longitude: u32 = 0;
        for i in 0..4 {
            longitude |= (bytes[16 + i] as u32) << (8 * (3 - i));
        }
        ShortPositionVector {
            gn_address,
            tst,
            latitude,
            longitude,
        }
    }
}

impl PartialEq for ShortPositionVector {
    fn eq(&self, other: &Self) -> bool {
        self.gn_address == other.gn_address
            && self.tst == other.tst
            && self.latitude == other.latitude
            && self.longitude == other.longitude
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geonet::gn_address::{GNAddress, M, MID, ST};

    // ── From PoTi (EN 302 890-2 NF-SAP) ────────────────────────────────

    fn network_position(
        semi_major_m: Option<f64>,
        reliable: bool,
    ) -> crate::facilities::poti::NetworkPosition {
        use crate::facilities::poti::{ItsTimestamp, NetworkPosition, PosConfidenceEllipse};
        NetworkPosition {
            timestamp: ItsTimestamp::parse_iso8601_utc("2026-11-30T10:00:00.250Z").unwrap(),
            latitude_deg: 41.3851,
            longitude_deg: 2.1734,
            horizontal: semi_major_m.map(|a| PosConfidenceEllipse {
                semi_major_m: a,
                semi_minor_m: 1.0,
                orientation_deg: 0.0,
            }),
            speed_mps: Some(13.89),
            heading_deg: Some(90.25),
            reliable,
        }
    }

    /// GeoNetworking gets time, position and the horizontal confidence from
    /// PoTi (NF-SAP, Table 2): the long position vector carries them (EN 302 890-2 5.5.2).
    #[test]
    fn lpv_from_poti() {
        let addr = GNAddress::new(M::GnUnicast, ST::PassengerCar, MID::new([1, 2, 3, 4, 5, 6]));
        let p = network_position(Some(3.0), true);
        let lpv = LongPositionVector::from_poti(&p, addr, 80.0);
        assert_eq!(lpv.gn_addr, addr);
        assert_eq!(lpv.tst, Tst::from_its_timestamp(p.timestamp));
        assert_eq!(lpv.tst.millis(), p.timestamp.tst_millis());
        // Same TST as the UTC conversion in use (after 2017).
        assert_eq!(
            lpv.tst,
            Tst::set_in_normal_timestamp_milliseconds(p.timestamp.to_unix_utc_micros() / 1_000)
        );
        assert_eq!(
            (lpv.latitude as i32, lpv.longitude as i32),
            (413_851_000, 21_734_000)
        );
        assert_eq!((lpv.s, lpv.h), (1389, 902));
        assert!(lpv.pai);
        // Round trip through the 24-byte encoding.
        assert_eq!(LongPositionVector::decode(lpv.encode()), lpv);
    }

    /// PAI = semi-major confidence < itsGnPaiInterval / 2 (EN 302 890-2 5.5.2); unset
    /// without confidence or when PoTi reports the state as unreliable.
    #[test]
    fn pai_rule() {
        assert!(network_position(Some(39.99), true).pai(80.0));
        assert!(!network_position(Some(40.0), true).pai(80.0));
        assert!(
            !network_position(Some(5.0), true).pai(8.0),
            "MIB interval used"
        );
        assert!(!network_position(None, true).pai(80.0));
        assert!(!network_position(Some(3.0), false).pai(80.0));
        // The larger axis counts (semi-minor may exceed semi-major in PoTi).
        let mut p = network_position(Some(3.0), true);
        p.horizontal.as_mut().unwrap().semi_minor_m = 45.0;
        assert!(!p.pai(80.0));
    }

    // ── Tst ────────────────────────────────────────────────────────────

    #[test]
    fn tst_from_unix_ms() {
        // 2024-06-01T00:00:00 UTC ≈ 1 717 200 000 000 ms
        let unix_ms: u64 = 1_717_200_000_000;
        let tst = Tst::set_in_normal_timestamp_milliseconds(unix_ms);
        // ITS epoch 2004-01-01T00:00:00Z = 1 072 915 200 s, plus 5 leap seconds (TAI).
        let expected = ((unix_ms - 1_072_915_200_000 + 5_000) & 0xFFFF_FFFF) as u32;
        assert_eq!(tst.msec, expected);
    }

    #[test]
    fn tst_zero_before_epoch() {
        // Before TAI offset → should be 0
        let tst = Tst::set_in_normal_timestamp_milliseconds(0);
        assert_eq!(tst.msec, 0);
    }

    #[test]
    fn tst_encode_decode_roundtrip() {
        let tst = Tst::set_in_normal_timestamp_milliseconds(1_717_200_000_000);
        let bytes = tst.encode();
        let decoded = Tst::decode(&bytes);
        assert_eq!(tst, decoded);
    }

    #[test]
    fn tst_subtraction() {
        let a = Tst { msec: 5000 };
        let b = Tst { msec: 3000 };
        assert_eq!(a - b, 2000);
    }

    #[test]
    fn tst_addition() {
        let a = Tst { msec: 1000 };
        let b = Tst { msec: 2000 };
        let c = a + b;
        assert_eq!(c.msec, 3000);
    }

    #[test]
    fn tst_equality() {
        let a = Tst { msec: 42 };
        let b = Tst { msec: 42 };
        assert_eq!(a, b);
    }

    #[test]
    fn tst_ordering_simple() {
        let a = Tst { msec: 100 };
        let b = Tst { msec: 200 };
        assert!(a < b);
        assert!(b > a);
    }

    #[test]
    fn tst_ordering_wraparound() {
        // RFC 1982: if b - a > HALF, then a > b (wraparound)
        let a = Tst { msec: 0xFFFF_FFFF };
        let b = Tst { msec: 1 };
        // a is "before" b in the wraparound sense
        assert!(a < b);
    }

    // ── LongPositionVector ─────────────────────────────────────────────

    #[test]
    fn lpv_encode_decode_roundtrip() {
        let addr = GNAddress::new(M::GnUnicast, ST::PassengerCar, MID::new([1, 2, 3, 4, 5, 6]));
        let tst = Tst::set_in_normal_timestamp_milliseconds(1_717_200_000_000);
        let lpv = LongPositionVector {
            gn_addr: addr,
            tst,
            latitude: 415520000, // 41.552°
            longitude: 21340000, // 2.134°
            pai: true,
            s: 1000, // 10.00 m/s
            h: 900,  // 90.0°
        };
        let encoded = lpv.encode();
        assert_eq!(encoded.len(), 24);
        let decoded = LongPositionVector::decode(encoded);
        assert_eq!(lpv, decoded);
    }

    #[test]
    fn lpv_pai_flag() {
        let mut lpv = LongPositionVector::decode([0u8; 24]);
        lpv.pai = true;
        let encoded = lpv.encode();
        assert_eq!(encoded[20] >> 7, 1);

        lpv.pai = false;
        let encoded = lpv.encode();
        assert_eq!(encoded[20] >> 7, 0);
    }

    #[test]
    fn lpv_speed_15bit() {
        let mut lpv = LongPositionVector::decode([0u8; 24]);
        lpv.s = 0x7FFF; // max 15-bit
        lpv.pai = false;
        let encoded = lpv.encode();
        let decoded = LongPositionVector::decode(encoded);
        assert_eq!(decoded.s, 0x7FFF);
    }

    #[test]
    fn lpv_equality() {
        let a = LongPositionVector::decode([0u8; 24]);
        let b = LongPositionVector::decode([0u8; 24]);
        assert_eq!(a, b);
    }

    // ── ShortPositionVector ────────────────────────────────────────────

    #[test]
    fn spv_encode_decode_roundtrip() {
        let addr = GNAddress::new(
            M::GnMulticast,
            ST::Bus,
            MID::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
        );
        let tst = Tst::set_in_normal_timestamp_milliseconds(1_717_200_000_000);
        let spv = ShortPositionVector {
            gn_address: addr,
            tst,
            latitude: 415520000,
            longitude: 21340000,
        };
        let encoded = spv.encode();
        assert_eq!(encoded.len(), 20);
        let decoded = ShortPositionVector::decode(encoded);
        assert_eq!(spv, decoded);
    }

    #[test]
    fn spv_equality() {
        let a = ShortPositionVector::decode([0u8; 20]);
        let b = ShortPositionVector::decode([0u8; 20]);
        assert_eq!(a, b);
    }
}

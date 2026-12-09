// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! C-V2X transmit flows: which flow a GeoNetworking packet takes, its
//! priority, and the SPS reservation of the CAM flow.
//!
//! The Qualcomm Telematics SDK offers two kinds of transmit flow:
//!
//! - an **SPS flow** (Semi-Persistent Scheduling): the modem reserves
//!   `nbytesReserved` octets every `periodicityMs` at the flow's priority;
//! - an **event flow**: one transmission per packet, prioritised on the air by
//!   the IPv6 Traffic Class of each packet.
//!
//! Policy implemented here (mirrored by FlexStack `cv2x_flow.py`):
//!
//! - **CAMs** (BTP destination port 2001, ETSI TS 103 248) take the SPS flow;
//!   **every other packet** (DENM, VAM, CPM, ...) takes the event flow. A DENM
//!   is event-driven and must not ride on, or break, the CAM reservation.
//! - **Priority** is the ProSe Per-Packet Priority of the packet's GN traffic
//!   class: PPPP = TC ID + 1 (ETSI TS 103 836-4-3 Table 3). Telux numbers the
//!   eight 3GPP levels 0 (`MOST_URGENT`) to 7 (`PRIORITY_BACKGROUND`), i.e.
//!   PPPP - 1, and `v2x_convert_priority_to_traffic_class` (libv2x_radio)
//!   gives the IPv6 Traffic Class as that priority + 1, i.e. the PPPP.
//! - **SPS reservation**: the CAM flow reserves the largest CAM the stack
//!   sends, [`CAM_SPS_RESERVED_BYTES`], every 100 ms (the shortest CAM
//!   interval, ETSI EN 302 637-2), at the priority of the CAM traffic class
//!   (by default [`CAM_TRAFFIC_CLASS_ID`], PPPP 3).
//!
//! The traffic class and BTP port are read from the packet, unsecured or
//! inside the IEEE 1609.2 signed data (ETSI TS 103 097), without decoding
//! the whole ASN.1 structure: see [`gn_tx_info`].

/// BTP destination port of the CA Basic Service (ETSI TS 103 248).
pub const BTP_PORT_CAM: u16 = 2001;

/// Largest GN packet carrying a CAM the stack sends: Basic Header,
/// IEEE 1609.2 signed data with the full AT certificate as signer, Common and
/// SHB headers, BTP-B, and a CAM with the low frequency container and its
/// full 23-point path history (`CAMTransmissionManagement::get_path_history`).
/// Measured on the stack's signed CAMs (largest of a 20-vehicle, 10 s run).
/// A different AT certificate (region, permissions) changes it: set
/// [`Cv2xSpsConfig::reserved_bytes`] from the certificate in use.
pub const LARGEST_CAM_GN_BYTES: u32 = 521;

/// SPS reservation of the CAM flow: the largest CAM plus the one-octet
/// Non-IP Type header (3GPP TS 24.334 11.5) written to the socket.
pub const CAM_SPS_RESERVED_BYTES: u32 = LARGEST_CAM_GN_BYTES + 1;

/// SPS reservation period: the shortest CAM generation interval.
pub const CAM_SPS_PERIODICITY_MS: u64 = 100;

/// Default GN TC ID of the CAMs, the CA Basic Service's
/// (`P_CAM_TRAFFIC_CLASS_ID`, `pCamTrafficClass` of the C2C-CC Basic System
/// Profile): the SPS flow is at its PPPP, 3.
pub const CAM_TRAFFIC_CLASS_ID: u8 = 2;

/// Transmit flow of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cv2xFlow {
    Sps,
    Event,
}

/// What the flow choice needs from a GN packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GnTxInfo {
    /// TC ID of the Common Header (6 bits).
    pub traffic_class_id: u8,
    /// BTP destination port, when the packet carries BTP-A / BTP-B.
    pub btp_destination_port: Option<u16>,
}

/// Configuration of the CAM SPS flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cv2xSpsConfig {
    /// GN traffic class of the CAMs: the SPS flow priority is its PPPP.
    pub cam_traffic_class_id: u8,
    /// Reservation period (ms).
    pub periodicity_ms: u64,
    /// Octets reserved every period.
    pub reserved_bytes: u32,
}

impl Default for Cv2xSpsConfig {
    fn default() -> Self {
        Self {
            cam_traffic_class_id: CAM_TRAFFIC_CLASS_ID,
            periodicity_ms: CAM_SPS_PERIODICITY_MS,
            reserved_bytes: CAM_SPS_RESERVED_BYTES,
        }
    }
}

impl Cv2xSpsConfig {
    /// Telux `Priority` of the SPS flow.
    pub fn telux_priority(&self) -> u8 {
        telux_priority(pppp(self.cam_traffic_class_id))
    }
}

/// PPPP (1..8) of GN traffic class `tc_id` (ETSI TS 103 836-4-3 Table 3);
/// TC IDs above 7 map to the lowest priority.
pub fn pppp(tc_id: u8) -> u8 {
    tc_id.min(7) + 1
}

/// Telux `Priority` / `v2x_priority_et` (0 most urgent .. 7 background) of a PPPP.
pub fn telux_priority(pppp: u8) -> u8 {
    pppp.clamp(1, 8) - 1
}

/// IPv6 Traffic Class that gives a packet on the event flow priority `pppp`:
/// `v2x_convert_priority_to_traffic_class(telux_priority) = telux_priority + 1`.
pub fn ipv6_traffic_class(pppp: u8) -> u8 {
    telux_priority(pppp) + 1
}

/// Default flow choice: CAMs on SPS, everything else on the event flow.
pub fn default_flow(info: &GnTxInfo) -> Cv2xFlow {
    if info.btp_destination_port == Some(BTP_PORT_CAM) {
        Cv2xFlow::Sps
    } else {
        Cv2xFlow::Event
    }
}

/// Flow and IPv6 Traffic Class of GN packet `gn`, chosen by `classifier`.
/// A packet that cannot be parsed takes the event flow at the lowest
/// priority, so it never displaces the CAM reservation.
pub fn tx_decision(gn: &[u8], classifier: fn(&GnTxInfo) -> Cv2xFlow) -> (Cv2xFlow, u8) {
    match gn_tx_info(gn) {
        Some(info) => (
            classifier(&info),
            ipv6_traffic_class(pppp(info.traffic_class_id)),
        ),
        None => (Cv2xFlow::Event, ipv6_traffic_class(pppp(7))),
    }
}

/// Length of the GN Extended Header of header type `ht` / subtype `hst`
/// (ETSI EN 302 636-4-1 clause 9.8), or `None` for an unknown type.
fn extended_header_len(ht: u8, hst: u8) -> Option<usize> {
    Some(match (ht, hst) {
        (1, _) => 24,          // Beacon: SO PV
        (2, _) => 48,          // GeoUnicast
        (3, _) | (4, _) => 44, // GeoAnycast / GeoBroadcast
        (5, 0) => 28,          // SHB: SO PV + 4 reserved
        (5, 1) => 28,          // multi-hop TSB
        (6, 0) => 36,          // LS request
        (6, 1) => 48,          // LS reply
        _ => return None,
    })
}

/// COER length determinant at `buf[*i]` (ITU-T X.696 8.6).
fn coer_length(buf: &[u8], i: &mut usize) -> Option<usize> {
    let first = *buf.get(*i)?;
    *i += 1;
    if first & 0x80 == 0 {
        return Some(usize::from(first));
    }
    let n = usize::from(first & 0x7F);
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for _ in 0..n {
        len = (len << 8) | usize::from(*buf.get(*i)?);
        *i += 1;
    }
    Some(len)
}

/// The bytes after the Basic Header that start with the Common Header: the
/// packet itself when unsecured (Basic Header NH = 1), else the
/// `unsecuredData` inside the signed data (NH = 2):
///
/// ```text
/// Ieee1609Dot2Data   03 (protocolVersion) 81 (signedData)
/// SignedData         hashId (1)
///  ToBeSignedData    SignedDataPayload preamble (data present: bit 6)
///   Ieee1609Dot2Data 03 80 (unsecuredData) length  <Common Header ...>
/// ```
fn common_header_onwards(gn: &[u8]) -> Option<&[u8]> {
    let nh = gn.first()? & 0x0F;
    let rest = gn.get(4..)?;
    match nh {
        1 => Some(rest),
        2 => {
            if rest.get(..2)? != [0x03, 0x81] {
                return None;
            }
            let preamble = *rest.get(3)?;
            if preamble & 0x40 == 0 {
                return None; // no data: external payload
            }
            if rest.get(4..6)? != [0x03, 0x80] {
                return None;
            }
            let mut i = 6;
            let len = coer_length(rest, &mut i)?;
            rest.get(i..i + len)
        }
        _ => None,
    }
}

/// Traffic class and BTP destination port of a GN packet (unsecured or signed),
/// or `None` when it cannot be parsed.
pub fn gn_tx_info(gn: &[u8]) -> Option<GnTxInfo> {
    let ch = common_header_onwards(gn)?;
    if ch.len() < 8 {
        return None;
    }
    let next_header = ch[0] >> 4;
    let (ht, hst) = (ch[1] >> 4, ch[1] & 0x0F);
    let traffic_class_id = ch[2] & 0x3F;
    let btp_destination_port = match next_header {
        1 | 2 => extended_header_len(ht, hst)
            .and_then(|ext| ch.get(8 + ext..8 + ext + 2))
            .map(|p| u16::from_be_bytes([p[0], p[1]])),
        _ => None,
    };
    Some(GnTxInfo {
        traffic_class_id,
        btp_destination_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Basic Header (NH) | Common Header (NH BTP-B, HT/HST, TC) | ext | BTP-B.
    fn unsecured(ht_hst: u8, tc: u8, ext_len: usize, port: u16) -> Vec<u8> {
        let mut p = vec![0x11, 0x00, 0x1A, 0x01];
        p.extend_from_slice(&[0x20, ht_hst, tc, 0x00, 0x00, 0x20, 0x01, 0x00]);
        p.extend(std::iter::repeat_n(0xEE, ext_len));
        p.extend_from_slice(&port.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0xCA, 0xFE]);
        p
    }

    /// The same packet signed: Basic Header NH = 2 and the rest in unsecuredData.
    fn signed(inner: &[u8], long_length: bool) -> Vec<u8> {
        let body = &inner[4..];
        let mut p = vec![0x12, 0x00, 0x1A, 0x01, 0x03, 0x81, 0x00, 0x40, 0x03, 0x80];
        if long_length {
            p.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        } else {
            p.push(body.len() as u8);
        }
        p.extend_from_slice(body);
        p.extend_from_slice(&[0x5A; 40]); // headerInfo, signer, signature
        p
    }

    #[test]
    fn cam_goes_to_sps_and_denm_to_the_event_flow() {
        let cam = unsecured(0x50, 0, 28, BTP_PORT_CAM);
        let denm = unsecured(0x40, 0, 44, 2002);
        let info = gn_tx_info(&cam).unwrap();
        assert_eq!(
            info,
            GnTxInfo {
                traffic_class_id: 0,
                btp_destination_port: Some(2001)
            }
        );
        assert_eq!(default_flow(&info), Cv2xFlow::Sps);
        // A DENM is event-driven whatever its traffic class.
        assert_eq!(default_flow(&gn_tx_info(&denm).unwrap()), Cv2xFlow::Event);
        // A CAM sent multi-hop or a VAM (2018) on SHB: event flow.
        assert_eq!(
            default_flow(&gn_tx_info(&unsecured(0x50, 0, 28, 2018)).unwrap()),
            Cv2xFlow::Event
        );
    }

    #[test]
    fn signed_packets_are_read_inside_the_signed_data() {
        let cam = unsecured(0x50, 2, 28, BTP_PORT_CAM);
        for long in [false, true] {
            let info = gn_tx_info(&signed(&cam, long)).unwrap();
            assert_eq!(
                info,
                GnTxInfo {
                    traffic_class_id: 2,
                    btp_destination_port: Some(2001)
                }
            );
        }
        let denm = unsecured(0x40, 1, 44, 2002);
        let info = gn_tx_info(&signed(&denm, false)).unwrap();
        assert_eq!(
            (info.traffic_class_id, info.btp_destination_port),
            (1, Some(2002))
        );
    }

    #[test]
    fn unparsable_packets() {
        assert_eq!(gn_tx_info(&[0x11, 0, 0]), None);
        // Signed data with an external payload (no data).
        let mut p = signed(&unsecured(0x50, 0, 28, 2001), false);
        p[7] = 0x20;
        assert_eq!(gn_tx_info(&p), None);
        // Beacon: no BTP.
        let mut beacon = unsecured(0x10, 0, 24, 0);
        beacon[4] = 0x00;
        assert_eq!(gn_tx_info(&beacon).unwrap().btp_destination_port, None);
    }

    #[test]
    fn tx_decision_per_packet() {
        let cam = signed(&unsecured(0x50, 2, 28, BTP_PORT_CAM), false);
        assert_eq!(tx_decision(&cam, default_flow), (Cv2xFlow::Sps, 3));
        let denm = signed(&unsecured(0x40, 0, 44, 2002), true);
        assert_eq!(tx_decision(&denm, default_flow), (Cv2xFlow::Event, 1));
        assert_eq!(
            tx_decision(&[0x12, 0, 0, 0, 0xFF], default_flow),
            (Cv2xFlow::Event, 8)
        );
        // A custom classifier: everything on the event flow.
        assert_eq!(tx_decision(&cam, |_| Cv2xFlow::Event), (Cv2xFlow::Event, 3));
    }

    #[test]
    fn priority_follows_ts_103_836_4_3_and_telux() {
        // TC 0..7 -> PPPP 1..8 -> Telux 0 (MOST_URGENT) .. 7 (BACKGROUND).
        assert_eq!(
            (0..8).map(pppp).collect::<Vec<_>>(),
            (1..=8).collect::<Vec<_>>()
        );
        assert_eq!(pppp(40), 8);
        assert_eq!(telux_priority(pppp(0)), 0);
        assert_eq!(telux_priority(pppp(7)), 7);
        // libv2x_radio: traffic class = priority + 1, i.e. the PPPP.
        assert_eq!(ipv6_traffic_class(pppp(2)), 3);
        // The CAM flow at the CA Basic Service's default class: TC 2, PPPP 3,
        // Telux priority 2.
        assert_eq!(
            CAM_TRAFFIC_CLASS_ID,
            crate::facilities::ca_basic_service::cam_transmission::P_CAM_TRAFFIC_CLASS_ID
        );
        assert_eq!(Cv2xSpsConfig::default().telux_priority(), 2);
        assert_eq!(
            Cv2xSpsConfig {
                cam_traffic_class_id: 0,
                ..Default::default()
            }
            .telux_priority(),
            0
        );
        assert_eq!(CAM_SPS_RESERVED_BYTES, 522);
    }
}

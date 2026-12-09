// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

pub const ETH_P_GEONET: u16 = 0x8947;

/// Non-IP Type of the ETSI-ITS V2X message family (3GPP TS 24.386 clause 7.1).
///
/// Over C-V2X (LTE-V2X / NR-V2X PC5) the modem builds the MAC, RLC and PDCP
/// headers (PDCP SDU Type Non-IP); the stack adds the one-octet Non-IP Type
/// header of TS 24.334 clause 11.5 in front of the GeoNetworking packet (ETSI
/// TS 103 836-4-3 clause 6.1). Mirrors FlexStack `flexstack.linklayer.non_ip`.
pub const NON_IP_TYPE_ETSI_ITS: u8 = 0x03;

/// The non-IP SDU of a GeoNetworking packet: Non-IP Type header + packet.
pub fn add_non_ip_type(gn_packet: &[u8]) -> Vec<u8> {
    let mut sdu = Vec::with_capacity(gn_packet.len() + 1);
    sdu.push(NON_IP_TYPE_ETSI_ITS);
    sdu.extend_from_slice(gn_packet);
    sdu
}

/// The GeoNetworking packet of a received non-IP SDU; `None` when the SDU is not
/// of the ETSI-ITS message family (ETSI TS 103 836-4-3 clause 6.2) or is empty.
pub fn strip_non_ip_type(sdu: &[u8]) -> Option<&[u8]> {
    match sdu {
        [NON_IP_TYPE_ETSI_ITS, packet @ ..] if !packet.is_empty() => Some(packet),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eth_p_geonet_value() {
        assert_eq!(ETH_P_GEONET, 0x8947);
    }

    #[test]
    fn non_ip_type_etsi_its_message_family() {
        assert_eq!(NON_IP_TYPE_ETSI_ITS, 3);
        assert_eq!(add_non_ip_type(&[0x11, 0x00]), vec![0x03, 0x11, 0x00]);
    }

    #[test]
    fn only_etsi_its_sdus_reach_geonetworking() {
        assert_eq!(
            strip_non_ip_type(&[0x03, 0x11, 0x00, 0x1a]),
            Some(&[0x11, 0x00, 0x1a][..])
        );
        assert_eq!(
            strip_non_ip_type(&[0x01, 0x11, 0x00]),
            None,
            "IEEE 1609 (WSMP)"
        );
        assert_eq!(strip_non_ip_type(&[0x02, 0x11, 0x00]), None, "ISO");
        assert_eq!(strip_non_ip_type(&[0x03]), None, "no packet");
        assert_eq!(strip_non_ip_type(&[]), None);
        let packet: Vec<u8> = (0..40).collect();
        assert_eq!(
            strip_non_ip_type(&add_non_ip_type(&packet)),
            Some(&packet[..])
        );
    }

    #[test]
    fn eth_p_geonet_big_endian_bytes() {
        let bytes = ETH_P_GEONET.to_be_bytes();
        assert_eq!(bytes, [0x89, 0x47]);
    }
}

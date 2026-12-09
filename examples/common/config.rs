// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Configuration of the example stations (`v2x_cli`, `v2x_cli_cv2x`).
//!
//! Three layers, each overriding the previous one: the defaults (the
//! behaviour without any configuration), a TOML file (`--config <FILE>`) and
//! the command-line flags. Unknown keys and invalid combinations are errors.
//! `--print-config` prints the result as TOML, a starting point for a file.
//!
//! The flags are one table ([`FLAGS`]) used both by the parser and by the
//! help text, so a flag and its documentation cannot drift apart.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use rustflexstack::facilities::poti::{ClockAccuracy, MaxTimeDiff, PotiConfig, StationType};
use rustflexstack::geonet::gn_address::ST;
use rustflexstack::link_layer::cv2x_flow::Cv2xSpsConfig;
use serde::{Deserialize, Serialize};

/// Which station binary reads the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cli {
    /// `v2x_cli`: raw Ethernet (ITS-G5).
    ItsG5,
    /// `v2x_cli_cv2x`: C-V2X (PC5).
    Cv2x,
}

impl Cli {
    pub fn name(self) -> &'static str {
        match self {
            Cli::ItsG5 => "v2x_cli",
            Cli::Cv2x => "v2x_cli_cv2x",
        }
    }
}

// ── Configuration ────────────────────────────────────────────────────────────

/// The whole configuration of a station. Every section and key is optional in
/// a file; what is absent keeps its default.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub station: StationSection,
    pub link: LinkSection,
    pub send: SendSection,
    pub security: SecuritySection,
    pub position: PositionSection,
    pub time: TimeSection,
    pub ldm: LdmSection,
    pub geonet: GeonetSection,
    pub traffic_class: TrafficClassSection,
    pub poti: PotiSection,
    pub den: DenSection,
    pub cam: CamSection,
    pub cv2x: Cv2xSection,
}

/// `[station]`: identity, type and size of the station.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StationSection {
    /// Default: `passenger_car`, or `cyclist` when sending VAMs.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<StationKind>,
    /// Default: the last four octets of the MAC address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub station_id: Option<u32>,
    /// `"02:00:00:00:00:01"`. Default: a random locally administered address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Default per station type ([`StationKind::default_dimensions`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length_m: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width_m: Option<f64>,
}

/// ITS station types (ETSI TS 102 894-2 TrafficParticipantType) the examples
/// support: those GeoNetworking addresses can carry (ETSI TS 103 836-4-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StationKind {
    Pedestrian,
    Cyclist,
    Moped,
    Motorcycle,
    PassengerCar,
    Bus,
    LightTruck,
    HeavyTruck,
    SpecialVehicle,
    Tram,
    RoadSideUnit,
}

impl StationKind {
    /// A vulnerable road user, which sends VAMs (ETSI TS 103 300-2 profiles 1–3).
    pub fn is_vru(self) -> bool {
        matches!(
            self,
            StationKind::Pedestrian
                | StationKind::Cyclist
                | StationKind::Moped
                | StationKind::Motorcycle
        )
    }

    /// PoTi station type (reference position rules, EN 302 890-2 6.2).
    pub fn poti(self) -> StationType {
        match self {
            StationKind::Pedestrian => StationType::Pedestrian,
            StationKind::Cyclist => StationType::Cyclist,
            StationKind::Moped => StationType::Moped,
            StationKind::Motorcycle => StationType::Motorcycle,
            StationKind::PassengerCar => StationType::PassengerCar,
            StationKind::Bus => StationType::Bus,
            StationKind::LightTruck => StationType::LightTruck,
            StationKind::HeavyTruck => StationType::HeavyTruck,
            StationKind::SpecialVehicle => StationType::SpecialVehicle,
            StationKind::Tram => StationType::Tram,
            StationKind::RoadSideUnit => StationType::Infrastructure,
        }
    }

    /// Station type of the GeoNetworking address.
    pub fn gn(self) -> ST {
        match self {
            StationKind::Pedestrian => ST::Pedestrian,
            StationKind::Cyclist => ST::Cyclist,
            StationKind::Moped => ST::Moped,
            StationKind::Motorcycle => ST::Motorcycle,
            StationKind::PassengerCar => ST::PassengerCar,
            StationKind::Bus => ST::Bus,
            StationKind::LightTruck => ST::LightTruck,
            StationKind::HeavyTruck => ST::HeavyTruck,
            StationKind::SpecialVehicle => ST::SpecialVehicle,
            StationKind::Tram => ST::Tram,
            StationKind::RoadSideUnit => ST::RoadSideUnit,
        }
    }

    /// TrafficParticipantType of the messages (CAM, DENM, VAM headers).
    pub fn code(self) -> u8 {
        self.poti().code()
    }

    /// Bounding box (length, width) in metres when the file gives none.
    pub fn default_dimensions(self) -> (f64, f64) {
        match self {
            StationKind::Pedestrian => (0.5, 0.5),
            StationKind::Cyclist => (1.8, 0.6),
            StationKind::Moped | StationKind::Motorcycle => (2.2, 0.8),
            StationKind::PassengerCar => (4.5, 1.8),
            StationKind::Bus => (12.0, 2.55),
            StationKind::LightTruck => (6.0, 2.2),
            StationKind::HeavyTruck => (12.0, 2.55),
            StationKind::SpecialVehicle => (5.0, 2.0),
            StationKind::Tram => (30.0, 2.65),
            StationKind::RoadSideUnit => (0.5, 0.5),
        }
    }
}

/// `[link]`: the raw Ethernet link layer (`v2x_cli` only).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinkSection {
    /// Network interface. Default: `lo`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

/// `[send]`: the message the station sends.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SendSection {
    /// `"cam"` or `"vam"`; absent: receive only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Message {
    Cam,
    Vam,
}

/// `[security]`: ETSI TS 103 097 signing and verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySection {
    pub mode: SecurityMode,
    /// Certificate directory.
    pub certs_dir: String,
    /// Own Authorization Ticket `at<N>.cert` / `.key` (static mode).
    pub at: usize,
    pub pki: PkiSection,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            mode: SecurityMode::None,
            certs_dir: "certs".to_string(),
            at: 1,
            pki: PkiSection::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    /// Unsecured.
    None,
    /// Certificates from `certs_dir` (`generate_certificate_chain`).
    Static,
    /// Certificates from an ETSI TS 102 941 PKI.
    Pki,
}

/// `[security.pki]`: the ETSI TS 102 941 PKI (mode `"pki"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PkiSection {
    /// EA access point; the requests are POSTed to it as given (Annex C).
    pub ea_url: String,
    /// AA access point.
    pub aa_url: String,
    /// Default: `<certs_dir>/root_ca.cert`, `rca.coer` or `rca.cert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rca_cert: Option<String>,
    /// Default: `<certs_dir>/ea.cert` or `ea.coer`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ea_cert: Option<String>,
    /// Default: `<certs_dir>/aa.cert` or `aa.coer`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aa_cert: Option<String>,
    /// Request a new AT even when one is cached in `certs_dir`.
    pub reprovision: bool,
    /// Canonical private key (PKCS#8 PEM). Default: `<certs_dir>/canonical_key.pem`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_key: Option<String>,
    /// Canonical identifier, hexadecimal. Default: from the canonical public key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub its_id: Option<String>,
}

impl Default for PkiSection {
    fn default() -> Self {
        Self {
            ea_url: "http://localhost:8080/ea/v1/enrolment".to_string(),
            aa_url: "http://localhost:8081/aa/v1/authorization".to_string(),
            rca_cert: None,
            ea_cert: None,
            aa_cert: None,
            reprovision: false,
            canonical_key: None,
            its_id: None,
        }
    }
}

/// `[position]`: what feeds PoTi (ETSI EN 302 890-2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PositionSection {
    pub source: PositionSourceKind,
    /// gpsd address (source `"gpsd"`).
    pub gpsd: String,
    /// gpsd error estimates × `gpsd_scale` are 95 % per-axis values.
    pub gpsd_scale: f64,
    /// GNSS antenna in the bounding box (m: x forward from the front, y left, z
    /// up from the ground). Default: at the reference point (no lever arm).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub antenna: Option<[f64; 3]>,
    pub simulated: SimulatedSection,
    /// Source `"static"`: a fixed position (R-ITS-S, lab station).
    #[serde(rename = "static", skip_serializing_if = "Option::is_none")]
    pub fixed: Option<StaticSection>,
}

impl Default for PositionSection {
    fn default() -> Self {
        Self {
            source: PositionSourceKind::Simulated,
            gpsd: "127.0.0.1:2947".to_string(),
            gpsd_scale: 1.0,
            antenna: None,
            simulated: SimulatedSection::default(),
            fixed: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PositionSourceKind {
    /// A track driven in circles at 10 m/s, exact positions.
    Simulated,
    /// gpsd TPV reports.
    Gpsd,
    /// `[position.static]`.
    Static,
}

/// `[position.simulated]`: start of the simulated track.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SimulatedSection {
    pub lat: f64,
    pub lon: f64,
}

impl Default for SimulatedSection {
    fn default() -> Self {
        Self {
            lat: 41.552,
            lon: 2.134,
        }
    }
}

/// `[position.static]`: a fixed position and its 95 % survey uncertainty.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticSection {
    pub lat: f64,
    pub lon: f64,
    /// Height above the WGS84 ellipsoid (m).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_m: Option<f64>,
    /// 95 % horizontal / vertical uncertainty of the survey (m); both or neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub horizontal_uncertainty_m: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertical_uncertainty_m: Option<f64>,
}

/// `[time]`: the station clock (EN 302 890-2 5.4.6, 6.3.4).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimeSection {
    pub clock: ClockKind,
    /// Accuracy of the system clock (clock `"system"`). Default: unknown,
    /// counted as 20 ms in the confidences.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accuracy_ms: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockKind {
    /// The host clock as it is.
    #[default]
    System,
    /// The host clock disciplined by chrony; accuracy from `chronyc -c tracking`.
    Chrony,
    /// A clock disciplined by gpsd itself, installed as the stack's time
    /// source (position source `"gpsd"` only).
    Gnss,
}

/// `[ldm]`: the Local Dynamic Map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdmSection {
    /// Radius of the area the LDM keeps (m), centred on the station.
    pub radius_m: f64,
}

impl Default for LdmSection {
    fn default() -> Self {
        Self { radius_m: 5_000.0 }
    }
}

/// `[geonet]`: GeoNetworking MIB values (ETSI TS 103 836-4-1 Annex H).
/// Absent keys keep the MIB default, but the beacon timer: 0 (no beaconing,
/// the examples' behaviour) unless given.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeonetSection {
    /// itsGnBeaconServiceRetransmitTimer (ms); 0 disables beaconing.
    pub beacon_retransmit_timer_ms: u16,
    /// itsGnPaiInterval (m).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pai_interval_m: Option<u8>,
    /// itsGnDefaultHopLimit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_hop_limit: Option<u8>,
    /// itsGnDefaultPacketLifetime (s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_packet_lifetime_s: Option<u8>,
    /// itsGnMaxGeoAreaSize (km²).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_geo_area_size_km2: Option<u16>,
    /// itsGnMinPacketRepetitionInterval (ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_packet_repetition_interval_ms: Option<u16>,
}

/// `[traffic_class]`: GN TC ID per service. Absent: the service default (CAM
/// and VAM 2, DENM 0).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrafficClassSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cam: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vam: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denm: Option<u8>,
}

/// `[poti]`: limits of the PoTi entity ([`PotiConfig`]). Absent keys keep the
/// PoTi default.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PotiSection {
    /// A state older than this is unreliable (ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age_ms: Option<u64>,
    /// pPoTiMaxTimeDiff the station is held to (ms, at most 20).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_time_diff_ms: Option<f64>,
    /// A state whose horizontal confidence exceeds this is unreliable (m).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_horizontal_confidence_m: Option<f64>,
    /// Dead reckoning is reliable while its horizontal confidence is at most this (m).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_dead_reckoning_confidence_m: Option<f64>,
    /// Optional time limit of dead reckoning after the last fix (ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_dead_reckoning_ms: Option<u64>,
    /// Consecutive consistent fixes that validate the state after a reactivation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reactivation_fixes: Option<u32>,
}

/// `[den]`: the DEN basic service.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DenSection {
    /// Keep-Alive Forwarding of received DENMs (ETSI TS 103 831). Absent: the
    /// service default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive_forwarding: Option<bool>,
}

/// `[cam]`: static CAM content.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CamSection {
    /// ExteriorLights bits, lowBeam (MSB) … parkingLights (LSB). Default: all off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exterior_lights: Option<u8>,
}

/// `[cv2x]`: the CAM SPS reservation (`v2x_cli_cv2x` only). Its priority
/// follows `traffic_class.cam`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cv2xSection {
    /// Reservation period (ms). Default: 100.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sps_periodicity_ms: Option<u64>,
    /// Reserved octets per period. Default: the largest CAM the stack sends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sps_reserved_bytes: Option<u32>,
}

// ── Derived values ───────────────────────────────────────────────────────────

impl Config {
    /// The station type: as configured, else cyclist when sending VAMs and
    /// passenger car otherwise.
    pub fn station_kind(&self) -> StationKind {
        self.station.kind.unwrap_or(match self.send.message {
            Some(Message::Vam) => StationKind::Cyclist,
            _ => StationKind::PassengerCar,
        })
    }

    /// Bounding box (length, width) in metres.
    pub fn dimensions(&self) -> (f64, f64) {
        let (length, width) = self.station_kind().default_dimensions();
        (
            self.station.length_m.unwrap_or(length),
            self.station.width_m.unwrap_or(width),
        )
    }

    /// The configured MAC address, parsed (validated by [`Self::validate`]).
    pub fn mac(&self) -> Option<[u8; 6]> {
        self.station
            .mac
            .as_deref()
            .map(|m| parse_mac(m).expect("validated"))
    }

    /// The configured canonical identifier, parsed.
    pub fn its_id(&self) -> Option<Vec<u8>> {
        self.security
            .pki
            .its_id
            .as_deref()
            .map(|h| parse_hex(h).expect("validated"))
    }

    /// The network interface of `v2x_cli`.
    pub fn interface(&self) -> &str {
        self.link.interface.as_deref().unwrap_or("lo")
    }

    /// Accuracy of the system clock.
    pub fn clock_accuracy(&self) -> ClockAccuracy {
        match self.time.accuracy_ms {
            Some(ms) => ClockAccuracy::Known(Duration::from_secs_f64(ms / 1e3)),
            None => ClockAccuracy::Unknown,
        }
    }

    /// Initial centre of the LDM area (the PoTi states move it).
    pub fn initial_position(&self) -> (f64, f64) {
        match (&self.position.source, &self.position.fixed) {
            (PositionSourceKind::Static, Some(s)) => (s.lat, s.lon),
            _ => (self.position.simulated.lat, self.position.simulated.lon),
        }
    }

    /// The PoTi configuration: the defaults with `[poti]` applied.
    pub fn poti_config(&self) -> PotiConfig {
        let p = &self.poti;
        let mut c = PotiConfig::default();
        if let Some(ms) = p.max_age_ms {
            c.max_age = Duration::from_millis(ms);
        }
        if let Some(ms) = p.max_time_diff_ms {
            c.max_time_diff =
                MaxTimeDiff::new(Duration::from_secs_f64(ms / 1e3)).expect("validated");
        }
        if let Some(m) = p.max_horizontal_confidence_m {
            c.max_horizontal_confidence_m = Some(m);
        }
        if let Some(m) = p.max_dead_reckoning_confidence_m {
            c.max_dead_reckoning_confidence_m = m;
        }
        if let Some(ms) = p.max_dead_reckoning_ms {
            c.max_dead_reckoning = Some(Duration::from_millis(ms));
        }
        if let Some(n) = p.reactivation_fixes {
            c.reactivation_fixes = n;
        }
        c
    }

    /// The C-V2X SPS reservation: the defaults with `[cv2x]` applied, at the
    /// priority of the CAM traffic class.
    #[allow(dead_code)] // v2x_cli_cv2x only
    pub fn sps_config(&self) -> Cv2xSpsConfig {
        let mut sps = Cv2xSpsConfig::default();
        if let Some(tc) = self.traffic_class.cam {
            sps.cam_traffic_class_id = tc;
        }
        if let Some(ms) = self.cv2x.sps_periodicity_ms {
            sps.periodicity_ms = ms;
        }
        if let Some(bytes) = self.cv2x.sps_reserved_bytes {
            sps.reserved_bytes = bytes;
        }
        sps
    }

    /// Check the values and their combinations for `cli`.
    pub fn validate(&self, cli: Cli) -> Result<(), String> {
        let s = &self.station;
        let kind = self.station_kind();
        match self.send.message {
            // The CA basic service builds vehicle CAMs only: no RSU container
            // (ETSI EN 302 637-2 RSUContainerHighFrequency).
            Some(Message::Cam) if kind == StationKind::RoadSideUnit => {
                return Err("a road_side_unit station cannot send CAMs here: the CA basic service has no RSU container".into())
            }
            // VAMs are sent by VRUs (ETSI TS 103 300-2 VRU profiles).
            Some(Message::Vam) if !kind.is_vru() => {
                return Err(format!(
                    "VAMs are sent by VRU stations (pedestrian, cyclist, moped, motorcycle), not by station.type = {kind:?}"
                ))
            }
            _ => {}
        }
        if let Some(mac) = &s.mac {
            let octets = parse_mac(mac)?;
            if octets[0] & 0x01 != 0 {
                return Err(format!("station.mac {mac} is a multicast address"));
            }
        }
        for (key, v) in [
            ("station.length_m", s.length_m),
            ("station.width_m", s.width_m),
        ] {
            if let Some(v) = v {
                if !(v.is_finite() && v > 0.0) {
                    return Err(format!("{key} must be positive, got {v}"));
                }
            }
        }
        if cli == Cli::Cv2x && self.link.interface.is_some() {
            return Err(
                "[link] interface applies to v2x_cli only: the C-V2X radio has its own interface"
                    .into(),
            );
        }
        if cli == Cli::ItsG5 && self.cv2x != Cv2xSection::default() {
            return Err("[cv2x] applies to v2x_cli_cv2x only".into());
        }
        if self.security.at == 0 {
            return Err("security.at must be a positive integer".into());
        }
        if let Some(hex) = &self.security.pki.its_id {
            parse_hex(hex).map_err(|e| format!("security.pki.its_id: {e}"))?;
        }

        let p = &self.position;
        if !(p.gpsd_scale.is_finite() && p.gpsd_scale > 0.0) {
            return Err(format!(
                "position.gpsd_scale must be positive, got {}",
                p.gpsd_scale
            ));
        }
        if let Some(a) = p.antenna {
            if a.iter().any(|v| !v.is_finite()) {
                return Err("position.antenna must be three finite numbers (m)".into());
            }
        }
        check_lat_lon("position.simulated", p.simulated.lat, p.simulated.lon)?;
        match (p.source, &p.fixed) {
            (PositionSourceKind::Static, None) => {
                return Err(
                    "position.source = \"static\" needs [position.static] with lat and lon".into(),
                )
            }
            (_, Some(f)) => {
                check_lat_lon("position.static", f.lat, f.lon)?;
                match (f.horizontal_uncertainty_m, f.vertical_uncertainty_m) {
                    (None, None) => {}
                    (Some(h), Some(v)) if h >= 0.0 && v >= 0.0 => {}
                    _ => {
                        return Err("position.static: give horizontal_uncertainty_m and vertical_uncertainty_m together, both ≥ 0".into())
                    }
                }
            }
            _ => {}
        }

        match self.time.clock {
            ClockKind::Gnss if p.source != PositionSourceKind::Gpsd => {
                return Err("time.clock = \"gnss\" (--gnss-clock) needs position.source = \"gpsd\" (--gpsd)".into())
            }
            ClockKind::Chrony | ClockKind::Gnss if self.time.accuracy_ms.is_some() => {
                return Err("time.accuracy_ms (--clock-accuracy-ms) applies to time.clock = \"system\" only: chrony and the GNSS clock estimate their own".into())
            }
            _ => {}
        }
        if let Some(ms) = self.time.accuracy_ms {
            if !(ms.is_finite() && ms >= 0.0) {
                return Err(format!("time.accuracy_ms must be ≥ 0, got {ms}"));
            }
        }

        if !(self.ldm.radius_m.is_finite() && self.ldm.radius_m > 0.0) {
            return Err(format!(
                "ldm.radius_m must be positive, got {}",
                self.ldm.radius_m
            ));
        }
        let tc = &self.traffic_class;
        for (key, v) in [("cam", tc.cam), ("vam", tc.vam), ("denm", tc.denm)] {
            if let Some(v) = v {
                if v > 63 {
                    return Err(format!("traffic_class.{key} is a TC ID (0–63), got {v}"));
                }
            }
        }
        if let Some(ms) = self.poti.max_time_diff_ms {
            if !(ms.is_finite() && ms > 0.0) {
                return Err(format!("poti.max_time_diff_ms must be positive, got {ms}"));
            }
            MaxTimeDiff::new(Duration::from_secs_f64(ms / 1e3)).map_err(|_| {
                format!("poti.max_time_diff_ms must be at most 20 (pPoTiMaxTimeDiff), got {ms}")
            })?;
        }
        for (key, v) in [
            (
                "poti.max_horizontal_confidence_m",
                self.poti.max_horizontal_confidence_m,
            ),
            (
                "poti.max_dead_reckoning_confidence_m",
                self.poti.max_dead_reckoning_confidence_m,
            ),
        ] {
            if let Some(v) = v {
                if !(v.is_finite() && v > 0.0) {
                    return Err(format!("{key} must be positive, got {v}"));
                }
            }
        }
        if let Some(ms) = self.cv2x.sps_periodicity_ms {
            if ms == 0 {
                return Err("cv2x.sps_periodicity_ms must be positive".into());
            }
        }
        Ok(())
    }

    /// The configuration as TOML.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("the configuration serialises")
    }
}

fn check_lat_lon(section: &str, lat: f64, lon: f64) -> Result<(), String> {
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return Err(format!(
            "{section}: latitude / longitude out of range ({lat}, {lon})"
        ));
    }
    Ok(())
}

/// `"02:00:00:00:00:01"` (or with `-`) → octets.
pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text.split([':', '-']).collect();
    let err =
        || format!("invalid MAC address {text:?}: six hexadecimal octets, e.g. 02:00:00:00:00:01");
    if parts.len() != 6 {
        return Err(err());
    }
    let mut mac = [0u8; 6];
    for (octet, part) in mac.iter_mut().zip(parts) {
        if part.len() != 2 {
            return Err(err());
        }
        *octet = u8::from_str_radix(part, 16).map_err(|_| err())?;
    }
    Ok(mac)
}

/// Hexadecimal string → octets.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(format!("{text:?} is not hexadecimal octets"));
    }
    Ok((0..text.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&text[k..k + 2], 16).expect("hex digits"))
        .collect())
}

// ── Command line ─────────────────────────────────────────────────────────────

/// What the command line asks for.
pub enum Command {
    /// Run the station with this configuration (validated).
    Run(Config),
    /// Print the configuration (validated) as TOML and exit.
    PrintConfig(Config),
    /// Print the help and exit.
    Help,
}

/// The argument a flag takes.
pub enum Arg {
    None,
    Required(&'static str),
    /// The flag may be followed by a value (not starting with `-`).
    Optional(&'static str),
}

/// One command-line flag: it overrides one or more configuration keys.
pub struct Flag {
    pub names: &'static [&'static str],
    pub arg: Arg,
    /// Help text; further lines are indented under the first.
    pub help: &'static str,
    /// `Some`: only this binary has the flag.
    pub only: Option<Cli>,
    pub apply: fn(&mut Config, Option<&str>) -> Result<(), String>,
}

fn value(v: Option<&str>) -> &str {
    v.expect("the parser passes a value to flags that take one")
}

fn number<T: std::str::FromStr>(v: Option<&str>, what: &str) -> Result<T, String> {
    value(v)
        .parse::<T>()
        .map_err(|_| format!("{what} must be a number, got {:?}", value(v)))
}

/// The flags, in help order. Each one overrides the file.
pub const FLAGS: &[Flag] = &[
    Flag {
        names: &["--config"],
        arg: Arg::Required("FILE"),
        help: "TOML configuration file; the flags below override it",
        only: None,
        apply: |_, _| Ok(()), // read before the other flags
    },
    Flag {
        names: &["--print-config"],
        arg: Arg::None,
        help: "Print the configuration (defaults, file and flags) as TOML and exit",
        only: None,
        apply: |_, _| Ok(()),
    },
    Flag {
        names: &["-i", "--iface"],
        arg: Arg::Required("NAME"),
        help: "Network interface [link.interface; default: lo]",
        only: Some(Cli::ItsG5),
        apply: |c, v| {
            c.link.interface = Some(value(v).to_string());
            Ok(())
        },
    },
    Flag {
        names: &["--send"],
        arg: Arg::Required("cam|vam"),
        help: "Transmit CAMs or VAMs [send.message; default: receive-only]",
        only: None,
        apply: |c, v| {
            c.send.message = Some(match value(v).to_lowercase().as_str() {
                "cam" => Message::Cam,
                "vam" => Message::Vam,
                other => return Err(format!("--send must be 'cam' or 'vam', got {other:?}")),
            });
            Ok(())
        },
    },
    Flag {
        names: &["--security"],
        arg: Arg::None,
        help: "Enable ETSI TS 103 097 signing/verification with the certificates of\n--certs-dir [security.mode = \"static\"]",
        only: None,
        apply: |c, _| {
            if c.security.mode == SecurityMode::None {
                c.security.mode = SecurityMode::Static;
            }
            Ok(())
        },
    },
    Flag {
        names: &["--pki"],
        arg: Arg::None,
        help: "Obtain certificates from an ETSI TS 102 941 PKI (implies --security)\n[security.mode = \"pki\"]",
        only: None,
        apply: |c, _| {
            c.security.mode = SecurityMode::Pki;
            Ok(())
        },
    },
    Flag {
        names: &["--ea-url"],
        arg: Arg::Required("URL"),
        help: "EA access point, the requests are POSTed to it as given (ETSI TS 102 941\nAnnex C) [security.pki.ea_url; default: http://localhost:8080/ea/v1/enrolment]",
        only: None,
        apply: |c, v| {
            c.security.pki.ea_url = value(v).to_string();
            Ok(())
        },
    },
    Flag {
        names: &["--aa-url"],
        arg: Arg::Required("URL"),
        help: "AA access point\n[security.pki.aa_url; default: http://localhost:8081/aa/v1/authorization]",
        only: None,
        apply: |c, v| {
            c.security.pki.aa_url = value(v).to_string();
            Ok(())
        },
    },
    Flag {
        names: &["--rca-cert"],
        arg: Arg::Required("PATH"),
        help: "Root CA certificate [security.pki.rca_cert; default: <certs-dir>/root_ca.cert or rca.coer]",
        only: None,
        apply: |c, v| {
            c.security.pki.rca_cert = Some(value(v).to_string());
            Ok(())
        },
    },
    Flag {
        names: &["--ea-cert"],
        arg: Arg::Required("PATH"),
        help: "EA certificate [security.pki.ea_cert; default: <certs-dir>/ea.cert or ea.coer]",
        only: None,
        apply: |c, v| {
            c.security.pki.ea_cert = Some(value(v).to_string());
            Ok(())
        },
    },
    Flag {
        names: &["--aa-cert"],
        arg: Arg::Required("PATH"),
        help: "AA certificate [security.pki.aa_cert; default: <certs-dir>/aa.cert or aa.coer]",
        only: None,
        apply: |c, v| {
            c.security.pki.aa_cert = Some(value(v).to_string());
            Ok(())
        },
    },
    Flag {
        names: &["--reprovision"],
        arg: Arg::None,
        help: "Request a new AT from the PKI even if one is cached [security.pki.reprovision]",
        only: None,
        apply: |c, _| {
            c.security.pki.reprovision = true;
            Ok(())
        },
    },
    Flag {
        names: &["--no-reprovision"],
        arg: Arg::None,
        help: "Reuse the cached AT (the default)",
        only: None,
        apply: |c, _| {
            c.security.pki.reprovision = false;
            Ok(())
        },
    },
    Flag {
        names: &["--at"],
        arg: Arg::Required("N"),
        help: "Own Authorization Ticket at<N>.cert/.key in static mode; every other\nat<k>.cert is a known peer [security.at; default: 1]",
        only: None,
        apply: |c, v| {
            c.security.at = number(v, "--at")?;
            Ok(())
        },
    },
    Flag {
        names: &["--certs-dir"],
        arg: Arg::Required("PATH"),
        help: "Certificate directory [security.certs_dir; default: certs]",
        only: None,
        apply: |c, v| {
            c.security.certs_dir = value(v).to_string();
            Ok(())
        },
    },
    Flag {
        names: &["--canonical-key"],
        arg: Arg::Required("PATH"),
        help: "Canonical private key (PKCS#8 PEM), created when absent; the run then\nstops (exit 2) and prints the command registering its public key with the\nEA (ETSI TS 102 941 clause 6.1.2)\n[security.pki.canonical_key; default: <certs-dir>/canonical_key.pem]",
        only: None,
        apply: |c, v| {
            c.security.pki.canonical_key = Some(value(v).to_string());
            Ok(())
        },
    },
    Flag {
        names: &["--its-id"],
        arg: Arg::Required("HEX"),
        help: "Canonical identifier [security.pki.its_id; default: from the canonical\npublic key]",
        only: None,
        apply: |c, v| {
            parse_hex(value(v)).map_err(|e| format!("--its-id: {e}"))?;
            c.security.pki.its_id = Some(value(v).to_string());
            Ok(())
        },
    },
    Flag {
        names: &["--gpsd"],
        arg: Arg::Optional("ADDR"),
        help: "Feed PoTi from gpsd [position.source = \"gpsd\", position.gpsd;\ndefault address: 127.0.0.1:2947]",
        only: None,
        apply: |c, v| {
            c.position.source = PositionSourceKind::Gpsd;
            if let Some(addr) = v {
                c.position.gpsd = addr.to_string();
            }
            Ok(())
        },
    },
    Flag {
        names: &["--static"],
        arg: Arg::Required("LAT,LON[,ALT]"),
        help: "Fixed position (R-ITS-S, lab station), altitude above the WGS84 ellipsoid\nin m [position.source = \"static\", position.static]",
        only: None,
        apply: |c, v| {
            let parts = value(v)
                .split(',')
                .map(|x| x.trim().parse::<f64>())
                .collect::<Result<Vec<f64>, _>>()
                .map_err(|_| "--static must be LAT,LON or LAT,LON,ALT".to_string())?;
            let (lat, lon, alt_m) = match parts[..] {
                [lat, lon] => (lat, lon, None),
                [lat, lon, alt] => (lat, lon, Some(alt)),
                _ => return Err("--static must be LAT,LON or LAT,LON,ALT".into()),
            };
            c.position.source = PositionSourceKind::Static;
            let previous = c.position.fixed.take();
            c.position.fixed = Some(StaticSection {
                lat,
                lon,
                alt_m,
                horizontal_uncertainty_m: previous.as_ref().and_then(|p| p.horizontal_uncertainty_m),
                vertical_uncertainty_m: previous.as_ref().and_then(|p| p.vertical_uncertainty_m),
            });
            Ok(())
        },
    },
    Flag {
        names: &["--lat"],
        arg: Arg::Required("DEG"),
        help: "Start of the simulated track, latitude [position.simulated.lat; default: 41.552]",
        only: None,
        apply: |c, v| {
            c.position.simulated.lat = number(v, "--lat")?;
            Ok(())
        },
    },
    Flag {
        names: &["--lon"],
        arg: Arg::Required("DEG"),
        help: "Start of the simulated track, longitude [position.simulated.lon; default: 2.134]",
        only: None,
        apply: |c, v| {
            c.position.simulated.lon = number(v, "--lon")?;
            Ok(())
        },
    },
    Flag {
        names: &["--antenna"],
        arg: Arg::Required("X,Y,Z"),
        help: "GNSS antenna in the vehicle bounding box (m, x forward from the front,\ny left, z up from the ground) [position.antenna; default: at the\nreference point, i.e. no lever arm]",
        only: None,
        apply: |c, v| {
            let parts = value(v)
                .split(',')
                .map(|x| x.trim().parse::<f64>())
                .collect::<Result<Vec<f64>, _>>()
                .map_err(|_| "--antenna must be X,Y,Z in metres".to_string())?;
            let [x, y, z] = parts[..] else {
                return Err("--antenna must be X,Y,Z in metres".into());
            };
            c.position.antenna = Some([x, y, z]);
            Ok(())
        },
    },
    Flag {
        names: &["--gpsd-scale"],
        arg: Arg::Required("K"),
        help: "gpsd error estimates × K are 95 % per-axis values (calibrated with the\ngpsd_error_calibration example) [position.gpsd_scale; default: 1]",
        only: None,
        apply: |c, v| {
            c.position.gpsd_scale = number(v, "--gpsd-scale")?;
            Ok(())
        },
    },
    Flag {
        names: &["--gnss-clock"],
        arg: Arg::None,
        help: "The station clock is disciplined by gpsd itself (PPS reports, else fix\ntimes) and is the stack's one clock; for hosts without chrony\n[time.clock = \"gnss\"; requires --gpsd]",
        only: None,
        apply: |c, _| set_clock(c, ClockKind::Gnss),
    },
    Flag {
        names: &["--chrony"],
        arg: Arg::None,
        help: "The host clock is disciplined by chrony (recommended: GNSS + PPS); the\naccuracy is read from `chronyc -c tracking` [time.clock = \"chrony\"]",
        only: None,
        apply: |c, _| set_clock(c, ClockKind::Chrony),
    },
    Flag {
        names: &["--clock-accuracy-ms"],
        arg: Arg::Required("MS"),
        help: "Accuracy of the system clock for PoTi [time.accuracy_ms; default: unknown,\ncounted as 20 ms in the confidences]",
        only: None,
        apply: |c, v| {
            let ms: f64 = number(v, "--clock-accuracy-ms")?;
            c.time.accuracy_ms = Some(ms.max(0.0));
            Ok(())
        },
    },
    Flag {
        names: &["-h", "--help"],
        arg: Arg::None,
        help: "Print this help",
        only: None,
        apply: |_, _| Ok(()),
    },
];

fn set_clock(c: &mut Config, kind: ClockKind) -> Result<(), String> {
    c.time.clock = kind;
    Ok(())
}

fn find_flag(name: &str, cli: Cli) -> Option<&'static Flag> {
    FLAGS
        .iter()
        .find(|f| f.names.contains(&name) && f.only.is_none_or(|only| only == cli))
}

/// Parse the command line (without the program name): defaults, then the
/// `--config` file, then every other flag in order.
pub fn parse_args(args: &[String], cli: Cli) -> Result<Command, String> {
    // The file first, wherever --config is.
    let mut config = Config::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" {
            let path = args.get(i + 1).ok_or("--config needs a FILE")?;
            config = load_file(Path::new(path))?;
        }
        i += 1;
    }

    let mut print = false;
    // --chrony and --gnss-clock exclude each other on the command line; either
    // still overrides the clock of the file.
    let mut clock_flag: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let name = args[i].as_str();
        let flag = find_flag(name, cli).ok_or_else(|| format!("unknown argument: {name}"))?;
        match name {
            "-h" | "--help" => return Ok(Command::Help),
            "--print-config" => print = true,
            "--chrony" | "--gnss-clock" => match clock_flag {
                Some(other) if other != name => {
                    return Err("--gnss-clock and --chrony are exclusive".into())
                }
                _ => clock_flag = Some(name),
            },
            _ => {}
        }
        let v = match flag.arg {
            Arg::None => None,
            Arg::Required(placeholder) => {
                i += 1;
                Some(
                    args.get(i)
                        .map(String::as_str)
                        .ok_or_else(|| format!("{name} needs <{placeholder}>"))?,
                )
            }
            Arg::Optional(_) => match args.get(i + 1) {
                Some(next) if !next.starts_with('-') => {
                    i += 1;
                    Some(next.as_str())
                }
                _ => None,
            },
        };
        (flag.apply)(&mut config, v)?;
        i += 1;
    }
    config.validate(cli)?;
    Ok(if print {
        Command::PrintConfig(config)
    } else {
        Command::Run(config)
    })
}

/// Read and parse a configuration file.
pub fn load_file(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the configuration {}: {e}", path.display()))?;
    parse_toml(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Parse a configuration from TOML.
pub fn parse_toml(text: &str) -> Result<Config, String> {
    toml::from_str(text).map_err(|e| e.to_string())
}

/// The help text of `cli`, from [`FLAGS`].
pub fn help(cli: Cli, summary: &str, examples: &str) -> String {
    let name = cli.name();
    let mut out =
        format!("{name} — {summary}\n\nUSAGE:\n    {name} [--config FILE] [OPTIONS]\n\nOPTIONS:\n");
    for flag in FLAGS
        .iter()
        .filter(|f| f.only.is_none_or(|only| only == cli))
    {
        let mut head = flag.names.join(", ");
        match flag.arg {
            Arg::None => {}
            Arg::Required(p) => write!(head, " <{p}>").unwrap(),
            Arg::Optional(p) => write!(head, " [<{p}>]").unwrap(),
        }
        let mut lines = flag.help.lines();
        let first = lines.next().unwrap_or("");
        if head.len() <= 22 {
            writeln!(out, "    {head:<23}{first}").unwrap();
        } else {
            writeln!(out, "    {head}\n    {:<23}{first}", "").unwrap();
        }
        for line in lines {
            writeln!(out, "    {:<23}{line}", "").unwrap();
        }
    }
    write!(
        out,
        "\nEvery option is also a key of the configuration file (in brackets); see\nexamples/config/ and `{name} --print-config`.\n\nEXAMPLES:\n{examples}"
    )
    .unwrap();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn run(list: &[&str], cli: Cli) -> Result<Config, String> {
        match parse_args(&args(list), cli)? {
            Command::Run(c) | Command::PrintConfig(c) => Ok(c),
            Command::Help => Err("help".into()),
        }
    }

    /// Without configuration the station is what the CLIs ran before the file
    /// existed.
    #[test]
    fn defaults_are_the_former_behaviour() {
        let c = run(&[], Cli::ItsG5).unwrap();
        assert_eq!(c.interface(), "lo");
        assert_eq!(c.send.message, None);
        assert_eq!(c.security.mode, SecurityMode::None);
        assert_eq!(c.security.certs_dir, "certs");
        assert_eq!(c.security.at, 1);
        assert_eq!(
            c.security.pki.ea_url,
            "http://localhost:8080/ea/v1/enrolment"
        );
        assert_eq!(
            c.security.pki.aa_url,
            "http://localhost:8081/aa/v1/authorization"
        );
        assert_eq!(c.position.source, PositionSourceKind::Simulated);
        assert_eq!(c.position.gpsd, "127.0.0.1:2947");
        assert_eq!(
            (c.position.simulated.lat, c.position.simulated.lon),
            (41.552, 2.134)
        );
        assert_eq!(c.position.gpsd_scale, 1.0);
        assert_eq!(c.time.clock, ClockKind::System);
        assert_eq!(c.clock_accuracy(), ClockAccuracy::Unknown);
        assert_eq!(c.ldm.radius_m, 5_000.0);
        assert_eq!(c.geonet.beacon_retransmit_timer_ms, 0);
        assert_eq!(c.poti_config(), PotiConfig::default());
        assert_eq!(c.sps_config(), Cv2xSpsConfig::default());
        // Station type and size follow the message sent, as before.
        assert_eq!(c.station_kind(), StationKind::PassengerCar);
        assert_eq!(c.dimensions(), (4.5, 1.8));
        let vam = run(&["--send", "vam"], Cli::ItsG5).unwrap();
        assert_eq!(vam.station_kind(), StationKind::Cyclist);
        assert_eq!(vam.dimensions(), (1.8, 0.6));
        assert_eq!(vam.station_kind().code(), 2);
        assert_eq!(StationKind::PassengerCar.code(), 5);
    }

    const FILE: &str = r#"
        [station]
        type = "bus"
        station_id = 4242
        mac = "02:11:22:33:44:55"

        [link]
        interface = "eth1"

        [send]
        message = "cam"

        [security]
        mode = "pki"
        certs_dir = "/etc/v2x/certs"

        [security.pki]
        ea_url = "http://ea.example/ea"
        its_id = "0102030405060708"

        [position]
        source = "gpsd"
        gpsd = "10.0.0.1:2947"
        antenna = [1.0, 0.0, 3.2]

        [time]
        clock = "chrony"

        [traffic_class]
        cam = 3

        [poti]
        max_age_ms = 500
        max_time_diff_ms = 10
    "#;

    #[test]
    fn file_values_override_the_defaults() {
        let c = parse_toml(FILE).unwrap();
        c.validate(Cli::ItsG5).unwrap();
        assert_eq!(c.station_kind(), StationKind::Bus);
        assert_eq!(c.dimensions(), (12.0, 2.55));
        assert_eq!(c.mac(), Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert_eq!(c.interface(), "eth1");
        assert_eq!(c.security.mode, SecurityMode::Pki);
        assert_eq!(c.security.pki.aa_url, PkiSection::default().aa_url);
        assert_eq!(c.its_id(), Some(vec![1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(c.position.antenna, Some([1.0, 0.0, 3.2]));
        assert_eq!(c.poti_config().max_age, Duration::from_millis(500));
        assert_eq!(
            c.poti_config().max_time_diff.limit(),
            Duration::from_millis(10)
        );
        assert_eq!(c.sps_config().cam_traffic_class_id, 3);
    }

    #[test]
    fn flags_override_the_file() {
        let dir = std::env::temp_dir().join(format!("v2x_cli_config_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("station.toml");
        std::fs::write(&path, FILE).unwrap();
        let path = path.to_str().unwrap();
        // --config after a flag still comes first.
        let c = run(&["-i", "wlan0", "--config", path, "--at", "3"], Cli::ItsG5).unwrap();
        assert_eq!(c.interface(), "wlan0");
        assert_eq!(c.security.at, 3);
        assert_eq!(c.send.message, Some(Message::Cam));
        assert_eq!(c.security.pki.ea_url, "http://ea.example/ea");
        // The file's station type stays: a bus does not send VAMs.
        let err = run(&["--config", path, "--send", "vam"], Cli::ItsG5).unwrap_err();
        assert!(err.contains("VRU"), "{err}");
        // A clock flag overrides the file's clock.
        let c = run(&["--config", path, "--gnss-clock"], Cli::ItsG5).unwrap();
        assert_eq!(c.time.clock, ClockKind::Gnss);
        // --security does not downgrade the file's PKI mode.
        let c = run(&["--config", path, "--security"], Cli::ItsG5).unwrap();
        assert_eq!(c.security.mode, SecurityMode::Pki);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_keys_are_errors() {
        assert!(parse_toml("[station]\ntipe = \"bus\"\n")
            .unwrap_err()
            .contains("tipe"));
        assert!(parse_toml("[stations]\n").is_err());
        assert!(parse_toml("[station]\ntype = \"spaceship\"\n").is_err());
        assert!(run(&["--frobnicate"], Cli::ItsG5).is_err());
    }

    #[test]
    fn invalid_combinations_are_errors() {
        let err = |list: &[&str], cli| run(list, cli).unwrap_err();
        assert!(err(&["--gnss-clock"], Cli::ItsG5).contains("gpsd"));
        assert!(err(&["--gpsd", "--chrony", "--gnss-clock"], Cli::ItsG5).contains("exclusive"));
        assert!(err(&["--chrony", "--clock-accuracy-ms", "5"], Cli::ItsG5).contains("system"));
        assert!(err(&["--at", "0"], Cli::ItsG5).contains("positive"));
        assert!(err(&["--its-id", "xyz"], Cli::ItsG5).contains("hexadecimal"));
        assert!(err(&["--antenna", "1,2"], Cli::ItsG5).contains("X,Y,Z"));
        assert!(err(&["-i", "eth0"], Cli::Cv2x).contains("unknown"));
        let c = parse_toml("[link]\ninterface = \"eth0\"\n").unwrap();
        assert!(c.validate(Cli::Cv2x).is_err());
        let c = parse_toml("[cv2x]\nsps_reserved_bytes = 600\n").unwrap();
        assert!(c.validate(Cli::ItsG5).is_err());
        assert!(c.validate(Cli::Cv2x).is_ok());
        let c = parse_toml("[position]\nsource = \"static\"\n").unwrap();
        assert!(c
            .validate(Cli::ItsG5)
            .unwrap_err()
            .contains("[position.static]"));
        let c = parse_toml("[poti]\nmax_time_diff_ms = 25\n").unwrap();
        assert!(c.validate(Cli::ItsG5).unwrap_err().contains("20"));
        let c = parse_toml("[traffic_class]\ncam = 64\n").unwrap();
        assert!(c.validate(Cli::ItsG5).is_err());
        let c = parse_toml("[station]\ntype = \"road_side_unit\"\n[send]\nmessage = \"cam\"\n")
            .unwrap();
        assert!(c.validate(Cli::ItsG5).unwrap_err().contains("RSU"));
        let c = parse_toml("[station]\nmac = \"01:00:00:00:00:00\"\n").unwrap();
        assert!(c.validate(Cli::ItsG5).unwrap_err().contains("multicast"));
    }

    #[test]
    fn static_source_from_flag() {
        let c = run(&["--static", "41.39,2.11,85"], Cli::ItsG5).unwrap();
        assert_eq!(c.position.source, PositionSourceKind::Static);
        let s = c.position.fixed.as_ref().unwrap();
        assert_eq!((s.lat, s.lon, s.alt_m), (41.39, 2.11, Some(85.0)));
        assert_eq!(c.initial_position(), (41.39, 2.11));
    }

    /// `--print-config` output reads back as the same configuration.
    #[test]
    fn printed_configuration_round_trips() {
        for list in [
            &[][..],
            &[
                "--send", "vam", "--pki", "--its-id", "00ff", "--static", "1,2",
            ],
        ] {
            let c = run(list, Cli::ItsG5).unwrap();
            assert_eq!(parse_toml(&c.to_toml()).unwrap(), c);
        }
        let c = parse_toml(FILE).unwrap();
        assert_eq!(parse_toml(&c.to_toml()).unwrap(), c);
    }

    /// The reference file lists the defaults.
    #[test]
    fn all_options_file_is_the_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/config/all_options.toml");
        assert_eq!(load_file(&path).unwrap(), Config::default());
    }

    /// The example files parse and are valid for the binaries they target.
    #[test]
    fn example_files_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/config");
        let mut seen = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let c = load_file(&path).unwrap();
            let name = path.file_name().unwrap().to_str().unwrap();
            let cli = if name.starts_with("cv2x_") {
                Cli::Cv2x
            } else {
                Cli::ItsG5
            };
            c.validate(cli).unwrap_or_else(|e| panic!("{name}: {e}"));
            seen += 1;
        }
        assert!(seen >= 4, "example configurations in {}", dir.display());
    }

    /// Every flag but the meta ones is documented with its configuration key.
    #[test]
    fn help_lists_every_flag_with_its_key() {
        let text = help(Cli::ItsG5, "test", "");
        for flag in FLAGS {
            for name in flag.names {
                assert!(text.contains(name), "{name}");
            }
        }
        assert!(!help(Cli::Cv2x, "test", "").contains("--iface"));
    }
}

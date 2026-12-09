// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! The station of the example CLIs above the link layer: identity, MIB,
//! PoTi (ETSI EN 302 890-2), GeoNetworking and BTP routers, optional security
//! middleware, the CA, DEN and VRU basic services, the LDM and the source that
//! feeds PoTi. Each CLI only adds its link layer.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustflexstack::btp::router::{BTPRouterHandle, Router as BTPRouter};
use rustflexstack::facilities::ca_basic_service::cam_coder::Cam;
use rustflexstack::facilities::ca_basic_service::{
    CooperativeAwarenessBasicService, VehicleData as CamVehicleData,
};
use rustflexstack::facilities::decentralized_environmental_notification_service::denm_coder::Denm;
use rustflexstack::facilities::decentralized_environmental_notification_service::{
    DecentralizedEnvironmentalNotificationService, DenConfig, VehicleData as DenmVehicleData,
};
use rustflexstack::facilities::local_dynamic_map::{
    ldm_constants::ITS_AID_CAM,
    ldm_types::{RegisterDataConsumerReq, RegisterDataProviderReq},
    LdmFacility,
};
use rustflexstack::facilities::poti::{
    gpsd, install_gnss_clock, ChronyClock, ConfidenceLevel, GnssClock, GnssClockConfig,
    HorizontalUncertainty, KinematicState, PositionMeasurement, Poti, StaticSource, StationClock,
    StationGeometry, SystemClock, TpvSource,
};
use rustflexstack::facilities::vru_awareness_service::vam_coder::Vam;
use rustflexstack::facilities::vru_awareness_service::{DeviceData, VruAwarenessService};
use rustflexstack::geonet::gn_address::{GNAddress, M, MID};
use rustflexstack::geonet::mib::{GnIfType, Mib};
use rustflexstack::geonet::router::{Router as GNRouter, RouterHandle};
use rustflexstack::geonet::service_access_point::{GNDataIndication, GNDataRequest, TrafficClass};

use super::config::{Cli, ClockKind, Config, Message, PositionSourceKind, SecurityMode};
use super::security::{sign_service, spawn_sign_middleware, spawn_verify_middleware};

/// The channels the link layer attaches to.
pub struct LinkEnds {
    /// Received GN-PDUs, towards GeoNetworking (through verification when secured).
    pub to_gn: mpsc::Sender<Vec<u8>>,
    /// GN-PDUs to transmit (signed when secured).
    pub from_gn: mpsc::Receiver<Vec<u8>>,
}

/// A station built from a configuration, its link layer still to attach.
pub struct Station {
    pub mac: [u8; 6],
    #[allow(dead_code)] // v2x_cli only
    pub mib: Mib,
    pub gn_handle: RouterHandle,
    pub btp_handle: BTPRouterHandle,
    gn_to_btp_rx: mpsc::Receiver<GNDataIndication>,
    btp_to_gn_rx: mpsc::Receiver<GNDataRequest>,
    poti: Poti,
    gnss_clock: Option<Arc<GnssClock>>,
    gn_poti_rx: mpsc::Receiver<KinematicState>,
    ldm_poti_rx: mpsc::Receiver<KinematicState>,
    den_poti_rx: mpsc::Receiver<KinematicState>,
    cam_poti_rx: mpsc::Receiver<KinematicState>,
    vam_poti_rx: mpsc::Receiver<KinematicState>,
}

/// Print what the station will run.
pub fn print_banner(cfg: &Config, cli: Cli) {
    match cli {
        Cli::ItsG5 => {
            println!("=== V2X CLI (raw Ethernet link layer) ===");
            println!("Interface:  {}", cfg.interface());
        }
        Cli::Cv2x => println!("=== V2X CLI (C-V2X link layer) ==="),
    }
    let send = match cfg.send.message {
        Some(Message::Cam) => "cam",
        Some(Message::Vam) => "vam",
        None => "receive-only",
    };
    println!("Send mode:  {send}");
    println!("Station:    {:?}", cfg.station_kind());
    let sec = &cfg.security;
    match sec.mode {
        SecurityMode::None => println!("Security:   disabled"),
        SecurityMode::Static => {
            println!("Security:   enabled");
            println!("  Mode:     Static certificates");
            println!("  AT index: {}", sec.at);
        }
        SecurityMode::Pki => {
            println!("Security:   enabled");
            println!("  Mode:     PKI (ETSI TS 102 941 S3/S2)");
            println!("  EA URL:   {}", sec.pki.ea_url);
            println!("  AA URL:   {}", sec.pki.aa_url);
            if sec.pki.reprovision {
                println!("  Reprovision: true");
            }
        }
    }
    if sec.mode != SecurityMode::None {
        println!("  Certs:    {}/", sec.certs_dir);
    }
    let p = &cfg.position;
    match p.source {
        PositionSourceKind::Gpsd => println!("Position:   PoTi fed by gpsd ({})", p.gpsd),
        PositionSourceKind::Simulated => println!(
            "Position:   PoTi fed by a simulated track from ({:.6}, {:.6})",
            p.simulated.lat, p.simulated.lon
        ),
        PositionSourceKind::Static => {
            let (lat, lon) = cfg.initial_position();
            println!("Position:   PoTi fed by a fixed position ({lat:.6}, {lon:.6})");
        }
    }
    println!("Services:   CAM (rx) + DENM (rx) + VAM (rx)");
    println!();
}

/// The MAC address: configured, else random, locally administered, ending
/// in `last_octet` (one value per link layer).
fn mac_address(cfg: &Config, last_octet: u8) -> [u8; 6] {
    if let Some(mac) = cfg.mac() {
        return mac;
    }
    use std::time::{SystemTime, UNIX_EPOCH};
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos()
        ^ (cfg.security.at as u32).wrapping_mul(0x1234_5678);
    [
        0x02u8,
        (seed >> 24) as u8,
        (seed >> 16) as u8,
        (seed >> 8) as u8,
        seed as u8,
        last_octet,
    ]
}

/// The GeoNetworking MIB: the defaults with `[geonet]` applied.
fn mib(cfg: &Config, mac: [u8; 6], if_type: Option<GnIfType>) -> Mib {
    let g = &cfg.geonet;
    let mut mib = Mib::new();
    mib.itsGnLocalGnAddr = GNAddress::new(M::GnMulticast, cfg.station_kind().gn(), MID::new(mac));
    if let Some(if_type) = if_type {
        mib.itsGnIfType = if_type;
    }
    mib.itsGnBeaconServiceRetransmitTimer = g.beacon_retransmit_timer_ms;
    if let Some(v) = g.pai_interval_m {
        mib.itsGnPaiInterval = v;
    }
    if let Some(v) = g.default_hop_limit {
        mib.itsGnDefaultHopLimit = v;
    }
    if let Some(v) = g.default_packet_lifetime_s {
        mib.itsGnDefaultPacketLifetime = v;
    }
    if let Some(v) = g.max_geo_area_size_km2 {
        mib.itsGnMaxGeoAreaSize = v;
    }
    if let Some(v) = g.min_packet_repetition_interval_ms {
        mib.itsGnMinPacketRepetitionInterval = v;
    }
    mib
}

impl Station {
    /// Build the station: `mac_last_octet` ends a random MAC address and
    /// `if_type` sets itsGnIfType (absent: the MIB default).
    pub fn build(
        cfg: &Config,
        mac_last_octet: u8,
        if_type: Option<GnIfType>,
    ) -> (Station, LinkEnds) {
        // One station clock (EN 302 890-2 5.4.6, 6.3.4): the GNSS-disciplined
        // clock becomes the stack's time source before anything (security,
        // timers) reads it.
        let gnss_clock = (cfg.time.clock == ClockKind::Gnss)
            .then(|| install_gnss_clock(GnssClockConfig::default()));

        let mac = mac_address(cfg, mac_last_octet);
        println!(
            "MAC: {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        let mib = mib(cfg, mac, if_type);

        // ── PoTi: position and time (ETSI EN 302 890-2) ─────────────────
        // One entity per station; every service takes its states (5.5): the
        // reference point 0 position with 95 % confidences, timestamped with
        // the instant it was measured (the GNSS fix epoch with gpsd).
        let (length_m, width_m) = cfg.dimensions();
        let mut geometry = StationGeometry::new(
            cfg.station_kind().poti(),
            length_m,
            width_m,
            (0.0, 0.0, 0.0),
        );
        geometry.antenna = match cfg.position.antenna {
            Some([x, y, z]) => (x, y, z),
            None => {
                let (rx, ry) = geometry.reference_in_box();
                (rx, ry, 0.0)
            }
        };
        // The GNSS clock, or the host clock (which the stack's time source
        // reads) with its accuracy from chrony or as given.
        let station_clock: Arc<dyn StationClock> = match (&gnss_clock, cfg.time.clock) {
            (Some(clock), _) => clock.clone(),
            (None, ClockKind::Chrony) => Arc::new(ChronyClock::new()),
            (None, _) => Arc::new(SystemClock::new(cfg.clock_accuracy())),
        };
        let mut poti = Poti::new(geometry, station_clock, cfg.poti_config()).unwrap_or_else(|e| {
            eprintln!("invalid station geometry (station size, position.antenna): {e:?}");
            std::process::exit(1);
        });
        let gn_poti_rx = poti.subscribe();
        let ldm_poti_rx = poti.subscribe();
        let den_poti_rx = poti.subscribe();
        // A receiver whose sender is dropped: the TX side of that service ends.
        let unused = || mpsc::channel::<KinematicState>().1;
        let cam_poti_rx = if cfg.send.message == Some(Message::Cam) {
            poti.subscribe()
        } else {
            unused()
        };
        let vam_poti_rx = if cfg.send.message == Some(Message::Vam) {
            poti.subscribe()
        } else {
            unused()
        };

        // ── GN + BTP routers ─────────────────────────────────────────────
        let (gn_handle, gn_to_ll_rx, gn_to_btp_rx) = GNRouter::spawn(mib, None, None, None);
        let (btp_handle, btp_to_gn_rx) = BTPRouter::spawn(mib);

        // ── Optional security middleware between GN and the link layer ──
        let (ll_to_gn_tx, ll_to_gn_rx) = mpsc::channel::<Vec<u8>>();
        let from_gn = match sign_service(cfg) {
            Some(service) => {
                let service = Arc::new(Mutex::new(service));
                let its_aid: u64 = match cfg.send.message {
                    Some(Message::Vam) => 638,
                    _ => 36,
                };
                // TX: GN → sign → link layer
                let (secured_ll_tx, secured_ll_rx) = mpsc::channel::<Vec<u8>>();
                spawn_sign_middleware(gn_to_ll_rx, secured_ll_tx, Arc::clone(&service), its_aid);
                // RX: link layer → verify → GN
                spawn_verify_middleware(ll_to_gn_rx, gn_handle.clone(), service);
                secured_ll_rx
            }
            None => {
                // RX: link layer → GN (direct)
                let gn = gn_handle.clone();
                thread::spawn(move || {
                    while let Ok(pkt) = ll_to_gn_rx.recv() {
                        gn.send_incoming_packet(pkt);
                    }
                });
                gn_to_ll_rx
            }
        };

        let station = Station {
            mac,
            mib,
            gn_handle,
            btp_handle,
            gn_to_btp_rx,
            btp_to_gn_rx,
            poti,
            gnss_clock,
            gn_poti_rx,
            ldm_poti_rx,
            den_poti_rx,
            cam_poti_rx,
            vam_poti_rx,
        };
        let ends = LinkEnds {
            to_gn: ll_to_gn_tx,
            from_gn,
        };
        (station, ends)
    }

    /// Start the services and feed PoTi until `running` turns false (never,
    /// for a station stopped by its signal).
    pub fn run(self, cfg: &Config, running: &AtomicBool) {
        let Station {
            mac,
            gn_handle,
            btp_handle,
            gn_to_btp_rx,
            btp_to_gn_rx,
            poti,
            gnss_clock,
            gn_poti_rx,
            ldm_poti_rx,
            den_poti_rx,
            cam_poti_rx,
            vam_poti_rx,
            ..
        } = self;

        // ── GN ↔ BTP bridging ────────────────────────────────────────────
        let btp_h1 = btp_handle.clone();
        thread::spawn(move || {
            while let Ok(ind) = gn_to_btp_rx.recv() {
                btp_h1.send_gn_data_indication(ind);
            }
        });
        let gn_h2 = gn_handle.clone();
        thread::spawn(move || {
            while let Ok(req) = btp_to_gn_rx.recv() {
                gn_h2.send_gn_data_request(req);
            }
        });

        // ── PoTi → GN position vector (NF-SAP) and generationLocation (SF-SAP)
        let gn_h3 = gn_handle.clone();
        thread::spawn(move || {
            while let Ok(state) = gn_poti_rx.recv() {
                gn_h3.update_from_poti(&state);
            }
        });

        // ── Local Dynamic Map (for CAMs) ─────────────────────────────────
        let (lat, lon) = cfg.initial_position();
        let ldm = LdmFacility::new((lat * 1e7) as i32, (lon * 1e7) as i32, cfg.ldm.radius_m);
        ldm.if_ldm_3
            .register_data_provider(RegisterDataProviderReq {
                application_id: ITS_AID_CAM,
            });
        ldm.if_ldm_4
            .register_data_consumer(RegisterDataConsumerReq {
                application_id: ITS_AID_CAM,
            });
        // PoTi → LDM area centre
        let ldm_area = ldm.clone();
        thread::spawn(move || {
            while let Ok(state) = ldm_poti_rx.recv() {
                ldm_area.update_area_from_poti(&state);
            }
        });

        // ── Facilities services ──────────────────────────────────────────
        let station_id = cfg
            .station
            .station_id
            .unwrap_or_else(|| u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]));
        let station_type = cfg.station_kind().code();
        let tc = &cfg.traffic_class;

        // CAM service — always active for RX; TX (from PoTi states) if sending CAMs
        let (length_m, width_m) = cfg.dimensions();
        let mut cam_vehicle_data = CamVehicleData {
            station_id,
            station_type,
            // 0.1 m units; the largest values are "unavailable".
            vehicle_length_value: ((length_m * 10.0).round() as u16).clamp(1, 1022),
            vehicle_width: ((width_m * 10.0).round() as u8).clamp(1, 61),
            ..CamVehicleData::default()
        };
        if let Some(lights) = cfg.cam.exterior_lights {
            cam_vehicle_data.exterior_lights = vec![lights];
        }
        let (ca_svc, cam_rx) = CooperativeAwarenessBasicService::new(
            btp_handle.clone(),
            cam_vehicle_data,
            Some(ldm.clone()),
        );
        if let Some(tc_id) = tc.cam {
            ca_svc.set_traffic_class(TrafficClass::with_tc_id(tc_id));
        }
        ca_svc.start_with_poti(cam_poti_rx);

        // DENM service — always active for RX
        let denm_vehicle_data = DenmVehicleData {
            station_id,
            station_type,
        };
        let den_config = DenConfig {
            kaf_enabled: cfg.den.keep_alive_forwarding.unwrap_or(false),
            traffic_class: tc.denm.map(TrafficClass::with_tc_id).unwrap_or_default(),
            ..DenConfig::default()
        };
        let (den_svc, denm_rx) = DecentralizedEnvironmentalNotificationService::with_config(
            btp_handle.clone(),
            denm_vehicle_data,
            den_config,
        );
        // PoTi → DEN keep-alive forwarding ego position and trajectory (DENM traces)
        let den_svc = Arc::new(den_svc);
        let den_position = Arc::clone(&den_svc);
        thread::spawn(move || {
            while let Ok(state) = den_poti_rx.recv() {
                den_position.set_ego_position_from_poti(&state);
            }
        });

        // VAM service — always active for RX; TX (from PoTi states) if sending VAMs
        let device_data = DeviceData {
            station_id,
            station_type,
        };
        let (mut vru_svc, vam_rx) = VruAwarenessService::new(btp_handle.clone(), device_data);
        if let Some(tc_id) = tc.vam {
            vru_svc.set_traffic_class(TrafficClass::with_tc_id(tc_id));
        }
        vru_svc.start_with_poti(vam_poti_rx);

        spawn_printers(cam_rx, denm_rx, vam_rx);

        // ── Feed PoTi ────────────────────────────────────────────────────
        thread::sleep(Duration::from_millis(100));
        feed_poti(cfg, poti, gnss_clock, running);
    }
}

fn spawn_printers(
    cam_rx: mpsc::Receiver<Cam>,
    denm_rx: mpsc::Receiver<Denm>,
    vam_rx: mpsc::Receiver<Vam>,
) {
    thread::spawn(move || {
        while let Ok(cam) = cam_rx.recv() {
            let pos = &cam.cam.cam_parameters.basic_container.reference_position;
            let lf_tag = if cam.cam.cam_parameters.low_frequency_container.is_some() {
                " [LF]"
            } else {
                ""
            };
            println!(
                "[CAM RX]  station={:>10}  lat={:.5}  lon={:.5}{}",
                cam.header.station_id.0,
                pos.latitude.0 as f64 / 1e7,
                pos.longitude.0 as f64 / 1e7,
                lf_tag
            );
        }
    });
    thread::spawn(move || {
        while let Ok(denm) = denm_rx.recv() {
            let lat = denm.denm.management.event_position.latitude.0 as f64 / 1e7;
            let lon = denm.denm.management.event_position.longitude.0 as f64 / 1e7;
            let seq = denm.denm.management.action_id.sequence_number.0;
            println!(
                "[DENM RX] station={:>10}  seq={:>5}  lat={:.5}  lon={:.5}",
                denm.header.station_id.0, seq, lat, lon,
            );
        }
    });
    thread::spawn(move || {
        while let Ok(vam) = vam_rx.recv() {
            let pos = &vam.vam.vam_parameters.basic_container.reference_position;
            println!(
                "[VAM RX]  station={:>10}  lat={:.5}  lon={:.5}",
                vam.header.0.station_id.0,
                pos.latitude.0 as f64 / 1e7,
                pos.longitude.0 as f64 / 1e7,
            );
        }
    });
}

/// Feed PoTi from the configured source until `running` turns false.
fn feed_poti(
    cfg: &Config,
    mut poti: Poti,
    gnss_clock: Option<Arc<GnssClock>>,
    running: &AtomicBool,
) {
    let p = &cfg.position;
    match p.source {
        PositionSourceKind::Gpsd => {
            println!("PoTi fed by gpsd — Ctrl+C to stop\n");
            // gpsd in the background (it never returns); the caller's thread
            // waits for the stop request.
            let source = TpvSource::new(ConfidenceLevel::Percent95PerAxis, p.gpsd_scale);
            let addr = p.gpsd.clone();
            thread::spawn(move || gpsd::run(&addr, &mut poti, &source, gnss_clock.as_deref()));
            while running.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
            }
        }
        PositionSourceKind::Static => {
            let s = p.fixed.as_ref().expect("validated");
            println!("PoTi fed by a fixed position @ 10 Hz — Ctrl+C to stop\n");
            let mut source = StaticSource::new(s.lat, s.lon, s.alt_m);
            if let (Some(h), Some(v)) = (s.horizontal_uncertainty_m, s.vertical_uncertainty_m) {
                source = source.with_uncertainty(h, v);
            }
            while running.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(100));
                // The station clock stamps each measurement.
                poti.update(source.measure(None));
            }
        }
        PositionSourceKind::Simulated => {
            println!("PoTi fed by a simulated track @ 10 Hz — Ctrl+C to stop\n");
            let mut sim_lat = p.simulated.lat;
            let mut sim_lon = p.simulated.lon;
            let mut sim_heading = 0.0f64;
            let sim_speed = 10.0f64; // ~36 km/h
            let dt = 0.1f64; // 100 ms (10 Hz)
            let turn_deg = 5.0f64; // per step, to the right: > 4° (EN 302 637-2 condition 1)

            while running.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(100));
                sim_heading = (sim_heading + turn_deg) % 360.0;
                let h = sim_heading.to_radians();
                (sim_lat, sim_lon) = rustflexstack::facilities::poti::geodesy::offset_position(
                    sim_lat,
                    sim_lon,
                    sim_speed * dt * h.sin(),
                    sim_speed * dt * h.cos(),
                );
                // Exact simulated positions: zero uncertainty; the station clock
                // stamps them (no acquisition time).
                let mut m = PositionMeasurement::at(None, sim_lat, sim_lon);
                m.altitude_hae_m = Some(120.0);
                m.speed_mps = Some(sim_speed);
                m.heading_deg = Some(sim_heading);
                m.vertical_speed_mps = Some(0.0);
                m.horizontal_uncertainty = Some(HorizontalUncertainty::Axes {
                    east_m: 0.0,
                    north_m: 0.0,
                });
                m.vertical_uncertainty_m = Some(0.0);
                m.speed_uncertainty_mps = Some(0.0);
                m.heading_uncertainty_deg = Some(0.0);
                // Turning right: yaw rate negative (positive is to the left).
                m.motion.dynamics.yaw_rate_dps = Some(-turn_deg / dt);
                m.motion.confidence.yaw_rate_dps = Some(0.0);
                m.level = ConfidenceLevel::Percent95;
                poti.update(m);
            }
        }
    }
}

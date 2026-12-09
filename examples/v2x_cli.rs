// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! V2X CLI — comprehensive V2X node example (raw Ethernet link layer)
//!
//! Instantiates a full V2X stack with all available facilities services
//! (CAM, VAM, DENM) and provides command-line options to configure:
//!
//! - **Sending**: transmit CAMs or VAMs (or run receive-only)
//! - **Security**: enable ETSI TS 103 097 packet signing and verification
//! - **Position and time**: a PoTi entity (ETSI EN 302 890-2) fed by gpsd TPV
//!   reports or by a simulated track; CAM, VAM, GeoNetworking (and the security
//!   header's generationLocation), DEN keep-alive and the LDM take its states
//! - **Link layer**: raw Ethernet (see `v2x_cli_cv2x` for C-V2X variant)
//!
//! All three facilities services are always instantiated for reception:
//! - CAM on BTP port 2001 (with LDM storage)
//! - DENM on BTP port 2002
//! - VAM on BTP port 2018
//!
//! # Running
//! ```text
//! # Receive all message types on loopback:
//! sudo cargo run --example v2x_cli
//!
//! # Send CAMs on eth0 with security:
//! sudo cargo run --example v2x_cli -- -i eth0 --send cam --security --at 1
//!
//! # Send VAMs using real GPS:
//! sudo cargo run --example v2x_cli -- -i wlan0 --send vam --gpsd 127.0.0.1:2947
//! ```
//!
//! # Help
//! ```text
//! cargo run --example v2x_cli -- --help
//! ```

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustflexstack::btp::router::Router as BTPRouter;
use rustflexstack::facilities::ca_basic_service::{
    CooperativeAwarenessBasicService, VehicleData as CamVehicleData,
};
use rustflexstack::facilities::decentralized_environmental_notification_service::{
    DecentralizedEnvironmentalNotificationService, VehicleData as DenmVehicleData,
};
use rustflexstack::facilities::local_dynamic_map::{
    ldm_constants::ITS_AID_CAM,
    ldm_types::{RegisterDataConsumerReq, RegisterDataProviderReq},
    LdmFacility,
};
use rustflexstack::facilities::poti::{
    gpsd, install_gnss_clock, ChronyClock, ClockAccuracy, ConfidenceLevel, GnssClockConfig,
    HorizontalUncertainty, KinematicState, PositionMeasurement, Poti, PotiConfig, StationClock,
    StationGeometry, StationType, SystemClock, TpvSource,
};
use rustflexstack::facilities::vru_awareness_service::{DeviceData, VruAwarenessService};
use rustflexstack::geonet::basic_header::{BasicHeader, BasicNH};
use rustflexstack::geonet::gn_address::{GNAddress, M, MID, ST};
use rustflexstack::geonet::mib::{GnIfType, Mib};
use rustflexstack::geonet::router::Router as GNRouter;
use rustflexstack::geonet::service_access_point::SecurityIndication;
use rustflexstack::link_layer::raw_link_layer::RawLinkLayer;

use rustflexstack::security::certificate::{
    decode_ieee1609_dot2_data, Certificate, OwnCertificate,
};
use rustflexstack::security::certificate_library::CertificateLibrary;
use rustflexstack::security::ecdsa_backend::EcdsaBackend;
use rustflexstack::security::ieee1609_dot2::{Ieee1609Dot2Content, SignerIdentifier};
use rustflexstack::security::pki_client::{load_or_create_canonical_key, PkiClient};
use rustflexstack::security::security_asn::ieee1609_dot2_base_types::{
    Psid, PsidSsp, SequenceOfPsidSsp,
};
use rustflexstack::security::sign_service::SignService;
use rustflexstack::security::sn_sap::{ReportVerify, SNSignRequest, SNVerifyRequest};
use rustflexstack::security::verify_service::{verify_message, VerifyEvent};

/// Application permissions requested in the AT: CAM (36), DENM (37), VAM (638) and
/// GN-MGMT (141, which signs the secured Beacons; SSP absent, ETSI TS 103 836-4-1
/// V2.2.1 table 22).
fn at_permissions() -> SequenceOfPsidSsp {
    SequenceOfPsidSsp(
        [36u64, 37, 638, 141]
            .iter()
            .map(|&p| PsidSsp::new(Psid(rasn::prelude::Integer::from(p as i128)), None))
            .collect(),
    )
}
fn print_help() {
    eprintln!(
        r#"v2x_cli — comprehensive V2X node (raw Ethernet link layer)

USAGE:
    v2x_cli [OPTIONS]

OPTIONS:
    -i, --iface <NAME>     Network interface [default: lo]
    --send <cam|vam>       Transmit CAMs or VAMs [default: receive-only]
    --security             Enable ETSI TS 103 097 signing/verification
    --pki                  Obtain certificates dynamically from ETSI TS 102 941 PKI (implies --security)
    --ea-url <URL>         EA access point, the requests are POSTed to it as given
                           (ETSI TS 102 941 V2.2.1 Annex C)
                           [default: http://localhost:8080/ea/v1/enrolment (pythonpki)]
    --aa-url <URL>         AA access point
                           [default: http://localhost:8081/aa/v1/authorization (pythonpki)]
    --rca-cert <PATH>      Root CA certificate file [default: <certs-dir>/root_ca.cert or rca.coer]
    --ea-cert <PATH>       EA certificate file [default: <certs-dir>/ea.cert or ea.coer]
    --aa-cert <PATH>       AA certificate file [default: <certs-dir>/aa.cert or aa.coer]
    --reprovision          Force reprovisioning from PKI even if cached AT exists
    --at <N>               Authorization Ticket at<N>.cert/.key (static mode) [default: 1]
    --certs-dir <PATH>     Certificate directory [default: certs/]
    --canonical-key <PATH> Canonical private key (PKCS#8 PEM), created when absent; the run
                           then stops (exit 2) and prints the command registering its public
                           key with the EA (ETSI TS 102 941 clause 6.1.2)
                           [default: <certs-dir>/canonical_key.pem]
    --its-id <HEX>         Canonical identifier [default: generated from the canonical public key]
    --gpsd <ADDR>          Use real GPS from gpsd [e.g. 127.0.0.1:2947]
    --lat <DEG>            Start of the simulated track (no gpsd), latitude [default: 41.552]
    --lon <DEG>            Start of the simulated track (no gpsd), longitude [default: 2.134]
    --antenna <X,Y,Z>      GNSS antenna in the vehicle bounding box (m, x forward from the
                           front, y left, z up from the ground) [default: at the reference
                           point, i.e. no lever arm]
    --gpsd-scale <K>       gpsd error estimates × K are 95 % per-axis values (calibrated with the
                           gpsd_error_calibration example) [default: 1, gpsd's guess]
    --gnss-clock           The station clock is disciplined by gpsd itself (PPS reports, else fix
                           times) and is the stack's one clock; for hosts without chrony
                           [requires --gpsd]
    --chrony               The host clock is disciplined by chrony (recommended: GNSS + PPS);
                           the station clock accuracy is read from `chronyc -c tracking`
    --clock-accuracy-ms <MS>
                           Station clock accuracy for PoTi, when known otherwise
                           [default: unknown, counted as 20 ms in the confidences]
    -h, --help             Print this help

EXAMPLES:
    # Receive-only on loopback:
    sudo v2x_cli

    # Send CAMs with static security on eth0:
    sudo v2x_cli -i eth0 --send cam --security --at 1

    # Send CAMs with PKI certificates on eth0 (the first run creates the canonical key
    # and prints the registration command for the EA; register it, then run again):
    sudo v2x_cli -i eth0 --send cam --pki --ea-url http://localhost:8080/ea/v1/enrolment \
        --aa-url http://localhost:8081/aa/v1/authorization

    # Send VAMs using real GPS:
    sudo v2x_cli -i wlan0 --send vam --gpsd 127.0.0.1:2947
"#
    );
}

/// Build the security stack: load certificates from `certs_dir`, create
/// ECDSA backend, certificate library, and sign service.
fn build_security_stack(at_index: usize, certs_dir: &str) -> SignService {
    let cert_dir = Path::new(certs_dir);

    let root_bytes = fs::read(cert_dir.join("root_ca.cert"))
        .expect("root_ca.cert not found — run generate_certificate_chain first");
    let aa_bytes = fs::read(cert_dir.join("aa.cert"))
        .expect("aa.cert not found — run generate_certificate_chain first");

    let root_ca = Certificate::from_bytes(&root_bytes, None);
    let aa = Certificate::from_bytes(&aa_bytes, Some(root_ca.clone()));

    // Own AT: at<at_index>.cert / .key. Every other at<k>.cert in the
    // directory is a known peer AT (generate_certificate_chain --ats N).
    let load_at = |k: usize| {
        let bytes = fs::read(cert_dir.join(format!("at{k}.cert"))).unwrap_or_else(|_| {
            panic!("at{k}.cert not found — run generate_certificate_chain (--ats / --extend)")
        });
        Certificate::from_bytes(&bytes, Some(aa.clone()))
    };
    let own_cert = load_at(at_index);
    let peer_certs: Vec<Certificate> = at_indices(cert_dir)
        .into_iter()
        .filter(|k| *k != at_index)
        .map(load_at)
        .collect();

    let own_key_file = format!("at{at_index}.key");
    let key_bytes = fs::read(cert_dir.join(&own_key_file))
        .unwrap_or_else(|_| panic!("{} not found", own_key_file));

    let mut backend = EcdsaBackend::new();
    let key_id = backend.import_signing_key(&key_bytes);

    let mut at_certs = vec![own_cert.clone()];
    at_certs.extend(peer_certs);
    let cert_library = CertificateLibrary::new(&backend, vec![root_ca], vec![aa], at_certs);

    let mut sign_service = SignService::new(backend, cert_library);
    let own = OwnCertificate::new(own_cert, key_id);
    sign_service.add_own_certificate(own);

    sign_service
}

/// Indices k of the `at<k>.cert` files in `dir`, sorted.
fn at_indices(dir: &Path) -> Vec<usize> {
    let mut indices: Vec<usize> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            name.strip_prefix("at")?.strip_suffix(".cert")?.parse().ok()
        })
        .collect();
    indices.sort_unstable();
    indices
}

fn load_cert_from_first_available(
    candidates: &[&Path],
    issuer: Option<Certificate>,
) -> Result<Certificate, String> {
    for path in candidates {
        if path.exists() {
            let bytes =
                fs::read(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
            return Ok(Certificate::from_bytes(&bytes, issuer));
        }
    }
    Err(format!(
        "None of the candidate files exist: {:?}",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
    ))
}

/// Build the security stack using a live or cached PKI-issued Authorization Ticket (AT).
#[allow(clippy::too_many_arguments)]
fn build_pki_security_stack(
    ea_url: &str,
    aa_url: &str,
    rca_path: Option<&str>,
    ea_path: Option<&str>,
    aa_path: Option<&str>,
    certs_dir: &str,
    reprovision: bool,
    canonical_key_path: Option<&str>,
    its_id: Option<Vec<u8>>,
) -> Result<SignService, Box<dyn std::error::Error>> {
    let cert_dir = Path::new(certs_dir);

    // Canonical key pair (ETSI TS 102 941 V2.2.1 clause 6.1.2): created once; its
    // public key must be registered with the EA before the first enrolment, so
    // the run stops after creating it.
    let canonical_path = canonical_key_path
        .map(PathBuf::from)
        .unwrap_or_else(|| cert_dir.join("canonical_key.pem"));
    let canonical = load_or_create_canonical_key(&canonical_path)?;
    let its_id = its_id.unwrap_or_else(|| canonical.its_id().to_vec());
    if canonical.created {
        eprintln!(
            "[PKI] Canonical key pair created: {}. Register the ITS-S with the EA, then run again:\n    {}",
            canonical.private_path.display(),
            canonical.registration_command(Some(&its_id))
        );
        std::process::exit(2);
    }
    println!(
        "[PKI] Canonical identifier (itsId): {}",
        its_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    let rca_p1 = cert_dir.join("root_ca.cert");
    let rca_p2 = cert_dir.join("rca.coer");
    let rca_p3 = cert_dir.join("rca.cert");
    let rca_explicit;
    let rca_candidates: Vec<&Path> = match rca_path {
        Some(p) => {
            rca_explicit = Path::new(p);
            vec![rca_explicit]
        }
        None => vec![rca_p1.as_path(), rca_p2.as_path(), rca_p3.as_path()],
    };
    let rca_cert = load_cert_from_first_available(&rca_candidates, None)
        .map_err(|e| format!("RCA certificate not found: {}", e))?;

    let ea_p1 = cert_dir.join("ea.cert");
    let ea_p2 = cert_dir.join("ea.coer");
    let ea_explicit;
    let ea_candidates: Vec<&Path> = match ea_path {
        Some(p) => {
            ea_explicit = Path::new(p);
            vec![ea_explicit]
        }
        None => vec![ea_p1.as_path(), ea_p2.as_path()],
    };
    let ea_cert = load_cert_from_first_available(&ea_candidates, Some(rca_cert.clone()))
        .map_err(|e| format!("EA certificate not found: {}", e))?;

    let aa_p1 = cert_dir.join("aa.cert");
    let aa_p2 = cert_dir.join("aa.coer");
    let aa_explicit;
    let aa_candidates: Vec<&Path> = match aa_path {
        Some(p) => {
            aa_explicit = Path::new(p);
            vec![aa_explicit]
        }
        None => vec![aa_p1.as_path(), aa_p2.as_path()],
    };
    let aa_cert = load_cert_from_first_available(&aa_candidates, Some(rca_cert.clone()))
        .map_err(|e| format!("AA certificate not found: {}", e))?;

    println!(
        "[PKI] Loaded RCA HashedId8: {:02x?}",
        rca_cert.as_hashedid8()
    );
    println!(
        "[PKI] Loaded  EA HashedId8: {:02x?}",
        ea_cert.as_hashedid8()
    );
    println!(
        "[PKI] Loaded  AA HashedId8: {:02x?}",
        aa_cert.as_hashedid8()
    );

    let mut client = PkiClient::new(
        ea_url,
        aa_url,
        ea_cert.clone(),
        aa_cert.clone(),
        rca_cert.clone(),
        Some(canonical.scalar.clone()),
        cert_dir,
        None,
        None,
    )
    .with_its_id(its_id);
    if let Some(ec) = client.load_ec_from_disk(Some("ec")) {
        println!(
            "[PKI] Reusing the EC from disk: {}/ec.cert (HashedId8: {:02x?})",
            certs_dir,
            ec.as_hashedid8()
        );
    }

    let at_own = if !reprovision {
        if let Some(cached) = client.load_at_from_disk(Some("at")) {
            println!(
                "[PKI] Reusing cached AT from disk: {}/at.cert (HashedId8: {:02x?})",
                certs_dir,
                cached.as_hashedid8()
            );
            cached
        } else {
            println!(
                "[PKI] No cached AT found. Starting PKI provisioning (EA: {}, AA: {})...",
                ea_url, aa_url
            );
            client.provision(Some(at_permissions()), None, None)?
        }
    } else {
        println!(
            "[PKI] Starting PKI provisioning (EA: {}, AA: {})...",
            ea_url, aa_url
        );
        client.provision(Some(at_permissions()), None, None)?
    };

    println!(
        "[PKI] Provisioning complete. Own AT HashedId8: {:02x?}",
        at_own.as_hashedid8()
    );

    let cert_library = CertificateLibrary::new(
        &client.backend,
        vec![rca_cert],
        vec![aa_cert],
        vec![at_own.cert.clone()],
    );
    let mut sign_service = SignService::new(client.backend, cert_library);
    let at_hashedid8 = at_own.as_hashedid8();
    sign_service.add_own_certificate(at_own);
    if !sign_service
        .cert_library
        .own_certificates
        .contains_key(&at_hashedid8)
    {
        return Err("the AT was not accepted: its AA certificate does not verify with the Root CA certificate, or the AT does not verify with the AA".into());
    }

    Ok(sign_service)
}

/// Spawn the TX signing middleware thread.  Intercepts packets from the GN
/// router, signs CommonHeader payloads, and forwards to the link layer.
fn spawn_sign_middleware(
    gn_to_ll_rx: mpsc::Receiver<Vec<u8>>,
    secured_ll_tx: mpsc::Sender<Vec<u8>>,
    sign_service: Arc<Mutex<SignService>>,
    its_aid: u64,
) {
    thread::spawn(move || {
        while let Ok(packet) = gn_to_ll_rx.recv() {
            if packet.len() < 4 {
                let _ = secured_ll_tx.send(packet);
                continue;
            }
            let bh_bytes: [u8; 4] = packet[0..4].try_into().unwrap();
            let bh = BasicHeader::decode(bh_bytes);

            match bh.nh {
                BasicNH::CommonHeader if packet.len() > 4 => {
                    let inner_payload = &packet[4..];
                    let request = SNSignRequest {
                        tbs_message: inner_payload.to_vec(),
                        its_aid,
                        permissions: vec![],
                        generation_location: None,
                    };
                    let sec_message = {
                        let mut svc = sign_service.lock().unwrap();
                        svc.sign_request(&request).sec_message
                    };
                    let mut new_bh = bh;
                    new_bh.nh = BasicNH::SecuredPacket;
                    let secured_packet: Vec<u8> = new_bh
                        .encode()
                        .iter()
                        .copied()
                        .chain(sec_message.iter().copied())
                        .collect();
                    let _ = secured_ll_tx.send(secured_packet);
                }
                _ => {
                    let _ = secured_ll_tx.send(packet);
                }
            }
        }
    });
}

/// Spawn the RX verification middleware thread.  Intercepts packets from the
/// link layer, verifies secured packets, and forwards to the GN router.
fn spawn_verify_middleware(
    ll_to_gn_rx: mpsc::Receiver<Vec<u8>>,
    gn_handle: rustflexstack::geonet::router::RouterHandle,
    sign_service: Arc<Mutex<SignService>>,
) {
    thread::spawn(move || {
        while let Ok(packet) = ll_to_gn_rx.recv() {
            if packet.len() < 4 {
                gn_handle.send_incoming_packet(packet);
                continue;
            }
            let bh_bytes: [u8; 4] = packet[0..4].try_into().unwrap();
            let bh = BasicHeader::decode(bh_bytes);

            match bh.nh {
                BasicNH::SecuredPacket if packet.len() > 4 => {
                    let sec_message = &packet[4..];
                    let data = decode_ieee1609_dot2_data(sec_message);
                    let signer_type = match &data.content {
                        Ieee1609Dot2Content::signedData(sd) => match &sd.signer {
                            SignerIdentifier::certificate(_) => "certificate",
                            SignerIdentifier::digest(_) => "digest",
                            _ => "other",
                        },
                        _ => "unknown",
                    };
                    let request = SNVerifyRequest {
                        message: sec_message.to_vec(),
                    };
                    let (confirm, _events) = {
                        let mut svc = sign_service.lock().unwrap();
                        let svc = &mut *svc;
                        let result = verify_message(&request, &svc.backend, &mut svc.cert_library);
                        for event in &result.1 {
                            match event {
                                VerifyEvent::UnknownAt(h8) => {
                                    svc.notify_unknown_at(h8);
                                }
                                VerifyEvent::KnownAt(h8) => {
                                    svc.notify_known_at(h8);
                                }
                                VerifyEvent::InlineP2pcdRequest(h3s) => {
                                    svc.notify_inline_p2pcd_request(h3s);
                                }
                                VerifyEvent::ReceivedCaCertificate(cert) => {
                                    svc.notify_received_ca_certificate(cert.as_ref().clone());
                                }
                                // No CRL / CTL distribution service in this example.
                                VerifyEvent::TrustListRequests(..) => {}
                            }
                        }
                        result
                    };
                    if confirm.report == ReportVerify::Success {
                        println!(
                            "[SEC RX] Verified OK — its_aid={}, signer={}, cert={:02x?}",
                            confirm.its_aid,
                            signer_type,
                            &confirm.certificate_id[..],
                        );
                        // The router processes the plain message and relays
                        // the Secured Packet unmodified when forwarding.
                        gn_handle.send_verified_packet(
                            packet.clone(),
                            confirm.plain_message.clone(),
                            SecurityIndication {
                                report: confirm.report,
                                certificate_id: confirm.certificate_id.clone(),
                                its_aid: confirm.its_aid,
                                permissions: confirm.permissions.clone(),
                            },
                        );
                    } else {
                        eprintln!("[SEC RX] Verification failed: {:?}", confirm.report);
                    }
                }
                _ => {
                    gn_handle.send_incoming_packet(packet);
                }
            }
        }
    });
}

fn main() {
    // ── Parse arguments ──────────────────────────────────────────────────
    let args: Vec<String> = env::args().collect();
    let mut iface = "lo".to_string();
    let mut send_mode: Option<String> = None;
    let mut security = false;
    let mut use_pki = false;
    let mut ea_url = "http://localhost:8080/ea/v1/enrolment".to_string();
    let mut aa_url = "http://localhost:8081/aa/v1/authorization".to_string();
    let mut rca_cert_path: Option<String> = None;
    let mut ea_cert_path: Option<String> = None;
    let mut aa_cert_path: Option<String> = None;
    let mut reprovision = false;
    let mut at_index: usize = 1;
    let mut certs_dir = "certs".to_string();
    let mut canonical_key_path: Option<String> = None;
    let mut its_id: Option<Vec<u8>> = None;
    let mut use_gpsd = false;
    let mut antenna: Option<(f64, f64, f64)> = None;
    let mut clock_accuracy = ClockAccuracy::Unknown;
    let mut use_chrony = false;
    let mut use_gnss_clock = false;
    let mut gpsd_scale = 1.0f64;
    let mut gpsd_addr = "127.0.0.1:2947".to_string();
    let mut lat = 41.552_f64;
    let mut lon = 2.134_f64;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-i" | "--iface" => {
                i += 1;
                iface = args[i].clone();
            }
            "--send" => {
                i += 1;
                let mode = args[i].to_lowercase();
                assert!(
                    mode == "cam" || mode == "vam",
                    "--send must be 'cam' or 'vam'"
                );
                send_mode = Some(mode);
            }
            "--security" => {
                security = true;
            }
            "--pki" => {
                use_pki = true;
                security = true;
            }
            "--ea-url" => {
                i += 1;
                ea_url = args[i].clone();
            }
            "--aa-url" => {
                i += 1;
                aa_url = args[i].clone();
            }
            "--rca-cert" => {
                i += 1;
                rca_cert_path = Some(args[i].clone());
            }
            "--ea-cert" => {
                i += 1;
                ea_cert_path = Some(args[i].clone());
            }
            "--aa-cert" => {
                i += 1;
                aa_cert_path = Some(args[i].clone());
            }
            "--reprovision" => {
                reprovision = true;
            }
            "--no-reprovision" => {
                reprovision = false;
            }
            "--at" => {
                i += 1;
                at_index = args[i]
                    .parse::<usize>()
                    .expect("--at must be a positive integer");
                assert!(at_index >= 1, "--at must be a positive integer");
            }
            "--certs-dir" => {
                i += 1;
                certs_dir = args[i].clone();
            }
            "--canonical-key" => {
                i += 1;
                canonical_key_path = Some(args[i].clone());
            }
            "--its-id" => {
                i += 1;
                let hex = &args[i];
                assert!(
                    hex.len().is_multiple_of(2)
                        && !hex.is_empty()
                        && hex.chars().all(|c| c.is_ascii_hexdigit()),
                    "--its-id must be hexadecimal"
                );
                its_id = Some(
                    (0..hex.len())
                        .step_by(2)
                        .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap())
                        .collect(),
                );
            }
            "--gpsd" => {
                use_gpsd = true;
                // Optional address argument (peek ahead)
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    gpsd_addr = args[i].clone();
                }
            }
            "--lat" => {
                i += 1;
                lat = args[i].parse::<f64>().expect("--lat must be a number");
            }
            "--lon" => {
                i += 1;
                lon = args[i].parse::<f64>().expect("--lon must be a number");
            }
            "--antenna" => {
                i += 1;
                let v: Vec<f64> = args[i]
                    .split(',')
                    .map(|x| {
                        x.trim()
                            .parse::<f64>()
                            .expect("--antenna must be X,Y,Z in metres")
                    })
                    .collect();
                assert_eq!(v.len(), 3, "--antenna must be X,Y,Z in metres");
                antenna = Some((v[0], v[1], v[2]));
            }
            "--gpsd-scale" => {
                i += 1;
                gpsd_scale = args[i]
                    .parse::<f64>()
                    .expect("--gpsd-scale must be a number");
                assert!(gpsd_scale > 0.0, "--gpsd-scale must be positive");
            }
            "--chrony" => {
                use_chrony = true;
            }
            "--gnss-clock" => {
                use_gnss_clock = true;
            }
            "--clock-accuracy-ms" => {
                i += 1;
                let ms = args[i]
                    .parse::<f64>()
                    .expect("--clock-accuracy-ms must be a number");
                clock_accuracy = ClockAccuracy::Known(Duration::from_secs_f64(ms.max(0.0) / 1e3));
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_help();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    if use_gnss_clock && !use_gpsd {
        eprintln!("--gnss-clock requires --gpsd");
        std::process::exit(1);
    }
    if use_gnss_clock && use_chrony {
        eprintln!("--gnss-clock and --chrony are exclusive");
        std::process::exit(1);
    }
    // One station clock (EN 302 890-2 5.4.6, 6.3.4): with --gnss-clock the
    // GNSS-disciplined clock becomes the stack's time source before anything
    // (security, timers) reads it.
    let gnss_clock = use_gnss_clock.then(|| install_gnss_clock(GnssClockConfig::default()));

    // ── Banner ───────────────────────────────────────────────────────────
    println!("=== V2X CLI (raw Ethernet link layer) ===");
    println!("Interface:  {}", iface);
    println!(
        "Send mode:  {}",
        send_mode.as_deref().unwrap_or("receive-only")
    );
    println!(
        "Security:   {}",
        if security { "enabled" } else { "disabled" }
    );
    if security {
        if use_pki {
            println!("  Mode:     PKI (ETSI TS 102 941 S3/S2)");
            println!("  EA URL:   {}", ea_url);
            println!("  AA URL:   {}", aa_url);
            if reprovision {
                println!("  Reprovision: true");
            }
        } else {
            println!("  Mode:     Static certificates");
            println!("  AT index: {}", at_index);
        }
        println!("  Certs:    {}/", certs_dir);
    }
    if use_gpsd {
        println!("Position:   PoTi fed by gpsd ({})", gpsd_addr);
    } else {
        println!(
            "Position:   PoTi fed by a simulated track from ({:.6}, {:.6})",
            lat, lon
        );
    }
    println!("Services:   CAM (rx) + DENM (rx) + VAM (rx)");
    println!();

    // ── Generate a random locally-administered MAC ───────────────────────
    let mac = {
        use std::time::{SystemTime, UNIX_EPOCH};
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
            ^ (at_index as u32 * 0x1234_5678);
        [
            0x02u8,
            (seed >> 24) as u8,
            (seed >> 16) as u8,
            (seed >> 8) as u8,
            seed as u8,
            0xF0,
        ]
    };
    println!(
        "MAC: {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );

    // ── MIB ──────────────────────────────────────────────────────────────
    let station_type = match send_mode.as_deref() {
        Some("vam") => ST::Cyclist,
        _ => ST::PassengerCar,
    };
    let mut mib = Mib::new();
    mib.itsGnLocalGnAddr = GNAddress::new(M::GnMulticast, station_type, MID::new(mac));
    mib.itsGnIfType = GnIfType::ItsG5;
    mib.itsGnBeaconServiceRetransmitTimer = 0;

    // ── PoTi: position and time (ETSI EN 302 890-2) ─────────────────────
    // One entity per station; every service takes its states (5.5): the
    // reference point 0 position with 95 % confidences, timestamped with the
    // instant it was measured (the GNSS fix epoch with gpsd).
    let poti_station_type = match send_mode.as_deref() {
        Some("vam") => StationType::Cyclist,
        _ => StationType::PassengerCar,
    };
    let (length_m, width_m) = match poti_station_type {
        StationType::Cyclist => (1.8, 0.6),
        _ => (4.5, 1.8),
    };
    let mut geometry = StationGeometry::new(poti_station_type, length_m, width_m, (0.0, 0.0, 0.0));
    geometry.antenna = antenna.unwrap_or_else(|| {
        let (rx, ry) = geometry.reference_in_box();
        (rx, ry, 0.0)
    });
    // One station clock (EN 302 890-2 6.3.4): the host clock, which the stack's
    // time source reads; its accuracy from chrony or as given.
    let station_clock: Arc<dyn StationClock> = if let Some(clock) = &gnss_clock {
        clock.clone()
    } else if use_chrony {
        Arc::new(ChronyClock::new())
    } else {
        Arc::new(SystemClock::new(clock_accuracy))
    };
    let mut poti = Poti::new(geometry, station_clock, PotiConfig::default())
        .expect("invalid --antenna for the station's bounding box");
    let gn_poti_rx = poti.subscribe();
    let ldm_poti_rx = poti.subscribe();
    let den_poti_rx = poti.subscribe();
    // A receiver whose sender is dropped: the TX side of that service ends.
    let unused = || mpsc::channel::<KinematicState>().1;
    let cam_poti_rx = if send_mode.as_deref() == Some("cam") {
        poti.subscribe()
    } else {
        unused()
    };
    let vam_poti_rx = if send_mode.as_deref() == Some("vam") {
        poti.subscribe()
    } else {
        unused()
    };

    // ── Spawn GN + BTP routers ───────────────────────────────────────────
    let (gn_handle, gn_to_ll_rx, gn_to_btp_rx) = GNRouter::spawn(mib, None, None, None);
    let (btp_handle, btp_to_gn_rx) = BTPRouter::spawn(mib);

    // ── Link layer + optional security middleware ────────────────────────
    let (ll_to_gn_tx, ll_to_gn_rx) = mpsc::channel::<Vec<u8>>();
    let ll_tx_source: mpsc::Receiver<Vec<u8>>;

    if security {
        let sign_service = if use_pki {
            build_pki_security_stack(
                &ea_url,
                &aa_url,
                rca_cert_path.as_deref(),
                ea_cert_path.as_deref(),
                aa_cert_path.as_deref(),
                &certs_dir,
                reprovision,
                canonical_key_path.as_deref(),
                its_id.clone(),
            )
            .expect("Failed to initialize PKI security stack")
        } else {
            build_security_stack(at_index, &certs_dir)
        };
        println!(
            "Security stack loaded. Own AT HashedId8: {:02x?}",
            sign_service
                .cert_library
                .own_certificates
                .keys()
                .next()
                .unwrap()
        );
        let sign_service = Arc::new(Mutex::new(sign_service));

        let its_aid: u64 = match send_mode.as_deref() {
            Some("vam") => 638,
            _ => 36,
        };

        // TX: GN → sign → link layer
        let (secured_ll_tx, secured_ll_rx) = mpsc::channel::<Vec<u8>>();
        spawn_sign_middleware(
            gn_to_ll_rx,
            secured_ll_tx,
            Arc::clone(&sign_service),
            its_aid,
        );
        ll_tx_source = secured_ll_rx;

        // RX: link layer → verify → GN
        spawn_verify_middleware(ll_to_gn_rx, gn_handle.clone(), Arc::clone(&sign_service));
    } else {
        ll_tx_source = gn_to_ll_rx;

        // RX: link layer → GN (direct)
        let gn_h_rx = gn_handle.clone();
        thread::spawn(move || {
            while let Ok(pkt) = ll_to_gn_rx.recv() {
                gn_h_rx.send_incoming_packet(pkt);
            }
        });
    }

    // Wire link layer
    let mut raw_ll = RawLinkLayer::new(ll_to_gn_tx, ll_tx_source, &iface, mac);
    if !security {
        // Unicast forwarding steps to the next hop's MAC address (TS 103 836-4-1
        // clause E.2). With security, every GN-PDU goes through the sign middleware.
        let (unicast_tx, unicast_rx) = mpsc::channel();
        gn_handle.set_unicast_sender(unicast_tx);
        raw_ll = raw_ll.with_unicast_receiver(unicast_rx);
    }
    // ETSI TS 103 836-4-2 clause 6.1: over ITS-G5 the MID is the interface MAC address
    assert!(
        mib.media_dependent_address_ok(Some(raw_ll.media_dependent_mid())),
        "itsGnLocalGnAddr MID must be the MAC address of the link layer"
    );
    raw_ll.start();

    // ── GN ↔ BTP bridging ────────────────────────────────────────────────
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

    // ── PoTi → GN position vector (NF-SAP) and generationLocation (SF-SAP) ─
    let gn_h3 = gn_handle.clone();
    thread::spawn(move || {
        while let Ok(state) = gn_poti_rx.recv() {
            gn_h3.update_from_poti(&state);
        }
    });

    // ── Local Dynamic Map (for CAMs) ─────────────────────────────────────
    let ldm = LdmFacility::new((lat * 1e7) as i32, (lon * 1e7) as i32, 5_000.0);
    ldm.if_ldm_3
        .register_data_provider(RegisterDataProviderReq {
            application_id: ITS_AID_CAM,
        });
    ldm.if_ldm_4
        .register_data_consumer(RegisterDataConsumerReq {
            application_id: ITS_AID_CAM,
        });

    // ── PoTi → LDM area centre ───────────────────────────────────────────
    let ldm_area = ldm.clone();
    thread::spawn(move || {
        while let Ok(state) = ldm_poti_rx.recv() {
            ldm_area.update_area_from_poti(&state);
        }
    });

    // ── Facilities services ──────────────────────────────────────────────
    let station_id = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
    let station_type_num: u8 = match send_mode.as_deref() {
        Some("vam") => 2,
        _ => 5,
    };

    // CAM service — always active for RX; TX (from PoTi states) if --send cam
    let cam_vehicle_data = CamVehicleData {
        station_id,
        ..CamVehicleData::default()
    };
    let (ca_svc, cam_rx) = CooperativeAwarenessBasicService::new(
        btp_handle.clone(),
        cam_vehicle_data,
        Some(ldm.clone()),
    );
    ca_svc.start_with_poti(cam_poti_rx);

    // DENM service — always active for RX (RX starts in new())
    let denm_vehicle_data = DenmVehicleData {
        station_id,
        station_type: station_type_num,
    };
    let (den_svc, denm_rx) =
        DecentralizedEnvironmentalNotificationService::new(btp_handle.clone(), denm_vehicle_data);
    // PoTi → DEN keep-alive forwarding ego position
    let den_svc = Arc::new(den_svc);
    let den_position = Arc::clone(&den_svc);
    thread::spawn(move || {
        while let Ok(state) = den_poti_rx.recv() {
            den_position.set_ego_position_from_poti(&state);
        }
    });

    // VAM service — always active for RX; TX (from PoTi states) if --send vam
    let device_data = DeviceData {
        station_id,
        station_type: station_type_num,
    };
    let (vru_svc, vam_rx) = VruAwarenessService::new(btp_handle.clone(), device_data);
    vru_svc.start_with_poti(vam_poti_rx);

    // ── CAM printer ──────────────────────────────────────────────────────
    thread::spawn(move || {
        while let Ok(cam) = cam_rx.recv() {
            let lat = cam
                .cam
                .cam_parameters
                .basic_container
                .reference_position
                .latitude
                .0 as f64
                / 1e7;
            let lon = cam
                .cam
                .cam_parameters
                .basic_container
                .reference_position
                .longitude
                .0 as f64
                / 1e7;
            let lf_tag = if cam.cam.cam_parameters.low_frequency_container.is_some() {
                " [LF]"
            } else {
                ""
            };
            println!(
                "[CAM RX]  station={:>10}  lat={:.5}  lon={:.5}{}",
                cam.header.station_id.0, lat, lon, lf_tag
            );
        }
    });

    // ── DENM printer ─────────────────────────────────────────────────────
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

    // ── VAM printer ──────────────────────────────────────────────────────
    thread::spawn(move || {
        while let Ok(vam) = vam_rx.recv() {
            let lat = vam
                .vam
                .vam_parameters
                .basic_container
                .reference_position
                .latitude
                .0 as f64
                / 1e7;
            let lon = vam
                .vam
                .vam_parameters
                .basic_container
                .reference_position
                .longitude
                .0 as f64
                / 1e7;
            println!(
                "[VAM RX]  station={:>10}  lat={:.5}  lon={:.5}",
                vam.header.0.station_id.0, lat, lon,
            );
        }
    });

    // ── Feed PoTi ────────────────────────────────────────────────────────
    thread::sleep(Duration::from_millis(100));

    if use_gpsd {
        println!("PoTi fed by gpsd — Ctrl+C to stop\n");
        let source = TpvSource::new(ConfidenceLevel::Percent95PerAxis, gpsd_scale);
        gpsd::run(&gpsd_addr, &mut poti, &source, gnss_clock.as_deref());
    } else {
        println!("PoTi fed by a simulated track @ 10 Hz — Ctrl+C to stop\n");
        let mut sim_lat = lat;
        let mut sim_lon = lon;
        let mut sim_heading = 0.0f64;
        let sim_speed = 10.0f64; // ~36 km/h
        let dt = 0.1f64; // 100 ms (10 Hz)
        let turn_deg = 5.0f64; // per step, to the right: > 4° (EN 302 637-2 condition 1)

        loop {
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

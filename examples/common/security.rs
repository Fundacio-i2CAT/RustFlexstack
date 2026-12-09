// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Security of the example stations: ETSI TS 103 097 signing and verification
//! with static certificates or certificates from an ETSI TS 102 941 PKI, and
//! the middleware threads between the GeoNetworking router and the link layer.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

use rustflexstack::geonet::basic_header::{BasicHeader, BasicNH};
use rustflexstack::geonet::service_access_point::SecurityIndication;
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

use super::config::{Config, SecurityMode};

/// Application permissions requested in the AT: CAM (36), DENM (37), VAM (638) and
/// GN-MGMT (141, which signs the secured Beacons; SSP absent, ETSI TS 103 836-4-1
/// V2.2.1 table 22).
pub fn at_permissions() -> SequenceOfPsidSsp {
    SequenceOfPsidSsp(
        [36u64, 37, 638, 141]
            .iter()
            .map(|&p| PsidSsp::new(Psid(rasn::prelude::Integer::from(p as i128)), None))
            .collect(),
    )
}

/// Build the security stack: load certificates from `certs_dir`, create
/// ECDSA backend, certificate library, and sign service.
pub fn build_security_stack(at_index: usize, certs_dir: &str) -> SignService {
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
pub fn at_indices(dir: &Path) -> Vec<usize> {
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

pub fn load_cert_from_first_available(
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
pub fn build_pki_security_stack(cfg: &Config) -> Result<SignService, Box<dyn std::error::Error>> {
    let pki = &cfg.security.pki;
    let (ea_url, aa_url) = (pki.ea_url.as_str(), pki.aa_url.as_str());
    let (rca_path, ea_path, aa_path) = (
        pki.rca_cert.as_deref(),
        pki.ea_cert.as_deref(),
        pki.aa_cert.as_deref(),
    );
    let certs_dir = cfg.security.certs_dir.as_str();
    let reprovision = pki.reprovision;
    let canonical_key_path = pki.canonical_key.as_deref();
    let its_id = cfg.its_id();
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
pub fn spawn_sign_middleware(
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
pub fn spawn_verify_middleware(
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

/// The sign service of the configured security mode; `None` when unsecured.
/// Exits the process when the certificates cannot be loaded.
pub fn sign_service(cfg: &Config) -> Option<SignService> {
    let service = match cfg.security.mode {
        SecurityMode::None => return None,
        SecurityMode::Static => build_security_stack(cfg.security.at, &cfg.security.certs_dir),
        SecurityMode::Pki => build_pki_security_stack(cfg).unwrap_or_else(|e| {
            eprintln!("Failed to initialize PKI security stack: {e}");
            std::process::exit(1);
        }),
    };
    println!(
        "Security stack loaded. Own AT HashedId8: {:02x?}",
        service.cert_library.own_certificates.keys().next().unwrap()
    );
    Some(service)
}

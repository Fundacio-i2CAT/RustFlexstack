// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Generate a certificate chain Root CA → AA → AT1 … ATn, or extend an
//! existing one with more Authorization Tickets.
//!
//! The certificates (`<name>.cert`, COER) and private keys (`<name>.key`) are
//! written to the certificate directory, created if it does not exist.
//!
//! Every AT carries the ITS-AIDs CAM (36), DENM (37), VAM (638) and GN-MGMT
//! (141). The DENM permission carries a BitmapSsp (ETSI TS 103 831 V2.3.1
//! clause 6.2.2.2, Table 10): the sign service only signs a DENM with an AT
//! whose SSP grants the bit of its cause code, so an AT without it cannot send
//! DENMs with a cause code. By default the SSP grants every cause code.
//!
//! # Running
//! ```text
//! # New chain with AT1 and AT2 in certs/
//! cargo run --example generate_certificate_chain
//! # New chain with 10 ATs in another directory
//! cargo run --example generate_certificate_chain -- --certs-dir my_certs --ats 10
//! # Add 3 ATs to the chain in certs/ (AT3, AT4, AT5 when AT1 and AT2 exist)
//! cargo run --example generate_certificate_chain -- --extend --ats 3
//! ```

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rasn::prelude::*;

use rustflexstack::security::certificate::{encode_certificate, Certificate, OwnCertificate};
use rustflexstack::security::ecdsa_backend::EcdsaBackend;
use rustflexstack::security::security_asn::ieee1609_dot2::{
    CertificateId, EndEntityType, PsidGroupPermissions, SequenceOfPsidGroupPermissions,
    SubjectPermissions, ToBeSignedCertificate, VerificationKeyIndicator,
};
use rustflexstack::security::security_asn::ieee1609_dot2_base_types::{
    BitmapSsp, CrlSeries, Duration, EccP256CurvePoint, HashedId3, Hostname, Psid, PsidSsp,
    PsidSspRange, PublicVerificationKey, SequenceOfPsidSsp, SequenceOfPsidSspRange,
    ServiceSpecificPermissions, Time32, Uint16, Uint32, ValidityPeriod,
};

// ITS-AID values
const ITS_AID_CAM: u64 = 36;
const ITS_AID_DENM: u64 = 37;
const ITS_AID_VAM: u64 = 638;
/// GN-MGMT: signs the secured Beacons and LS Request / Reply of the GeoNetworking
/// router, SSP absent (ETSI TS 103 836-4-1 V2.2.1 tables 22, 24 and 26).
const ITS_AID_GN_MGMT: u64 = 141;
const ALL_ITS_AIDS: [u64; 4] = [ITS_AID_CAM, ITS_AID_DENM, ITS_AID_VAM, ITS_AID_GN_MGMT];

/// DENM BitmapSsp granting every cause code of ETSI TS 103 831 V2.3.1 Table 10:
/// octet 0 is the SSP version, octets 1–4 one bit per cause code (octet 4
/// holds the six release-2 codes in its upper bits).
const DENM_SSP_ALL_CAUSE_CODES: [u8; 5] = [0x02, 0xFF, 0xFF, 0xFF, 0xFC];

/// ITS epoch: 2004-01-01 00:00:00 UTC as a UNIX timestamp.
const ITS_EPOCH_UNIX: u64 = 1_072_915_200;

/// Command-line options.
#[derive(Debug, PartialEq)]
struct Options {
    certs_dir: String,
    /// Number of ATs to issue.
    ats: usize,
    /// Add the ATs to the chain in `certs_dir` instead of creating a new one.
    extend: bool,
    /// DENM SSP of the issued ATs; `None`: no SSP.
    denm_ssp: Option<Vec<u8>>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            certs_dir: "certs".to_string(),
            ats: 2,
            extend: false,
            denm_ssp: Some(DENM_SSP_ALL_CAUSE_CODES.to_vec()),
        }
    }
}

fn print_help() {
    println!(
        r#"Generate an ETSI TS 103 097 certificate chain Root CA -> AA -> AT1..ATn,
or extend an existing chain with more Authorization Tickets.

USAGE:
    generate_certificate_chain [OPTIONS]

OPTIONS:
    --certs-dir <DIR>   Certificate directory [default: certs]
    --ats <N>           Number of Authorization Tickets to issue [default: 2]
    --extend            Add the ATs to the chain in --certs-dir (needs root_ca.cert,
                        aa.cert and aa.key); they are numbered after the highest
                        existing at<k>.cert. Without it a new chain is created and
                        any existing root_ca, aa and at1..atN files are overwritten.
    --denm-ssp <HEX>    DENM BitmapSsp of the ATs (ETSI TS 103 831 Table 10)
                        [default: 02FFFFFFFC, every cause code]
    --no-denm-ssp       Issue the ATs without DENM SSP (they cannot sign DENMs
                        with a cause code)
    -h, --help          Print this help"#
    );
}

fn parse_args(args: &[String]) -> Result<Option<Options>, String> {
    let mut opts = Options::default();
    let mut i = 0;
    let value = |i: usize, flag: &str| {
        args.get(i)
            .cloned()
            .ok_or_else(|| format!("{flag} needs a value"))
    };
    while i < args.len() {
        match args[i].as_str() {
            "--certs-dir" => {
                i += 1;
                opts.certs_dir = value(i, "--certs-dir")?;
            }
            "--ats" => {
                i += 1;
                opts.ats = value(i, "--ats")?
                    .parse()
                    .ok()
                    .filter(|n| *n >= 1)
                    .ok_or("--ats must be a positive integer")?;
            }
            "--extend" => opts.extend = true,
            "--denm-ssp" => {
                i += 1;
                opts.denm_ssp = Some(parse_ssp(&value(i, "--denm-ssp")?)?);
            }
            "--no-denm-ssp" => opts.denm_ssp = None,
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown option {other} (see --help)")),
        }
        i += 1;
    }
    Ok(Some(opts))
}

/// Parse a BitmapSsp given in hex (1 to 31 octets, IEEE 1609.2 BitmapSsp).
fn parse_ssp(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim_start_matches("0x");
    if hex.is_empty() || hex.len() & 1 == 1 || hex.len() > 62 {
        return Err(format!("SSP {hex:?}: expected 1 to 31 octets in hex"));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| format!("SSP {hex:?}: {e}")))
        .collect()
}

/// Current time as seconds since ITS epoch.
fn its_time32_now() -> Time32 {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let its_secs = unix_secs.saturating_sub(ITS_EPOCH_UNIX) as u32;
    Time32(Uint32(its_secs))
}

/// Default EndEntityType: app only (bit 0 = true, bit 1 = false).
fn default_ee_type() -> EndEntityType {
    let mut bits = FixedBitString::<8>::default();
    bits.set(0, true);
    EndEntityType(bits)
}

/// Helper: create a `SequenceOfPsidSsp` with the given PSIDs (no SSP).
fn app_permissions(psids: &[u64]) -> SequenceOfPsidSsp {
    let items: Vec<PsidSsp> = psids
        .iter()
        .map(|&p| PsidSsp::new(Psid(Integer::from(p as i128)), None))
        .collect();
    SequenceOfPsidSsp(items)
}

/// appPermissions of an AT: every ITS-AID without SSP, except DENM, which
/// carries `denm_ssp` as BitmapSsp when given.
fn at_app_permissions(denm_ssp: Option<&[u8]>) -> SequenceOfPsidSsp {
    let mut perms = app_permissions(&ALL_ITS_AIDS);
    if let Some(ssp) = denm_ssp {
        for entry in perms.0.iter_mut() {
            if entry.psid == Psid(Integer::from(ITS_AID_DENM as i128)) {
                entry.ssp = Some(ServiceSpecificPermissions::bitmapSsp(BitmapSsp(
                    ssp.to_vec().into(),
                )));
            }
        }
    }
    perms
}

/// Helper: build a `SequenceOfPsidGroupPermissions` with
/// `SubjectPermissions::explicit` for the given PSIDs (any SSP).
fn cert_issue_permissions_explicit(
    psids: &[u64],
    min_chain_length: i128,
) -> SequenceOfPsidGroupPermissions {
    let ranges: Vec<PsidSspRange> = psids
        .iter()
        .map(|&p| PsidSspRange::new(Psid(Integer::from(p as i128)), None))
        .collect();
    let perm = PsidGroupPermissions::new(
        SubjectPermissions::explicit(SequenceOfPsidSspRange(ranges)),
        Integer::from(min_chain_length),
        Integer::from(0i128),
        default_ee_type(),
    );
    SequenceOfPsidGroupPermissions(vec![perm])
}

/// Helper: build a `SequenceOfPsidGroupPermissions` with
/// `SubjectPermissions::all`.
fn cert_issue_permissions_all(min_chain_length: i128) -> SequenceOfPsidGroupPermissions {
    let perm = PsidGroupPermissions::new(
        SubjectPermissions::all(()),
        Integer::from(min_chain_length),
        Integer::from(0i128),
        default_ee_type(),
    );
    SequenceOfPsidGroupPermissions(vec![perm])
}

/// Placeholder verification key, overwritten when the certificate is issued.
fn placeholder_key() -> VerificationKeyIndicator {
    VerificationKeyIndicator::verificationKey(PublicVerificationKey::ecdsaNistP256(
        EccP256CurvePoint::x_only(vec![0u8; 32].into()),
    ))
}

fn tbs(
    id: CertificateId,
    years: u16,
    app: SequenceOfPsidSsp,
    issue: Option<SequenceOfPsidGroupPermissions>,
) -> ToBeSignedCertificate {
    ToBeSignedCertificate::new(
        id,
        HashedId3(FixedOctetString::from([0u8; 3])),
        CrlSeries(Uint16(0)),
        ValidityPeriod::new(its_time32_now(), Duration::years(Uint16(years))),
        None,      // region
        None,      // assuranceLevel
        Some(app), // appPermissions
        issue,     // certIssuePermissions
        None,      // certRequestPermissions
        None,      // canRequestRollover
        None,      // encryptionKey
        placeholder_key(),
        None,
        None,
        None,
        None,
    )
}

/// Indices k of the `at<k>.cert` files in `dir`, sorted.
fn existing_at_indices(dir: &Path) -> Vec<usize> {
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

fn write_cert(
    dir: &Path,
    name: &str,
    own: &OwnCertificate,
    backend: &EcdsaBackend,
) -> Result<(), String> {
    let cert_bytes = encode_certificate(&own.cert.inner);
    let key_bytes = backend.export_signing_key(own.key_id);
    for (ext, bytes) in [("cert", &cert_bytes), ("key", &key_bytes)] {
        let path = dir.join(format!("{name}.{ext}"));
        fs::write(&path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    println!(
        "  Wrote {name}.cert ({} bytes) + {name}.key ({} bytes)",
        cert_bytes.len(),
        key_bytes.len()
    );
    Ok(())
}

/// Issue ATs `first..first + count` from `aa` and write them to `dir`.
fn issue_ats(
    dir: &Path,
    backend: &mut EcdsaBackend,
    aa: &OwnCertificate,
    first: usize,
    count: usize,
    denm_ssp: Option<&[u8]>,
) -> Result<Vec<usize>, String> {
    let mut issued = Vec::new();
    for index in first..first + count {
        let at_tbs = tbs(
            CertificateId::none(()),
            5,
            at_app_permissions(denm_ssp),
            None,
        );
        let at = OwnCertificate::initialize_issued(backend, at_tbs, aa);
        if !at.verify(backend) {
            return Err(format!("AT{index} does not verify against the AA"));
        }
        println!("AT{index:<6} HashedId8: {:02x?}", at.as_hashedid8());
        write_cert(dir, &format!("at{index}"), &at, backend)?;
        issued.push(index);
    }
    Ok(issued)
}

/// Create a new chain Root CA → AA → AT1..ATn in `opts.certs_dir`.
fn generate_chain(opts: &Options) -> Result<Vec<usize>, String> {
    let dir = Path::new(&opts.certs_dir);
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut backend = EcdsaBackend::new();

    let root_tbs = tbs(
        CertificateId::name(Hostname("RootCA".to_string())),
        20,
        app_permissions(&ALL_ITS_AIDS),
        Some(cert_issue_permissions_all(2)),
    );
    let root_ca = OwnCertificate::initialize_self_signed(&mut backend, root_tbs);
    println!("Root CA  HashedId8: {:02x?}", root_ca.as_hashedid8());

    let aa_tbs = tbs(
        CertificateId::name(Hostname("AA".to_string())),
        10,
        app_permissions(&ALL_ITS_AIDS),
        Some(cert_issue_permissions_explicit(&ALL_ITS_AIDS, 1)),
    );
    let aa = OwnCertificate::initialize_issued(&mut backend, aa_tbs, &root_ca);
    println!("AA       HashedId8: {:02x?}", aa.as_hashedid8());
    if !root_ca.verify(&backend) || !aa.verify(&backend) {
        return Err("the new Root CA / AA do not verify".into());
    }

    write_cert(dir, "root_ca", &root_ca, &backend)?;
    write_cert(dir, "aa", &aa, &backend)?;
    let issued = issue_ats(
        dir,
        &mut backend,
        &aa,
        1,
        opts.ats,
        opts.denm_ssp.as_deref(),
    )?;

    let stale: Vec<usize> = existing_at_indices(dir)
        .into_iter()
        .filter(|k| *k > opts.ats)
        .collect();
    if !stale.is_empty() {
        println!(
            "\nWarning: {} still holds at{:?}.cert from an older chain; they are not \
             issued by the new AA and will not verify.",
            dir.display(),
            stale
        );
    }
    Ok(issued)
}

/// Add `opts.ats` ATs to the chain in `opts.certs_dir`, numbered after the
/// highest existing `at<k>.cert`.
fn extend_chain(opts: &Options) -> Result<Vec<usize>, String> {
    let dir = Path::new(&opts.certs_dir);
    let read = |name: &str| {
        let path = dir.join(name);
        fs::read(&path).map_err(|e| {
            format!(
                "{}: {e} (--extend needs an existing chain; run without --extend first)",
                path.display()
            )
        })
    };
    let root_ca = Certificate::from_bytes(&read("root_ca.cert")?, None);
    let aa_cert = Certificate::from_bytes(&read("aa.cert")?, Some(root_ca.clone()));
    let mut backend = EcdsaBackend::new();
    if !root_ca.verify(&backend) || !aa_cert.verify(&backend) {
        return Err(format!(
            "{}: aa.cert is not issued by root_ca.cert",
            dir.display()
        ));
    }
    let key_id = backend.import_signing_key(&read("aa.key")?);
    let aa = OwnCertificate::new(aa_cert, key_id);
    println!("Root CA  HashedId8: {:02x?}", root_ca.as_hashedid8());
    println!("AA       HashedId8: {:02x?}", aa.as_hashedid8());

    let first = existing_at_indices(dir).last().map_or(1, |k| k + 1);
    // issue_ats checks every AT against aa.cert, so an aa.key that does not
    // belong to aa.cert is reported instead of writing unusable ATs.
    issue_ats(
        dir,
        &mut backend,
        &aa,
        first,
        opts.ats,
        opts.denm_ssp.as_deref(),
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(Some(opts)) => opts,
        Ok(None) => return print_help(),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let result = if opts.extend {
        extend_chain(&opts)
    } else {
        generate_chain(&opts)
    };
    match result {
        Ok(issued) => {
            let ssp = opts.denm_ssp.as_ref().map_or("none".to_string(), |s| {
                s.iter().map(|b| format!("{b:02X}")).collect()
            });
            println!(
                "\nDone. Issued AT{}..AT{} (DENM SSP {ssp}) in {}/",
                issued[0],
                issued[issued.len() - 1],
                opts.certs_dir
            );
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustflexstack::security::certificate_library::CertificateLibrary;
    use rustflexstack::security::sign_service::{SignService, SigningError};
    use rustflexstack::security::sn_sap::{GenerationLocation, SNSignRequest};

    /// A fresh, uniquely named directory under the system temp dir.
    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "flexstack_certchain_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    /// Remove only the files this generator writes, then the directory.
    fn remove_chain(dir: &Path) {
        for name in ["root_ca", "aa"] {
            for ext in ["cert", "key"] {
                let _ = fs::remove_file(dir.join(format!("{name}.{ext}")));
            }
        }
        for k in existing_at_indices(dir) {
            let _ = fs::remove_file(dir.join(format!("at{k}.cert")));
            let _ = fs::remove_file(dir.join(format!("at{k}.key")));
        }
        let _ = fs::remove_dir(dir);
    }

    fn opts(dir: &Path, ats: usize, extend: bool, denm_ssp: Option<Vec<u8>>) -> Options {
        Options {
            certs_dir: dir.to_string_lossy().into_owned(),
            ats,
            extend,
            denm_ssp,
        }
    }

    /// Sign service of AT `index` in `dir`, loaded like `v2x_cli` does.
    fn sign_service(dir: &Path, index: usize) -> SignService {
        let root = Certificate::from_bytes(&fs::read(dir.join("root_ca.cert")).unwrap(), None);
        let aa =
            Certificate::from_bytes(&fs::read(dir.join("aa.cert")).unwrap(), Some(root.clone()));
        let at = Certificate::from_bytes(
            &fs::read(dir.join(format!("at{index}.cert"))).unwrap(),
            Some(aa.clone()),
        );
        let mut backend = EcdsaBackend::new();
        let key_id =
            backend.import_signing_key(&fs::read(dir.join(format!("at{index}.key"))).unwrap());
        let library = CertificateLibrary::new(&backend, vec![root], vec![aa], vec![at.clone()]);
        let mut service = SignService::new(backend, library);
        service.add_own_certificate(OwnCertificate::new(at, key_id));
        service
    }

    /// SN-SIGN.request of a DENM with cause code dangerousSituation (99):
    /// octet 3, bit 0x01 of the TS 103 831 Table 10 SSP.
    fn denm_request() -> SNSignRequest {
        SNSignRequest::new(
            vec![1, 2, 3],
            ITS_AID_DENM,
            vec![0, 0, 0, 0x01],
            Some(GenerationLocation {
                latitude: 413_851_000,
                longitude: 21_734_000,
                elevation: 0,
            }),
        )
    }

    #[test]
    fn parses_options() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        assert_eq!(parse_args(&[]).unwrap(), Some(Options::default()));
        let o = parse_args(&args("--certs-dir x --ats 7 --extend --denm-ssp 0280"))
            .unwrap()
            .unwrap();
        assert_eq!(
            o,
            Options {
                certs_dir: "x".into(),
                ats: 7,
                extend: true,
                denm_ssp: Some(vec![0x02, 0x80]),
            }
        );
        assert_eq!(
            parse_args(&args("--no-denm-ssp"))
                .unwrap()
                .unwrap()
                .denm_ssp,
            None
        );
        assert_eq!(parse_args(&args("--help")).unwrap(), None);
        assert!(parse_args(&args("--ats 0")).is_err());
        assert!(parse_args(&args("--denm-ssp 0F0")).is_err());
        assert!(parse_args(&args("--denm-ssp zz")).is_err());
        assert!(parse_args(&args("--bogus")).is_err());
    }

    #[test]
    fn denm_ssp_only_on_denm_permission() {
        let perms = at_app_permissions(Some(&DENM_SSP_ALL_CAUSE_CODES));
        for entry in &perms.0 {
            let psid = u64::try_from(&entry.psid.0).unwrap();
            match (&entry.ssp, psid) {
                (Some(ServiceSpecificPermissions::bitmapSsp(b)), ITS_AID_DENM) => {
                    assert_eq!(b.0.to_vec(), DENM_SSP_ALL_CAUSE_CODES.to_vec())
                }
                (None, p) => assert_ne!(p, ITS_AID_DENM),
                other => panic!("unexpected permission {other:?}"),
            }
        }
        assert!(at_app_permissions(None).0.iter().all(|e| e.ssp.is_none()));
    }

    /// A new chain holds AT1..ATn, and every AT may sign a DENM.
    #[test]
    fn new_chain_ats_sign_denms() {
        let dir = fresh_dir("new");
        let issued = generate_chain(&opts(
            &dir,
            3,
            false,
            Some(DENM_SSP_ALL_CAUSE_CODES.to_vec()),
        ));
        assert_eq!(issued, Ok(vec![1, 2, 3]));
        assert_eq!(existing_at_indices(&dir), vec![1, 2, 3]);
        for k in 1..=3 {
            assert!(sign_service(&dir, k)
                .try_sign_request(&denm_request())
                .is_ok());
        }
        remove_chain(&dir);
    }

    /// Without DENM SSP an AT cannot sign a DENM with a cause code (the
    /// failure the SSP fixes), but still signs CAMs.
    #[test]
    fn ats_without_denm_ssp_cannot_sign_denms() {
        let dir = fresh_dir("nossp");
        generate_chain(&opts(&dir, 1, false, None)).unwrap();
        let mut service = sign_service(&dir, 1);
        assert!(matches!(
            service.try_sign_request(&denm_request()),
            Err(SigningError::NoAuthorizationTicket(ITS_AID_DENM))
        ));
        let cam = SNSignRequest::new(vec![1, 2, 3], ITS_AID_CAM, vec![], None);
        assert!(service.try_sign_request(&cam).is_ok());
        remove_chain(&dir);
    }

    /// --extend keeps the chain and the existing ATs and adds new ones after
    /// the highest index, issued by the same AA.
    #[test]
    fn extend_adds_ats_to_existing_chain() {
        let dir = fresh_dir("extend");
        generate_chain(&opts(
            &dir,
            2,
            false,
            Some(DENM_SSP_ALL_CAUSE_CODES.to_vec()),
        ))
        .unwrap();
        let before: Vec<Vec<u8>> = ["root_ca.cert", "aa.cert", "at1.cert", "at2.cert"]
            .iter()
            .map(|f| fs::read(dir.join(f)).unwrap())
            .collect();

        let issued = extend_chain(&opts(
            &dir,
            3,
            true,
            Some(DENM_SSP_ALL_CAUSE_CODES.to_vec()),
        ));
        assert_eq!(issued, Ok(vec![3, 4, 5]));
        assert_eq!(existing_at_indices(&dir), vec![1, 2, 3, 4, 5]);
        for (f, bytes) in ["root_ca.cert", "aa.cert", "at1.cert", "at2.cert"]
            .iter()
            .zip(&before)
        {
            assert_eq!(&fs::read(dir.join(f)).unwrap(), bytes, "{f} changed");
        }
        // The new ATs verify against the original AA and can sign DENMs.
        let aa_bytes = fs::read(dir.join("aa.cert")).unwrap();
        let root = Certificate::from_bytes(&fs::read(dir.join("root_ca.cert")).unwrap(), None);
        let aa = Certificate::from_bytes(&aa_bytes, Some(root));
        let backend = EcdsaBackend::new();
        for k in 3..=5 {
            let at = Certificate::from_bytes(
                &fs::read(dir.join(format!("at{k}.cert"))).unwrap(),
                Some(aa.clone()),
            );
            assert!(at.verify(&backend), "AT{k} does not verify against the AA");
            assert!(sign_service(&dir, k)
                .try_sign_request(&denm_request())
                .is_ok());
        }
        remove_chain(&dir);
    }

    #[test]
    fn extend_without_chain_fails() {
        let dir = fresh_dir("empty");
        assert!(extend_chain(&opts(&dir, 1, true, None)).is_err());
        remove_chain(&dir);
    }
}

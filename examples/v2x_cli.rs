// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! V2X CLI — comprehensive V2X node example (raw Ethernet link layer)
//!
//! Instantiates a full V2X stack with all available facilities services
//! (CAM, VAM, DENM), configured by a TOML file (`--config`), command-line
//! flags, or both (the flags override the file):
//!
//! - **Sending**: transmit CAMs or VAMs (or run receive-only)
//! - **Security**: ETSI TS 103 097 signing and verification, with static
//!   certificates or certificates from an ETSI TS 102 941 PKI
//! - **Position and time**: a PoTi entity (ETSI EN 302 890-2) fed by gpsd TPV
//!   reports, a fixed position or a simulated track; CAM, VAM, GeoNetworking
//!   (and the security header's generationLocation), DEN keep-alive and the LDM
//!   take its states
//! - **Station**: type, identifier, MAC address and size; GeoNetworking MIB
//!   values, traffic classes and PoTi limits
//! - **Link layer**: raw Ethernet (see `v2x_cli_cv2x` for the C-V2X variant)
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
//! # A station described by a file (see examples/config/):
//! sudo cargo run --example v2x_cli -- --config examples/config/cam_static_security.toml
//!
//! # The same, on another interface:
//! sudo cargo run --example v2x_cli -- --config examples/config/cam_static_security.toml -i eth1
//!
//! # Send VAMs using real GPS:
//! sudo cargo run --example v2x_cli -- -i wlan0 --send vam --gpsd 127.0.0.1:2947
//!
//! # The configuration as TOML (defaults, file and flags):
//! cargo run --example v2x_cli -- --send cam --security --print-config
//! ```
//!
//! # Help
//! ```text
//! cargo run --example v2x_cli -- --help
//! ```

#[path = "common/mod.rs"]
mod common;

use std::env;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use rustflexstack::geonet::mib::GnIfType;
use rustflexstack::link_layer::raw_link_layer::RawLinkLayer;

use common::config::{help, parse_args, Cli, Command, SecurityMode};
use common::station::{print_banner, Station};

const SUMMARY: &str = "comprehensive V2X node (raw Ethernet link layer)";

const EXAMPLES: &str = r#"    # Receive-only on loopback:
    sudo v2x_cli

    # A station described by a file, on another interface:
    sudo v2x_cli --config examples/config/cam_static_security.toml -i eth1

    # Send CAMs with static security on eth0:
    sudo v2x_cli -i eth0 --send cam --security --at 1

    # Send CAMs with PKI certificates on eth0 (the first run creates the canonical key
    # and prints the registration command for the EA; register it, then run again):
    sudo v2x_cli -i eth0 --send cam --pki --ea-url http://localhost:8080/ea/v1/enrolment \
        --aa-url http://localhost:8081/aa/v1/authorization

    # Send VAMs using real GPS:
    sudo v2x_cli -i wlan0 --send vam --gpsd 127.0.0.1:2947

    # A roadside unit at a fixed position:
    sudo v2x_cli --config examples/config/rsu_static.toml
"#;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cfg = match parse_args(&args, Cli::ItsG5) {
        Ok(Command::Run(cfg)) => cfg,
        Ok(Command::PrintConfig(cfg)) => {
            print!("{}", cfg.to_toml());
            return;
        }
        Ok(Command::Help) => {
            eprint!("{}", help(Cli::ItsG5, SUMMARY, EXAMPLES));
            return;
        }
        Err(e) => {
            eprintln!("{e}\n\nSee v2x_cli --help");
            std::process::exit(1);
        }
    };

    print_banner(&cfg, Cli::ItsG5);
    let (station, ends) = Station::build(&cfg, 0xF0, Some(GnIfType::ItsG5));

    // ── Raw Ethernet link layer ──────────────────────────────────────────
    let mut raw_ll = RawLinkLayer::new(ends.to_gn, ends.from_gn, cfg.interface(), station.mac);
    if cfg.security.mode == SecurityMode::None {
        // Unicast forwarding steps to the next hop's MAC address (TS 103 836-4-1
        // clause E.2). With security, every GN-PDU goes through the sign middleware.
        let (unicast_tx, unicast_rx) = mpsc::channel();
        station.gn_handle.set_unicast_sender(unicast_tx);
        raw_ll = raw_ll.with_unicast_receiver(unicast_rx);
    }
    // ETSI TS 103 836-4-2 clause 6.1: over ITS-G5 the MID is the interface MAC address
    assert!(
        station
            .mib
            .media_dependent_address_ok(Some(raw_ll.media_dependent_mid())),
        "itsGnLocalGnAddr MID must be the MAC address of the link layer"
    );
    raw_ll.start();

    // Runs until the process is interrupted.
    station.run(&cfg, &AtomicBool::new(true));
}

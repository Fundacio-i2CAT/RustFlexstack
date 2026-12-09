// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! V2X CLI — comprehensive V2X node example (C-V2X link layer)
//!
//! Identical to `v2x_cli` but uses the C-V2X radio link layer instead of
//! raw Ethernet.  CAMs are transmitted via the SPS (Semi-Persistent
//! Scheduling) flow; DENMs and VAMs use the event-driven flow.  The C-V2X
//! radio manages its own interface — no network interface argument is
//! required.
//!
//! The configuration is the one of `v2x_cli` (a TOML file with `--config`,
//! flags overriding it), without `[link]` and with `[cv2x]`, the CAM SPS
//! reservation.
//!
//! This variant includes graceful Ctrl+C shutdown to properly close C-V2X
//! TX/RX flows.
//!
//! Position and time come from a PoTi entity (ETSI EN 302 890-2) fed by gpsd
//! TPV reports, a fixed position or a simulated track; CAM, VAM,
//! GeoNetworking (and the security header's generationLocation), DEN
//! keep-alive and the LDM take its states, as in `v2x_cli`.
//!
//! # Running
//! ```text
//! # Receive all message types:
//! ./v2x_cli_cv2x
//!
//! # A station described by a file:
//! ./v2x_cli_cv2x --config cv2x_cam_gpsd.toml
//!
//! # Send CAMs with real GPS and security:
//! ./v2x_cli_cv2x --send cam --gpsd --security --at 1
//!
//! # Send VAMs from a simulated track:
//! ./v2x_cli_cv2x --send vam --lat 41.386 --lon 2.112
//! ```
//!
//! # Help
//! ```text
//! ./v2x_cli_cv2x --help
//! ```

#[path = "common/mod.rs"]
mod common;

use std::env;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rustflexstack::link_layer::cv2x_flow::default_flow;
use rustflexstack::link_layer::cv2x_link_layer::Cv2xLinkLayer;

use common::config::{help, parse_args, Cli, Command};
use common::station::{print_banner, Station};

const SUMMARY: &str = "comprehensive V2X node (C-V2X link layer)";

const EXAMPLES: &str = r#"    # Receive-only:
    v2x_cli_cv2x

    # A station described by a file:
    v2x_cli_cv2x --config cv2x_cam_gpsd.toml

    # Send CAMs with static security:
    v2x_cli_cv2x --send cam --security --at 1

    # Send CAMs with PKI certificates (the first run creates the canonical key
    # and prints the registration command for the EA; register it, then run again):
    v2x_cli_cv2x --send cam --pki --ea-url http://localhost:8080/ea/v1/enrolment \
        --aa-url http://localhost:8081/aa/v1/authorization

    # Send VAMs using real GPS:
    v2x_cli_cv2x --send vam --gpsd 127.0.0.1:2947
"#;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cfg = match parse_args(&args, Cli::Cv2x) {
        Ok(Command::Run(cfg)) => cfg,
        Ok(Command::PrintConfig(cfg)) => {
            print!("{}", cfg.to_toml());
            return;
        }
        Ok(Command::Help) => {
            eprint!("{}", help(Cli::Cv2x, SUMMARY, EXAMPLES));
            return;
        }
        Err(e) => {
            eprintln!("{e}\n\nSee v2x_cli_cv2x --help");
            std::process::exit(1);
        }
    };

    print_banner(&cfg, Cli::Cv2x);
    let (station, ends) = Station::build(&cfg, 0xF1, None);

    // ── C-V2X link layer: CAMs on the SPS flow, at the CAM priority ─────
    let cv2x_ll =
        Cv2xLinkLayer::with_config(ends.to_gn, ends.from_gn, cfg.sps_config(), default_flow);
    let (stop_flag, ll_rx_join, ll_tx_join) = cv2x_ll.start();

    // ── Ctrl+C handler ───────────────────────────────────────────────────
    let running = Arc::new(AtomicBool::new(true));
    {
        let running = Arc::clone(&running);
        let stop_flag = Arc::clone(&stop_flag);
        ctrlc::set_handler(move || {
            eprintln!("\nterminating");
            running.store(false, Ordering::SeqCst);
            stop_flag.store(true, Ordering::SeqCst);
        })
        .expect("Failed to set Ctrl+C handler");
    }

    station.run(&cfg, &running);

    // ── Graceful shutdown ────────────────────────────────────────────────
    eprintln!("tearing down C-V2X flows...");
    let _ = ll_rx_join.join();
    let _ = ll_tx_join.join();
    eprintln!("shutdown complete");
}

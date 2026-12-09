// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! C-V2X link layer for GeoNetworking.
//!
//! [`Cv2xLinkLayer`] uses the Qualcomm Telematics SDK (via
//! [`super::cv2x_ffi`]) to send and receive GeoNetworking packets over C-V2X
//! hardware (Cohda MKx, or any Qualcomm 9150 C-V2X chipset).
//!
//! # Two TX flows
//!
//! The C-V2X radio exposes two kinds of transmit flow:
//!
//! | Flow | Scheduling | Typical use |
//! |------|-----------|-------------|
//! | **SPS** (Semi-Persistent Scheduling) | Reserved periodic bandwidth | CAMs — predictable latency |
//! | **Event** | Contention-based, best-effort | DENMs, VAMs, LS — sporadic |
//!
//! The flow and the priority of each packet follow
//! [`super::cv2x_flow`] (the same policy as the Python `PythonCV2XLinkLayer`):
//!
//! - CAMs (BTP port 2001) take the SPS flow, whose reservation is the
//!   largest CAM the stack sends (522 octets with the Non-IP Type) every
//!   100 ms, at the PPPP of the CAM traffic class ([`Cv2xSpsConfig`]);
//! - every other packet (DENM, VAM, CPM, ...) takes the event flow;
//! - each packet carries the IPv6 Traffic Class of its PPPP = TC ID + 1
//!   (ETSI TS 103 836-4-3 Table 3), which sets the event flow priority.
//!
//! The traffic class and BTP port are read inside the IEEE 1609.2 signed data
//! when the packet is secured. A custom classifier can be supplied at
//! construction time.
//!
//! # Non-IP Type header
//!
//! Every frame on the Qualcomm non-IP C-V2X interface starts with the one-octet
//! Non-IP Type header (3GPP TS 24.334 11.5), set to 3, the ETSI-ITS V2X message
//! family (TS 24.386 7.1; ETSI TS 103 836-4-3 6.1). It is added on TX. On RX,
//! only frames of type 3 are delivered to GeoNetworking, without the header
//! (TS 103 836-4-3 6.2). This matches the Python `PythonCV2XLinkLayer`.
//!
//! # Concurrency design
//!
//! Mirrors [`super::raw_link_layer::RawLinkLayer`]:
//!
//! ```text
//!   C-V2X Radio ──RX──► rx_thread ──Sender<Vec<u8>>──► GeoNetworking router
//!   C-V2X Radio ◄─TX──  tx_thread ◄──Receiver<Vec<u8>>── GeoNetworking router
//! ```
//!
//! Both threads communicate exclusively through `std::sync::mpsc` channels.

use super::cv2x_ffi::Cv2xHandle;
use super::cv2x_flow::{
    default_flow, pppp, telux_priority, tx_decision, Cv2xFlow, Cv2xSpsConfig, GnTxInfo,
};
use super::packet_consts::{strip_non_ip_type, NON_IP_TYPE_ETSI_ITS};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// Non-IP Type header prepended to every C-V2X non-IP frame: the V2X message
/// family ETSI-ITS (3GPP TS 24.334 11.5, TS 24.386 7.1).
const CV2X_PROTOCOL_BYTE: u8 = NON_IP_TYPE_ETSI_ITS;

/// Maximum receive buffer size (matches the C wrapper `BUF_LEN`).
const RX_BUF_LEN: usize = 3000;

// ------------------------------------------------------------------
// Cv2xLinkLayer
// ------------------------------------------------------------------

/// C-V2X link-layer driver for GeoNetworking.
///
/// Construct with [`Cv2xLinkLayer::new`], then call [`Cv2xLinkLayer::start`]
/// to spawn the RX and TX threads.  The struct is consumed by `start` so
/// ownership is clear.
pub struct Cv2xLinkLayer {
    gn_tx: Sender<Vec<u8>>,
    gn_rx: Receiver<Vec<u8>>,
    handle: Cv2xHandle,
    stop_flag: Arc<AtomicBool>,
    sps: Cv2xSpsConfig,
    classifier: fn(&GnTxInfo) -> Cv2xFlow,
}

impl Cv2xLinkLayer {
    /// Create a new `Cv2xLinkLayer` with the default CAM reservation
    /// ([`Cv2xSpsConfig::default`]: CAM TC 2, 100 ms, 522 octets) and flow
    /// choice ([`default_flow`]).
    ///
    /// * `gn_tx` — sender into the GeoNetworking router (radio → GN direction).
    /// * `gn_rx` — receiver from the GeoNetworking router (GN → radio direction).
    ///
    /// Panics if the C-V2X radio stack fails to initialise.
    pub fn new(gn_tx: Sender<Vec<u8>>, gn_rx: Receiver<Vec<u8>>) -> Self {
        Self::with_config(gn_tx, gn_rx, Cv2xSpsConfig::default(), default_flow)
    }

    /// Create a new `Cv2xLinkLayer` with a custom flow classifier.
    pub fn with_classifier(
        gn_tx: Sender<Vec<u8>>,
        gn_rx: Receiver<Vec<u8>>,
        classifier: fn(&GnTxInfo) -> Cv2xFlow,
    ) -> Self {
        Self::with_config(gn_tx, gn_rx, Cv2xSpsConfig::default(), classifier)
    }

    /// Create a new `Cv2xLinkLayer` with the CAM reservation `sps` (set
    /// `cam_traffic_class_id` to the CA Basic Service traffic class) and the
    /// flow classifier `classifier`.
    ///
    /// Panics if the C-V2X radio stack fails to initialise.
    pub fn with_config(
        gn_tx: Sender<Vec<u8>>,
        gn_rx: Receiver<Vec<u8>>,
        sps: Cv2xSpsConfig,
        classifier: fn(&GnTxInfo) -> Cv2xFlow,
    ) -> Self {
        let handle =
            Cv2xHandle::with_sps_config(&sps).expect("Failed to initialise C-V2X radio stack");
        Cv2xLinkLayer {
            gn_tx,
            gn_rx,
            handle,
            stop_flag: Arc::new(AtomicBool::new(false)),
            sps,
            classifier,
        }
    }

    /// Return a clone of the stop flag so the caller can signal shutdown.
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    /// Consume `self` and start the RX and TX background threads.
    ///
    /// Returns `(stop_flag, rx_join, tx_join)`.  To shut down gracefully:
    ///
    /// 1. Set `stop_flag` to `true`.
    /// 2. Drop the `gn_to_ll_rx` sender so the TX channel closes.
    /// 3. Join both handles — this ensures `Cv2xHandle::drop()` runs and
    ///    the SDK closes all flows / QCMAP resources.
    pub fn start(self) -> (Arc<AtomicBool>, JoinHandle<()>, JoinHandle<()>) {
        let Cv2xLinkLayer {
            gn_tx,
            gn_rx,
            handle,
            stop_flag,
            sps,
            classifier,
        } = self;

        // We need the handle accessible from both threads.  Since the C
        // handle's SPS-send, event-send, and receive operate on independent
        // socket FDs, sharing through an Arc is safe.
        let handle = Arc::new(handle);
        let handle_rx = Arc::clone(&handle);
        let handle_tx = Arc::clone(&handle);
        let stop_flag_rx = Arc::clone(&stop_flag);
        let stop_flag_tx = Arc::clone(&stop_flag);
        let stop_ret = Arc::clone(&stop_flag);

        // ── RX thread: C-V2X radio ──► GeoNetworking ─────────────────────
        let rx_join = thread::spawn(move || {
            // Get the RX socket fd for poll().
            let rx_fd = match handle_rx.rx_sock_fd() {
                Some(fd) => fd,
                None => {
                    eprintln!("[CV2X RX] Failed to get RX socket fd");
                    return;
                }
            };

            let mut buf = vec![0u8; RX_BUF_LEN];

            loop {
                if stop_flag_rx.load(Ordering::Relaxed) {
                    break;
                }

                // poll() with 100 ms timeout so we can check the stop flag.
                let mut pfd = libc::pollfd {
                    fd: rx_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ret = unsafe { libc::poll(&mut pfd, 1, 100) };

                if ret < 0 {
                    // Interrupted or error — just retry after checking stop_flag
                    continue;
                }
                if ret == 0 {
                    // Timeout — loop to check stop_flag
                    continue;
                }

                // Data available
                match handle_rx.receive(&mut buf) {
                    Ok(n) => {
                        // Non-IP Type header: only ETSI-ITS SDUs go to
                        // GeoNetworking (ETSI TS 103 836-4-3 clause 6.2).
                        if let Some(packet) = strip_non_ip_type(&buf[..n]) {
                            let _ = gn_tx.send(packet.to_vec());
                        }
                    }
                    Err(()) => {
                        eprintln!("[CV2X RX] receive error");
                    }
                }
            }

            eprintln!("[CV2X RX] Thread exiting");
        });

        let tx_join = thread::spawn(move || {
            let mut warned_sps_priority = false;
            loop {
                if stop_flag_tx.load(Ordering::Relaxed) {
                    break;
                }
                let gn_payload = match gn_rx.recv_timeout(std::time::Duration::from_millis(100)) {
                    Ok(p) => p,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                };

                // Build the CV2X frame: [0x03] [GN payload]
                let mut frame = Vec::with_capacity(1 + gn_payload.len());
                frame.push(CV2X_PROTOCOL_BYTE);
                frame.extend_from_slice(&gn_payload);

                // Flow and priority of the packet (CAM -> SPS, others -> event).
                let (flow, traffic_class) = tx_decision(&gn_payload, classifier);
                let result = match flow {
                    Cv2xFlow::Sps => {
                        // The modem sends SPS packets at the reservation's
                        // priority, set once at flow creation.
                        if !warned_sps_priority
                            && telux_priority(traffic_class) != sps.telux_priority()
                        {
                            eprintln!(
                                "[CV2X TX] CAM with PPPP {} on an SPS flow reserved at PPPP {}",
                                traffic_class,
                                pppp(sps.cam_traffic_class_id)
                            );
                            warned_sps_priority = true;
                        }
                        handle_tx.send_sps(&frame, traffic_class)
                    }
                    Cv2xFlow::Event => handle_tx.send_event(&frame, traffic_class),
                };

                if result.is_err() {
                    eprintln!("[CV2X TX] Send error ({flow:?})");
                }
            }
            eprintln!("[CV2X TX] Channel closed, thread exiting");
        });

        (stop_ret, rx_join, tx_join)
    }
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

// Flow choice and priorities are tested in `super::cv2x_flow`.

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! VRU Awareness Service — VRU Awareness Basic Service (ETSI TS 103 300-3 V2.3.1).
//!
//! Implements VAM generation and reception on top of the BTP and
//! GeoNetworking layers already present in this crate.
//!
//! # Architecture
//! ```text
//! LocationService ──GpsFix──► VAMTransmissionManagement ──BTPDataRequest──► BTP
//!                                                                            │
//!                              VAMReceptionManagement  ◄──BTPDataIndication──┘
//!                                      │
//!                               Sender<Vam>  ──►  application (Receiver<Vam>)
//! ```
//!
//! # Quick start
//! ```no_run
//! use rustflexstack::btp::router::Router as BTPRouter;
//! use rustflexstack::geonet::mib::Mib;
//! use rustflexstack::facilities::vru_awareness_service::{
//!     VruAwarenessService, DeviceData,
//! };
//! use rustflexstack::facilities::location_service::LocationService;
//!
//! let mib = Mib::new();
//! let (btp_handle, _) = BTPRouter::spawn(mib);
//! let mut loc_svc = LocationService::new();
//!
//! let (vru_svc, vam_rx) =
//!     VruAwarenessService::new(btp_handle, DeviceData::default());
//! vru_svc.start(loc_svc.subscribe());
//!
//! while let Ok(vam) = vam_rx.recv() {
//!     println!("VAM from station {}", vam.header.0.station_id.0);
//! }
//! ```

pub mod vam_bindings;
pub mod vam_coder;
pub mod vam_poti;
pub mod vam_reception;
pub mod vam_transmission;

pub use vam_coder::{Vam, VamCoder};
pub use vam_reception::VAMReceptionManagement;
pub use vam_transmission::{DeviceData, VAMTransmissionManagement, P_VAM_TRAFFIC_CLASS_ID};

use crate::btp::router::BTPRouterHandle;
use crate::facilities::location_service::GpsFix;
use crate::geonet::service_access_point::TrafficClass;
use std::sync::mpsc::{self, Receiver, Sender};

/// Top-level VRU Awareness Service.
///
/// Mirrors `VRUAwarenessService` in
/// `flexstack/facilities/vru_awareness_service/vru_awareness_service.py`.
///
/// Create with [`new`](Self::new), then call [`start`](Self::start) once the
/// GPS channel wiring is ready.
pub struct VruAwarenessService {
    btp_handle: BTPRouterHandle,
    device_data: DeviceData,
    /// GN traffic class of the VAMs (default [`P_VAM_TRAFFIC_CLASS_ID`], the
    /// class of the CAMs).
    traffic_class: TrafficClass,
    /// Reception management writes decoded VAMs into this sender.
    vam_tx: Sender<Vam>,
}

impl VruAwarenessService {
    /// Create a new VRU Awareness Service.
    ///
    /// Returns `(service, vam_receiver)`.  Hold `vam_receiver` to consume
    /// decoded incoming VAMs.  Call [`start`](Self::start) with a GPS fix
    /// receiver to begin transmitting and receiving.
    pub fn new(btp_handle: BTPRouterHandle, device_data: DeviceData) -> (Self, Receiver<Vam>) {
        let (vam_tx, vam_rx) = mpsc::channel::<Vam>();
        let svc = VruAwarenessService {
            btp_handle,
            device_data,
            traffic_class: TrafficClass::with_tc_id(P_VAM_TRAFFIC_CLASS_ID),
            vam_tx,
        };
        (svc, vam_rx)
    }

    /// Set the GN traffic class of the VAMs (before [`Self::start`]). On
    /// ITS-G5 it selects the EDCA access category (ETSI TS 103 836-4-2 Table 4).
    pub fn set_traffic_class(&mut self, traffic_class: TrafficClass) {
        self.traffic_class = traffic_class;
    }

    /// GN traffic class of the VAMs.
    pub fn traffic_class(&self) -> TrafficClass {
        self.traffic_class
    }

    /// Spawn the transmission and reception management threads.
    ///
    /// * `gps_rx` — a `Receiver<GpsFix>` from [`LocationService::subscribe`].
    ///
    /// The reception thread registers BTP port 2018 immediately.
    /// The transmission thread starts producing VAMs as soon as fixes arrive.
    pub fn start(self, gps_rx: Receiver<GpsFix>) {
        let coder = VamCoder::new();
        VAMReceptionManagement::spawn(self.btp_handle.clone(), coder.clone(), self.vam_tx);
        VAMTransmissionManagement::spawn(
            self.btp_handle,
            coder,
            self.device_data,
            self.traffic_class,
            gps_rx,
        );
    }

    /// [`Self::start`] with the position and time from the PoTi entity (ETSI EN
    /// 302 890-2 5.5.5): `poti_rx` from [`crate::facilities::poti::Poti::subscribe`].
    pub fn start_with_poti(self, poti_rx: Receiver<crate::facilities::poti::KinematicState>) {
        let coder = VamCoder::new();
        VAMReceptionManagement::spawn(self.btp_handle.clone(), coder.clone(), self.vam_tx);
        VAMTransmissionManagement::spawn_with_poti(
            self.btp_handle,
            coder,
            self.device_data,
            self.traffic_class,
            poti_rx,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geonet::mib::Mib;
    use std::time::Duration;

    /// VAMs carry the configured GN traffic class; by default the class of the
    /// CAMs (TC ID 2).
    #[test]
    fn vams_carry_the_configured_traffic_class() {
        for tc in [None, Some(TrafficClass::with_tc_id(3))] {
            let (btp, gn_rx) = crate::btp::router::Router::spawn(Mib::new());
            let (mut svc, _vam_rx) = VruAwarenessService::new(btp, DeviceData::default());
            if let Some(tc) = tc {
                svc.set_traffic_class(tc);
            }
            let expected = svc.traffic_class();
            let (fix_tx, fix_rx) = mpsc::channel();
            svc.start(fix_rx);
            fix_tx
                .send(GpsFix {
                    latitude: 41.39,
                    longitude: 2.11,
                    ..GpsFix::default()
                })
                .unwrap();
            let request = gn_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("first VAM");
            assert_eq!(request.traffic_class, expected);
            assert_eq!(
                expected.tc_id,
                tc.map_or(
                    crate::facilities::ca_basic_service::P_CAM_TRAFFIC_CLASS_ID,
                    |t| t.tc_id
                )
            );
            drop(fix_tx); // the transmission thread ends
        }
    }
}

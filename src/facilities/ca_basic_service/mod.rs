// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! CA Basic Service — Cooperative Awareness Basic Service (ETSI TS 103 900 V2.3.1).
//!
//! Implements CAM generation and reception on top of the BTP and
//! GeoNetworking layers already present in this crate.
//!
//! # Architecture
//! ```text
//! LocationService ──GpsFix──► CAMTransmissionManagement ──BTPDataRequest──► BTP
//!                                                                              │
//!                              CAMReceptionManagement  ◄──BTPDataIndication──┘
//!                                      │
//!                               Sender<Cam>  ──►  application (Receiver<Cam>)
//! ```
//!
//! # Quick start
//! ```no_run
//! use rustflexstack::btp::router::Router as BTPRouter;
//! use rustflexstack::geonet::mib::Mib;
//! use rustflexstack::facilities::ca_basic_service::{
//!     CooperativeAwarenessBasicService, VehicleData,
//! };
//! use rustflexstack::facilities::location_service::LocationService;
//!
//! let mib = Mib::new();
//! let (btp_handle, _) = BTPRouter::spawn(mib);
//! let mut loc_svc = LocationService::new();
//!
//! let (ca_svc, cam_rx) =
//!     CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), None);
//! ca_svc.start(loc_svc.subscribe());
//!
//! while let Ok(cam) = cam_rx.recv() {
//!     println!("CAM from station {}", cam.header.station_id.0);
//! }
//! ```

pub mod cam_bindings;
pub mod cam_coder;
pub mod cam_ldm_adaptation;
pub mod cam_poti;
pub mod cam_reception;
pub mod cam_ssp;
pub mod cam_transmission;

pub use cam_coder::{Cam, CamCoder};
pub use cam_ldm_adaptation::{CABasicServiceLDM, CaBasicServiceLdm};
pub use cam_reception::CAMReceptionManagement;
pub use cam_transmission::{
    create_altitude_confidence, create_heading_confidence, create_position_confidence, haversine_m,
    CAMTransmissionManagement, CooperativeAwarenessMessage, VehicleData, N_GEN_CAM_DEFAULT,
    P_CAM_TRAFFIC_CLASS_ID, TWO_WHEELER_STATION_TYPES, T_CHECK_CAM_GEN_MS, T_GEN_CAM_DCC_MS,
    T_GEN_CAM_LF_MS, T_GEN_CAM_MAX_MS, T_GEN_CAM_MIN_MS, T_GEN_CAM_SPECIAL_MS, T_GEN_CAM_VLF_MS,
};

use crate::btp::router::BTPRouterHandle;
use crate::btp::service_access_point::BTPDataIndication;
use crate::facilities::local_dynamic_map::LdmHandle;
use crate::facilities::location_service::GpsFix;
use rand::Rng;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// Top-level Cooperative Awareness Basic Service.
///
/// Mirrors `CooperativeAwarenessBasicService` in
/// `flexstack/facilities/ca_basic_service/ca_basic_service.py`.
///
/// Create with [`new`](Self::new), then call [`start`](Self::start) once the
/// GPS channel wiring is ready. Call [`stop`](Self::stop) to deactivate the service.
pub struct CooperativeAwarenessBasicService {
    pub cam_coder: CamCoder,
    pub cam_transmission_management: CAMTransmissionManagement,
    pub cam_reception_management: CAMReceptionManagement,
    pub ca_basic_service_ldm: Option<CABasicServiceLDM>,
}

/// Reception side of a driven CA service ([`CooperativeAwarenessBasicService::start_driven`]).
pub struct CaReception {
    crm: cam_reception::CAMReceptionManagement,
    ind_rx: Receiver<BTPDataIndication>,
}

impl CaReception {
    /// Process every CAM indication received so far (decoding, LDM, application
    /// callbacks, the CAM channel); returns how many were processed.
    pub fn process_pending(&self) -> usize {
        let mut n = 0;
        while let Ok(indication) = self.ind_rx.try_recv() {
            let _ = self.crm.reception_callback(&indication);
            n += 1;
        }
        n
    }
}

impl CooperativeAwarenessBasicService {
    /// Create a new CA Basic Service.
    ///
    /// Returns `(service, cam_receiver)`. Hold `cam_receiver` to consume
    /// decoded incoming CAMs. Call [`start`](Self::start) with a GPS fix
    /// receiver to begin transmitting and receiving.
    ///
    /// Pass `Some(ldm_handle)` to have received and transmitted CAMs inserted
    /// into the LDM automatically.
    pub fn new(
        btp_handle: BTPRouterHandle,
        vehicle_data: VehicleData,
        ldm: Option<LdmHandle>,
    ) -> (Self, Receiver<Cam>) {
        let cam_coder = CamCoder::new();
        let ca_basic_service_ldm = ldm.map(|l| CABasicServiceLDM::new(l, 5));
        let (cam_tx, cam_rx) = mpsc::channel::<Cam>();

        let cam_reception_management = CAMReceptionManagement::new_with_channel(
            btp_handle.clone(),
            cam_coder.clone(),
            ca_basic_service_ldm.clone(),
            cam_tx,
        );

        let cam_transmission_management = CAMTransmissionManagement::new(
            btp_handle,
            cam_coder.clone(),
            vehicle_data,
            ca_basic_service_ldm.clone(),
        );

        let svc = CooperativeAwarenessBasicService {
            cam_coder,
            cam_transmission_management,
            cam_reception_management,
            ca_basic_service_ldm,
        };

        (svc, cam_rx)
    }

    /// Activate the CA service (§5.3.1 (CA_Activation)).
    ///
    /// Spawns the transmission and reception management background worker threads.
    /// * `gps_rx` — a `Receiver<GpsFix>` from [`LocationService::subscribe`](crate::facilities::location_service::LocationService::subscribe).
    ///
    /// Deprecated input: prefer [`Self::start_with_poti`].
    pub fn start(&self, gps_rx: Receiver<GpsFix>) {
        self.start_with(gps_rx, |ctm, fix| ctm.location_service_callback(fix));
    }

    /// Activate the CA service with its position and time from the PoTi entity
    /// (ETSI EN 302 890-2 5.5.5): `poti_rx` from [`crate::facilities::poti::Poti::subscribe`].
    /// CAMs carry the reference position, time and 95 % confidences of the states.
    pub fn start_with_poti(&self, poti_rx: Receiver<crate::facilities::poti::KinematicState>) {
        self.start_with(poti_rx, |ctm, state| ctm.poti_callback(state));
    }

    fn start_with<T: Send + 'static>(
        &self,
        input_rx: Receiver<T>,
        on_input: fn(&cam_transmission::CAMTransmissionManagement, T),
    ) {
        self.cam_transmission_management.start();

        // 1. Reception thread: register BTP port 2001
        let btp_handle = self.cam_reception_management.btp_handle.clone();
        let crm = self.cam_reception_management.clone();
        let (ind_tx, ind_rx) = mpsc::channel::<BTPDataIndication>();
        btp_handle.register_port(2001, ind_tx);

        thread::spawn(move || {
            while let Ok(indication) = ind_rx.recv() {
                let _ = crm.reception_callback(&indication);
            }
        });

        // 2. Transmission thread: drains position inputs and evaluates conditions
        let ctm = self.cam_transmission_management.clone();
        thread::spawn(move || {
            let initial_delay =
                Duration::from_millis(rand::thread_rng().gen_range(0..T_CHECK_CAM_GEN_MS));
            thread::sleep(initial_delay);

            loop {
                if !ctm.is_active() {
                    break;
                }
                let deadline = Instant::now() + Duration::from_millis(T_CHECK_CAM_GEN_MS);
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match input_rx.recv_timeout(remaining) {
                        Ok(input) => on_input(&ctm, input),
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => {
                            return;
                        }
                    }
                }

                let now_ms = crate::security::time_service::unix_time_ms();

                let _ = ctm.evaluate_and_maybe_send(now_ms);
            }
        });
    }

    /// Activate the CA service driven by its owner instead of threads
    /// (discrete-event simulation, tests). No reception or T_CheckCamGen thread
    /// is started: the owner feeds position and time with
    /// [`cam_transmission::CAMTransmissionManagement::poti_callback`], calls
    /// [`Self::check_cam_generation`] at every T_CheckCamGen expiry on its own
    /// clock (Annex B.2.4; step 1: the first expiry after a random delay in
    /// [0, T_CheckCamGen)) and [`CaReception::process_pending`] to process the
    /// CAMs received on BTP port 2001.
    pub fn start_driven(&self) -> CaReception {
        self.cam_transmission_management.start();
        let (ind_tx, ind_rx) = mpsc::channel::<BTPDataIndication>();
        self.cam_reception_management
            .btp_handle
            .register_port(2001, ind_tx);
        CaReception {
            crm: self.cam_reception_management.clone(),
            ind_rx,
        }
    }

    /// T_CheckCamGen expiry at `now_ms` (Unix ms, the clock of the stack's time
    /// source): evaluate the generation conditions of §6.1.2 and send a CAM
    /// when one holds (Annex B.2.4 steps 2–7). `None` when no CAM was sent or
    /// the service is not active. Used with [`Self::start_driven`].
    pub fn check_cam_generation(&self, now_ms: u64) -> Option<Cam> {
        if !self.cam_transmission_management.is_active() {
            return None;
        }
        self.cam_transmission_management
            .evaluate_and_maybe_send(now_ms)
    }

    /// Deactivate the CA service (§5.3.1 (CA_Activation)).
    ///
    /// Stops CAM transmission.
    pub fn stop(&self) {
        self.cam_transmission_management.stop();
    }

    /// Set T_GenCam_DCC (§6.1.2) on the transmission management, clamped to
    /// [T_GenCamMin, T_GenCamMax]. Intended as a
    /// [`DccEntity`](crate::management::DccEntity) listener target.
    /// Update the latest in-vehicle data (ETSI TS 103 900 §5.2, §7.1): the
    /// next CAM carries the new values. See
    /// [`CAMTransmissionManagement::update_in_vehicle_data`].
    pub fn update_in_vehicle_data(
        &self,
        update: impl FnOnce(&mut cam_transmission::InVehicleData),
    ) -> Result<cam_transmission::InVehicleData, String> {
        self.cam_transmission_management
            .update_in_vehicle_data(update)
    }

    pub fn set_t_gen_cam_dcc(&self, t_gen_cam_dcc_ms: u64) {
        self.cam_transmission_management
            .set_t_gen_cam_dcc(t_gen_cam_dcc_ms);
    }

    /// Set the GN traffic class of the CAMs (default TC ID 2,
    /// [`P_CAM_TRAFFIC_CLASS_ID`](cam_transmission::P_CAM_TRAFFIC_CLASS_ID)).
    /// On ITS-G5 it selects the EDCA access category (ETSI TS 103 836-4-2
    /// Table 4); on C-V2X the PPPP (TC ID + 1).
    pub fn set_traffic_class(
        &self,
        traffic_class: crate::geonet::service_access_point::TrafficClass,
    ) {
        self.cam_transmission_management
            .set_traffic_class(traffic_class);
    }

    /// GN traffic class of the CAMs.
    pub fn traffic_class(&self) -> crate::geonet::service_access_point::TrafficClass {
        self.cam_transmission_management.traffic_class()
    }

    /// Update position fix directly via the location service callback (§6.1.2).
    pub fn location_service_callback(&self, fix: GpsFix) {
        self.cam_transmission_management
            .location_service_callback(fix);
    }

    /// Register an application callback for received CAMs (CA_DataProvision — §5.3.1).
    pub fn add_application_callback<F>(&self, callback: F)
    where
        F: Fn(&Cam, u64) + Send + Sync + 'static,
    {
        self.cam_reception_management
            .add_application_callback(callback);
    }
}

#[cfg(test)]
pub(crate) mod conformance;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facilities::local_dynamic_map::LdmFacility;
    use crate::geonet::mib::Mib;

    #[test]
    fn test_ca_basic_service_init() {
        let (btp_handle, _) = crate::btp::router::Router::spawn(Mib::new());
        let (service, _cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), None);

        assert!(!service.cam_transmission_management.is_active());
        assert!(service.ca_basic_service_ldm.is_none());
    }

    #[test]
    fn test_ca_basic_service_with_ldm() {
        let (btp_handle, _) = crate::btp::router::Router::spawn(Mib::new());
        let ldm = LdmFacility::new(415_520_000, 21_340_000, 5_000.0);
        let (service, _cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), Some(ldm));

        assert!(service.ca_basic_service_ldm.is_some());
    }

    /// Driven CA service (no threads): CAMs are generated only at the owner's
    /// T_CheckCamGen expiries, by the §6.1.2 conditions on the owner's clock,
    /// and received CAMs are processed only on `process_pending`.
    #[test]
    fn driven_service_generates_and_receives_on_the_owner_clock() {
        use crate::geonet::service_access_point::{
            GNDataIndication, HeaderSubType, HeaderType, PacketTransportType, TopoBroadcastHST,
            TrafficClass,
        };
        let (mut btp, btp_handle, gn_rx) = crate::btp::router::Router::driven(Mib::new());
        let (service, cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle.clone(), VehicleData::default(), None);
        assert!(service.check_cam_generation(0).is_none(), "inactive");
        let reception = service.start_driven();
        let t0 = 1_796_032_800_250; // the state's time (Unix ms)
        assert!(
            service.check_cam_generation(t0).is_none(),
            "no position yet"
        );
        service
            .cam_transmission_management
            .poti_callback(super::cam_poti::tests::state());

        assert!(
            service.check_cam_generation(t0).is_some(),
            "first CAM at once"
        );
        btp.process_pending();
        let request = gn_rx.try_recv().expect("CAM handed to GN");
        assert_eq!(
            request.traffic_class,
            TrafficClass::with_tc_id(2),
            "default: pCamTrafficClass"
        );
        // Same state, 100 ms later: neither condition 1 (no dynamics change) nor
        // condition 2 (T_GenCam = T_GenCamMax = 1 000 ms) holds.
        assert!(service.check_cam_generation(t0 + 100).is_none());
        assert!(
            service.check_cam_generation(t0 + 1_000).is_some(),
            "T_GenCamMax elapsed"
        );
        service.stop();
        assert!(
            service.check_cam_generation(t0 + 2_000).is_none(),
            "stopped"
        );

        // Reception: the CAM back as an SHB indication on port 2001.
        btp_handle.send_gn_data_indication(GNDataIndication {
            upper_protocol_entity: request.upper_protocol_entity.clone(),
            packet_transport_type: PacketTransportType {
                header_type: HeaderType::Tsb,
                header_sub_type: HeaderSubType::TopoBroadcast(TopoBroadcastHST::SingleHop),
            },
            source_position_vector: crate::geonet::position_vector::LongPositionVector::decode(
                [0u8; 24],
            ),
            traffic_class: TrafficClass {
                scf: false,
                channel_offload: false,
                tc_id: 0,
            },
            destination_area: None,
            destination: None,
            remaining_packet_lifetime: None,
            remaining_hop_limit: None,
            security: None,
            length: request.data.len() as u16,
            data: request.data.clone(),
        });
        btp.process_pending();
        assert!(cam_rx.try_recv().is_err(), "nothing before process_pending");
        assert_eq!(reception.process_pending(), 1);
        let cam = cam_rx.try_recv().expect("CAM delivered");
        assert_eq!(
            cam.cam
                .cam_parameters
                .basic_container
                .reference_position
                .latitude
                .0,
            413_851_000
        );
    }

    #[test]
    fn test_start_and_stop_lifecycle() {
        let (btp_handle, _) = crate::btp::router::Router::spawn(Mib::new());
        let (service, _cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), None);

        let (_gps_tx, gps_rx) = mpsc::channel::<GpsFix>();
        service.start(gps_rx);
        assert!(service.cam_transmission_management.is_active());

        service.stop();
        assert!(!service.cam_transmission_management.is_active());
    }

    #[test]
    fn test_set_t_gen_cam_dcc_reaches_transmission_management() {
        let (btp_handle, _) = crate::btp::router::Router::spawn(Mib::new());
        let (service, _cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), None);
        service.set_t_gen_cam_dcc(400);
        assert_eq!(service.cam_transmission_management.t_gen_cam_dcc(), 400);
    }

    #[test]
    fn test_location_service_callback_available() {
        let (btp_handle, _) = crate::btp::router::Router::spawn(Mib::new());
        let (service, _cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), None);

        let fix = GpsFix {
            latitude: 41.0,
            longitude: 2.0,
            altitude_m: 50.0,
            speed_mps: 10.0,
            heading_deg: 90.0,
            pai: true,
            fix_time_ms: None,
        };
        service.location_service_callback(fix);
        let cached = service
            .cam_transmission_management
            .state
            .lock()
            .unwrap()
            .current_fix;
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().latitude, 41.0);
    }

    /// The CAMs carry the configured GN traffic class.
    #[test]
    fn cams_carry_the_configured_traffic_class() {
        use crate::geonet::service_access_point::TrafficClass;
        let (mut btp, btp_handle, gn_rx) = crate::btp::router::Router::driven(Mib::new());
        let (service, _cam_rx) =
            CooperativeAwarenessBasicService::new(btp_handle, VehicleData::default(), None);
        // Default: pCamTrafficClass of the C2C-CC Basic System Profile
        // (RS_BSP_292), TC ID 2.
        assert_eq!(cam_transmission::P_CAM_TRAFFIC_CLASS_ID, 2);
        assert_eq!(service.traffic_class(), TrafficClass::with_tc_id(2));
        let _reception = service.start_driven();
        service
            .cam_transmission_management
            .poti_callback(super::cam_poti::tests::state());
        assert!(service.check_cam_generation(1_796_032_800_250).is_some());
        btp.process_pending();
        let request = gn_rx.try_recv().expect("CAM handed to GN");
        assert_eq!(request.traffic_class, TrafficClass::with_tc_id(2));
        assert_eq!(request.traffic_class.encode(), 0x02);
        // A configured class replaces it.
        service.set_traffic_class(TrafficClass::with_tc_id(0));
        assert!(
            service.check_cam_generation(1_796_032_801_250).is_some(),
            "T_GenCamMax elapsed"
        );
        btp.process_pending();
        let request = gn_rx.try_recv().expect("CAM handed to GN");
        assert_eq!(request.traffic_class.encode(), 0x00);
    }
}

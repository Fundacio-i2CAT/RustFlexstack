# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-09

### Added
- **Position and Time management (PoTi), ETSI EN 302 890-2** (`facilities::poti`), mirrored in
  FlexStack `flexstack.facilities.poti`:
  - Time (5.4.5 to 5.4.7, 6.3.4): `ItsTimestamp` (TAI µs since the ITS epoch; UTC conversions in
    both directions through a leap-second table, including the inserted second 23:59:60 and ISO 8601
    parsing of gpsd times), its encodings (TimestampIts, GenerationDeltaTime, TST, Time64, Time32,
    with resolution of the wrapped ones), `StationClock` / `SystemClock` with `ClockAccuracy`, and
    `pPoTiMaxTimeDiff` (20 ms, `MaxTimeDiff` for stricter service limits).
  - Entity (5.4.2, 5.5, 6): `Poti` turns position measurements into the kinematic state of reference
    point 0 with 95 % confidences (input level conversion, station clock and lever-arm terms),
    reliability (no fix, stale, clock accuracy, confidence limit), prediction (`state_at`, growing the
    confidences with the speed and heading errors) and subscribers. Reference positions of all
    station types (cars, trailers, trucks, buses, two-wheelers, pedestrians, trams, RSUs) with
    RefPoints and the clause 6.2 provision rules; the antenna → reference point 0 shift follows the
    vehicle orientation (attitude yaw, or the heading reversed when driving backwards).
  - Motion quantities (6.1, 6.3.2.5): `KinematicState.motion` with `Attitude`
    (vehicleOrientationAngle, pitch, roll), `Dynamics` (accelerations and yaw / pitch / roll rates at
    the centre of gravity), `Curvature` (positive left, with its calculation mode), `DriveDirection`
    and their 95 % confidences (`MotionConfidence`). The curvature comes from the source, else yaw
    rate / speed, else the heading change between fixes over mean speed × Δt.
  - Dead reckoning (6.1): `Poti::update_motion(MotionMeasurement)` advances the state with odometry
    speed and yaw rate (constant turn rate; `state_at` also turns at the yaw rate), growing the
    confidences; reliable while the horizontal confidence is at most
    `PotiConfig::max_dead_reckoning_confidence_m` (default 40,93 m, the largest CDD SemiAxisLength)
    and, if set, within `max_dead_reckoning`; then `Unreliability::DeadReckoningLimit`. Without
    motion sensors PoTi does not extrapolate (the last state is `NoFix`).
  - Reactivation (5.4.2 NOTE 2): `Poti::reactivate`; `Unreliability::NotValidated` until
    `PotiConfig::reactivation_fixes` (2) consecutive fresh fixes meet the clock / confidence limits
    and agree with the prediction from the previous one.
  - Management (5.5.3): `Poti::config` / `configure`.
  - Position sources: `PositionSource`, the gpsd TPV source `TpvSource` (`altHAE`; `epx` / `epy` as
    per-axis 95 % by default, `TpvSource::new(level, scale)` per receiver, since gpsd documents
    their certainty as unknown) and `StaticSource` (R-ITS-S or fixed position). `poti::gpsd`
    (`watch`, `feed`, `run`) feeds gpsd to PoTi on a real station, reconnecting when gpsd drops.
  - Station clock (5.4.6): `GnssClock` disciplined by gpsd PPS and TPV time samples (accuracy =
    sample uncertainty + drift × holdover; uncertain, less accurate and outlying samples rejected,
    steps followed after 3 consistent samples; TPV-only samples claim about 250 ms, 20 ms needs PPS);
    `ChronyClock` (host clock disciplined by chrony, accuracy from `chronyc -c tracking` = |offset| +
    root dispersion + ½ root delay); `install_gnss_clock` makes a `GnssClock` the stack's time source.
  - Geodesy (5.4.4, 6.3.3.1): WGS84 distance and exact local tangent plane, vehicle frame ↔ East /
    North ↔ WGS84 (`vehicle_to_east_north`, `to_vehicle_frame`, …), `DeltaPosition`
    (DeltaReferencePosition); `poti::path` (`Waypoint`, `PathStep`, `chained_path`, `PathHistory`).
  - `units`: SI ↔ CDD (ETSI TS 102 894-2) encodings with the CDD rounding rules, including yaw rate,
    acceleration, curvature, drive direction, delta positions and path delta times.
- **Services on PoTi** (EN 302 890-2 5.5): GeoNetworking builds its LPV from PoTi
  (`RouterHandle::update_from_poti`, `Router::update_from_poti_state`) with PAI by the EN 302 636-4-1
  rule (semi-major confidence < itsGnPaiInterval / 2); CA (`start_with_poti`, `poti_callback`) and VA
  (`start_with_poti`) send CAMs / VAMs with the PoTi reference position, time and 95 % confidences,
  and the drive direction, curvature, yaw rate, accelerations (and, in VAMs, orientation and roll
  angle) when the state has them; `DENRequest::from_poti` and `set_ego_position_from_poti`; the
  security header's generationLocation carries the PoTi altitude (IEEE 1609.2-2016 Elevation);
  `LdmFacility::update_area_from_poti`.
- **DENM traces**: the DEN service records the station's trajectory from its PoTi states
  (`recent_trajectory`); `DENRequest.trace` (default: that trajectory up to the detection time)
  becomes the first path of `detectionZonesToEventPosition`, relative to the event position and
  detection time (ETSI TS 103 831 Annex A). It was one point with all offsets unavailable.
- **C-V2X transmit flows by message** (`link_layer::cv2x_flow`; mirrored in FlexStack
  `flexstack.linklayer.cv2x_flow`):
  - CAMs (BTP port 2001) take the SPS flow; DENMs and every other message take the event flow.
    Before, every packet with TC ID 0 (the default of all services) took the SPS flow, DENMs included.
  - The SPS flow reserves `CAM_SPS_RESERVED_BYTES` = 522 octets every 100 ms: the largest CAM the
    stack sends (521, signed with the full AT certificate, low frequency container with its 23-point
    path history) plus the Non-IP Type octet. Before: 3 000 octets.
  - Priority: PPPP = TC ID + 1 (ETSI TS 103 836-4-3 Table 3). The SPS flow is created at the PPPP of
    the CAM traffic class (Telux `Priority` = PPPP - 1); every packet carries the IPv6 Traffic Class
    `v2x_convert_priority_to_traffic_class` gives for its priority. Before: SPS at `PRIORITY_2` and
    traffic class 3 on every packet.
  - The traffic class and BTP port are read inside the IEEE 1609.2 signed data. Before, the TC was
    read at byte 6 of the packet, which in a signed packet is the hash algorithm (always 0).
  - `Cv2xSpsConfig`, `Cv2xLinkLayer::with_config`; `with_classifier` now takes
    `fn(&GnTxInfo) -> Cv2xFlow`. C wrapper: `rfx_cv2x_init_with(rfx_cv2x_config_t*)`, and
    `rfx_cv2x_send_sps` / `rfx_cv2x_send_event` take the traffic class.
- **Non-IP Type header of the C-V2X link layer** (mirrored in FlexStack
  `flexstack.linklayer.non_ip`): `link_layer::packet_consts::{NON_IP_TYPE_ETSI_ITS,
  add_non_ip_type, strip_non_ip_type}`, the one-octet header of 3GPP TS 24.334 11.5 set to the
  ETSI-ITS V2X message family 3 (TS 24.386 7.1). On reception `Cv2xLinkLayer` delivers a frame to
  GeoNetworking only when its Non-IP type is 3 (ETSI TS 103 836-4-3 6.2). Before, the first octet was
  stripped whatever it was.
- **Configurable GN traffic class of the facilities services** (mirrored in FlexStack). On ITS-G5
  the TC ID selects the EDCA access category (ETSI TS 103 836-4-2 Table 4); TS 103 900 / TS 103 831
  leave the priority to the PCI. `TrafficClass::default()` and `TrafficClass::with_tc_id`.
  - CA: `CooperativeAwarenessBasicService::set_traffic_class` / `traffic_class` (and on
    `CAMTransmissionManagement`).
  - VRU: `VruAwarenessService::set_traffic_class` / `traffic_class` (before `start`).
  - DEN: default class for requests without one: `DenConfig::traffic_class`,
    `DecentralizedEnvironmentalNotificationService::set_traffic_class` / `traffic_class`,
    `DenProtocol::default_traffic_class`; a request's own class still wins.
- **Stack time source** (`security::time_service::set_time_source` / `reset_time_source`, mirrors
  FlexStack `TimeService.set_source` / `reset_source`): every clock read of the stack goes through
  `time_service::unix_time_us` (system clock by default): CAM / VAM `generationDeltaTime`, DENM
  `TimestampIts`, CAM reception time, the IEEE 1609.2 `generationTime` and certificate validity /
  freshness, the LDM clock (`now_its_ms`) and the position-vector TST of a fix without acquisition
  time. Lets a simulator or a GNSS-disciplined clock drive the stack's time.
- **Driven (thread-free) entry points**, for owners that run the stack on their own clock
  (discrete-event simulation, tests): every input is processed and every timer fired when the owner
  calls in, at the owner's time; the threaded entry points are unchanged and share the same code.
  - GeoNetworking: `Router::driven` → `DrivenRouter` (`process_pending`, `tick`, `next_deadline`)
    with the router's injectable clock (`set_clock`); `Router::handle_input`.
  - BTP: `Router::driven` → `DrivenBtpRouter` (`process_pending`); `Router::handle_input`.
  - CA: `CooperativeAwarenessBasicService::start_driven` → `CaReception` (`process_pending`) and
    `check_cam_generation(now_ms)`, one T_CheckCamGen expiry (EN 302 637-2 generation conditions with
    T_GenCam_DCC). Mirrors FlexStack `start(driven=True)` / `check_cam_generation`.
  - DEN: `DecentralizedEnvironmentalNotificationService::driven` → `DenReception`
    (`process_pending`) and `next_deadline` (repetition, keep-alive, validity);
    `DENMReceptionManagement::register`. Mirrors FlexStack `next_deadline`.
  - LDM: `LdmFacility::new_driven` (no maintenance thread) and `maintain` (one cycle: expiry, area,
    subscriptions; `LdmMaintenance::run_cycle`). Mirrors FlexStack `LDMFacility.maintain` with the
    "Reactive" LDM.
- `v2x_cli` and `v2x_cli_cv2x` on PoTi: a PoTi entity fed by gpsd (`--gpsd`) or by the simulated
  track; GN (also the security generationLocation), CA / VA, the DEN keep-alive position and the LDM
  centre take its states. New options `--antenna X,Y,Z`, `--gpsd-scale`, `--clock-accuracy-ms`,
  `--chrony` and `--gnss-clock` (installs the GNSS-disciplined clock as the stack's time source).
- `gpsd_error_calibration` example: computes the confidence level and scale of a receiver's gpsd
  error estimates from a static recording on a surveyed point.
- `generate_certificate_chain` example: `--certs-dir`, `--ats N`, `--extend` (add ATs to an existing
  chain), `--denm-ssp HEX` / `--no-denm-ssp`. ATs carry a DENM BitmapSsp granting every cause code
  (ETSI TS 103 831 Table 10, `02FFFFFFFC`), without which the sign service refuses DENMs with a cause
  code.
- **Configuration files for `v2x_cli` and `v2x_cli_cv2x`** (TOML, `--config <FILE>`). Precedence:
  defaults < file < flags; every flag keeps its meaning and has a key in the file (shown in
  `--help`). Beyond the flags, the file sets the station type, `station_id`, MAC address and
  size; the LDM radius; GeoNetworking MIB values (beacon timer, PAI interval, default hop limit
  and packet lifetime, maximum geo-area size, minimum repetition interval); the GN traffic class
  of CAMs, VAMs and DENMs; the PoTi limits (`PotiConfig`); DEN Keep-Alive Forwarding; the CAM
  exterior lights; and, on C-V2X, the CAM SPS period and size, its priority following the CAM
  traffic class. Unknown keys and invalid combinations are errors. `--print-config` prints the
  resulting configuration as TOML. Ready-made stations in `examples/config/`;
  `all_options.toml` lists every key at its default.
- Fixed position source for the CLIs: `position.source = "static"` (`--static LAT,LON[,ALT]`),
  PoTi fed by `StaticSource` at 10 Hz, with the optional survey uncertainty.

### Changed
- CAMs and VAMs default to GN TC ID 2 (`P_CAM_TRAFFIC_CLASS_ID`, `P_VAM_TRAFFIC_CLASS_ID`),
  `pCamTrafficClass` of the C2C-CC Basic System Profile R1.6.8 (RS_BSP_292), both being periodic
  awareness messages: AC_BE on ITS-G5 (ETSI TS 103 836-4-2 Table 4), PPPP 3 on C-V2X
  (TS 103 836-4-3 Table 3). Before: TC 0 (AC_VO, PPPP 1), the most urgent class, which the profile
  leaves to dangerous-situation DENMs. DENMs keep TC 0 by default. The C-V2X CAM reservation
  follows (`Cv2xSpsConfig::default()`, `cv2x_flow::CAM_TRAFFIC_CLASS_ID` = 2); VAMs stay on the
  event flow, now at PPPP 3. Mirrored in FlexStack.
- DEN Keep-Alive Forwarding forwards with the GN traffic class of the received packet
  (`DenProtocol::receive_with_traffic_class`), the default when unknown. Before: TC 0.
- GeoNetworking distances and area function F on WGS84 (ellipsoidal distance, exact local tangent
  plane) instead of a 6 371 km sphere (0,56 % off along a meridian at the equator).
- Legacy gpsd parser: PAI by the EN 302 636-4-1 rule (was `epx`, `epy` ≤ 4 m); altitude from
  `altHAE` (was the deprecated `alt`, mean sea level).
- LDM clock (`now_its_ms`) is TimestampIts (TAI, leap seconds included), as the message timestamps.
  LDM subscription intervals are measured on the stack's time source instead of `Instant`.
- `DENRequest` has new optional fields (`detection_time`, `trace`, event position / altitude /
  speed / heading confidences): struct literals need `..DENRequest::default()`.
- `VAMTransmissionManagement::spawn` takes the traffic class (API change); `spawn_with_poti` is new.
- `v2x_cli` / `v2x_cli_cv2x`: `--at N` accepts any AT index of the certificate directory; every other
  `at<k>.cert` is loaded as a known peer AT. Before: 1 or 2.
- The C-V2X wrapper (`cv2x_ffi/cv2x_wrapper.{h,cpp}`) is shared with the C-V2X link layer library of
  FlexStack, which uses the same firmware detection.
- `v2x_cli` and `v2x_cli_cv2x` share their code (`examples/common/`); `v2x_cli_cv2x` gains
  `--canonical-key` / `--its-id`, the canonical key pair flow of `v2x_cli` and its default EA /
  AA access points (`/ea/v1/enrolment`, `/aa/v1/authorization`). Before, it registered with an
  itsId derived from the MAC address and posted to the server roots.
- The CAMs of the CLIs carry the station type and size (passenger car, 4.5 m × 1.8 m by
  default). Before: stationType unknown (0) and the vehicle length and width unavailable.
- The CLIs reject a roadside unit sending CAMs (no RSU container in the CA basic service), VAMs
  from a station that is not a VRU, and `--clock-accuracy-ms` with `--chrony` or `--gnss-clock`.

### Deprecated
- `GpsFix`, `LocationService` and `GpsdLocationService`: use PoTi (`TpvSource`, `poti::gpsd`). They
  remain as adapters and will be removed in a later version.

### Fixed
- C-V2X firmware detection: `build.rs` chooses the Telux API from the symbols that
  `TELUX_LIB_DIR/libtelux_cv2x.so` exports (dynamic symbol table, read without external tools), then
  from the headers when no library is given. Firmware 20 exports `getCv2xRadioManager(cb)` only from
  `Cv2xFactoryImpl`, which its headers do not declare: built with unmodified firmware 20 headers, the
  wrapper called `Cv2xFactory::getCv2xRadioManager(cb)`, which firmware 20 does not export.
  `cv2x_wrapper.cpp` now declares `Cv2xFactoryImpl` itself unless the headers do
  (`TELUX_HEADER_HAS_FACTORY_IMPL`), and includes `<thread>` and `<chrono>`, which the legacy-factory
  build needs.
- CAM path history: PathPoints were offsets from the current position (and times from now) instead
  of chained offsets (first from the reference position, each next from the previous point); times
  are now the positions' acquisition times. FlexStack too.
- IEEE 1609.2 `generationLocation` without altitude: the last altitude PoTi reported (a 2D fix keeps
  it), before any 0 m above the ellipsoid (`units::ELEVATION_NO_ALTITUDE` = 4095), instead of 0xF000,
  which IEEE 1609.2-2016 reads as +5 734,5 m. FlexStack too.

### Known issues
- A GeoBroadcast whose area exceeds `itsGnMaxGeoAreaSize` (10 km²) is refused by GN
  (`GeographicalScopeTooLarge`, EN 302 636-4-1 Annex B.3), but the refusal does not reach the DEN
  service: a DENM with a relevance radius above ~1,78 km is accepted by AppDENM_trigger, scheduled for
  repetition and never sent, with nothing logged (FlexStack too).
- The threaded entry points still wait on host time (GN router default clock, T_CheckCamGen /
  T_CheckVamGen threads, DEN repetition thread, LDM maintenance thread, DCC period); use the driven
  entry points to run on another clock. The VA service has no driven entry point yet.

---

## [0.4.0] - 2026-11-23

### Added
- **Conformance test suites**, one test per Test Purpose of the ETSI TSS&TP, on complete stations:
  - GeoNetworking: ETSI TS 102 871-2 V2.1.1, against TS 103 836-4-1 V2.2.1 and TS 103 836-4-2 / -4-3.
  - BTP: ETSI TS 102 870-2 V1.2.1.
  - CA basic service: ETSI TS 102 868-2 V2.1.1, against TS 103 900 V2.3.1.
  - DEN basic service: ETSI TS 102 869-2 V1.6.1, against TS 103 831 V2.3.1.
  - Security: ETSI TS 103 096-2 V2.1.1, against TS 103 097 V2.2.1 and IEEE Std 1609.2.
  - ITS-S PKI: ETSI TS 103 525-2 V2.1.1, against TS 102 941 V2.2.1 and TS 103 601, with a test
    system PKI (Root CA, EA, AA).
- DEN service protocol engine (`den_protocol`, ETSI TS 103 831 clause 8): originating and forwarding
  ITS-S operation (message tables, timers, repetition, Keep-Alive Forwarding), independent of threads and
  codecs.
- Service Specific Permissions of CAMs (`cam_ssp`, TS 103 900 clause 6.2.2.2) and DENMs (`denm_ssp`,
  TS 103 831 clause 6.2.2.2).
- GeoNetworking: DCC_NET (`dcc_net`, ETSI TS 103 836-4-2 clauses 5 to 7: local and global CBR,
  LocTEX-G5 per neighbour) and the Location Service and forwarding packet buffers
  (`packet_buffer`, TS 103 836-4-1 clauses 8.5 and 8.6).
- Security: certificate validity restrictions (`validity`: time, region, application permissions;
  IEEE 1609.2 / TS 103 097), ETSI header extensions for the peer-to-peer CRL / CTL requests
  (`header_extensions`, TS 103 601), Brainpool P-256 / P-384 and NIST P-384 verification.
- PKI client (TS 102 941): canonical key pair, enrolment and authorization messages on the official
  ASN.1 modules, HTTP transport, CTL / CRL use (`TrustStore`) and peer-to-peer CRL / CTL distribution
  (TS 103 601).
- Test certificate chain in `certs/` (Root CA, AA, two ATs).

### Changed
- PKI client reorganised (`pki_client::{canonical, messages, transport, trust_lists, distribution}`);
  `crypto` and `pki_coder` removed.
- GeoNetworking router, location table, sign and verify services extended to the behaviour the
  conformance suites test.

### Removed
- `docs/releases/v0.3.5.md` (release notes now live in this file).

---

## [0.3.6] - 2026-11-11

### Added
- **Decentralized Congestion Control (DCC)**:
  - Implemented `DccEntity` running periodic channel evaluations (§6.1.3).
  - Added Channel Busy Ratio (CBR) measurement providers (`Nl80211SurveyCbr`, `SharedCbr`, `cbr_from_samples`).
  - Integrated `T_GenCam_DCC` into `CooperativeAwarenessBasicService` to dynamically throttle CAM transmission frequency under channel congestion.
- **Universal CLI Installer**:
  - Added `install_v2x_flexstack_cli.sh` for one-line installation (`curl`/`wget`) across Linux x86_64, generic AArch64, and Cohda MK6/MK6C hardware.
  - Automatic hardware detection, dynamic linker inspection (`libtelux_cv2x.so`), and fallback offline lab mirror support.
- **CI / Release Automation**:
  - Configured `release.yml` to automatically upload `install_v2x_flexstack_cli.sh` as a release asset.
  - Fixed hardcoded release version tags in CI archive tables using dynamic GitHub ref names.
- This changelog, and release notes of v0.3.5 under `docs/releases/v0.3.5.md`.

### Changed
- **Qualcomm Telematics C-V2X Multi-Firmware Compatibility**:
  - Added compile-time feature detection in `build.rs` and `cv2x_ffi/cv2x_wrapper.cpp` supporting Firmware 20 (`Cv2xFactoryImpl`), Firmware 19 (`Cv2xFactory`), and legacy MDM9150/MK6C SDKs.
  - Prevents runtime `undefined symbol` dynamic linker failures across varying Cohda firmware versions.

---

## [0.3.5] - 2026-11-03

### Added
- Canonical ETSI TS 103 097 v1.4.1 certificate format support and parser refinements.
- C-V2X: radio access through `Cv2xFactoryImpl` and `DsiCv2xRadio` for the Cohda MK6 ag550 firmware.

---

## [0.3.4] - 2026-09-29

### Added
- CA Basic Service and Security full compliance.
- PKI enrollment compatibility (ETSI TS 102 941).
- Python DCC reference synchronization and verification (reactive and adaptive DCC algorithms).

---

## [0.3.1] - 2026-04-23

### Changed
- Improved release workflow and binary portability using static `musl` toolchain.

---

## [0.3.0] - 2026-04-20

### Added
- C-V2X (PC5 Mode 4) radio support for Cohda Wireless MK6 devices.
- Live GPS tracking support via `gpsd`.
- Security Layer: IEEE 1609.2 / ETSI TS 103 097 signing and verification services.

---

## [0.1.0] - 2026-02-23

### Added
- First version: GeoNetworking and BTP routers over a raw Ethernet link layer, CA / DEN / VRU
  awareness basic services (CAM, DENM, VAM) and the Local Dynamic Map, with sender / receiver and
  benchmark examples.

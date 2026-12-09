# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **C-V2X transmit flows by message, with the reservation of the largest CAM and the standard
  priority** (`link_layer::cv2x_flow`; mirrored in FlexStack `flexstack.linklayer.cv2x_flow`).
  - CAMs (BTP port 2001) take the SPS flow; DENMs and every other message take the event flow.
    Before, every packet with TC ID 0 (the default of all services) took the SPS flow, DENMs
    included.
  - The SPS flow reserves `CAM_SPS_RESERVED_BYTES` = 522 octets every 100 ms: the largest CAM the
    stack sends (521, signed with the full AT certificate, low frequency container with its
    23-point path history) plus the Non-IP Type octet. Before: 3 000 octets.
  - Priority: PPPP = TC ID + 1 (ETSI TS 103 836-4-3 Table 3). The SPS flow is created at the PPPP
    of the CAM traffic class (Telux `Priority` = PPPP - 1); every packet carries the IPv6 Traffic
    Class `v2x_convert_priority_to_traffic_class` gives for its priority (= PPPP). Before: SPS at
    `PRIORITY_2` and traffic class 3 on every packet.
  - The traffic class and BTP port are read inside the IEEE 1609.2 signed data. Before, the TC was
    read at byte 6 of the packet, which in a signed packet is the hash algorithm (always 0).
  - `Cv2xSpsConfig`, `Cv2xLinkLayer::with_config`; `with_classifier` now takes
    `fn(&GnTxInfo) -> Cv2xFlow`. C wrapper: `rfx_cv2x_init_with(rfx_cv2x_config_t*)`, and
    `rfx_cv2x_send_sps` / `rfx_cv2x_send_event` take the traffic class.
  - The C wrapper now includes `<thread>` and `<chrono>`, which the legacy-factory build needs.
  - Tests: `link_layer::cv2x_flow` (5); RustV2XSimulator `cv2x_flow_test` checks the parser
    against the IEEE 1609.2 decoder on signed CAMs and DENMs and the largest CAM (521 octets).
- **Non-IP Type header of the C-V2X link layer** (mirrored in FlexStack
  `flexstack.linklayer.non_ip`).
  - `link_layer::packet_consts::{NON_IP_TYPE_ETSI_ITS, add_non_ip_type, strip_non_ip_type}`: the
    one-octet header of 3GPP TS 24.334 11.5 set to the ETSI-ITS V2X message family 3 (TS 24.386 7.1).
  - On reception `Cv2xLinkLayer` (and `PythonCV2XLinkLayer`) now delivers a frame to
    GeoNetworking only when its Non-IP type is 3 (ETSI TS 103 836-4-3 6.2). Before, the first
    octet was stripped whatever it was.
  - Tests: `non_ip_type_etsi_its_message_family`, `only_etsi_its_sdus_reach_geonetworking`
    (Python: `tests/flexstack/link_layer/test_non_ip.py`).
- **Configurable GN traffic class of the facilities services** (default TC ID 0, unchanged on air;
  mirrored in FlexStack). On ITS-G5 the TC ID selects the EDCA access category (ETSI TS 103 836-4-2
  Table 4); TS 103 900 / TS 103 831 leave the priority to the PCI, so no value is mandated.
  `TrafficClass::default()` and `TrafficClass::with_tc_id` (Python `TrafficClass.with_tc_id`).
  - CA: `CooperativeAwarenessBasicService::set_traffic_class` / `traffic_class` (and on
    `CAMTransmissionManagement`; Python: same names, `traffic_class` a property).
  - VRU: `VruAwarenessService::set_traffic_class` / `traffic_class` (before `start`);
    `VAMTransmissionManagement::spawn` / `spawn_with_poti` take the traffic class (API change).
    Python: `VRUAwarenessService.set_traffic_class` / `traffic_class`.
  - DEN: default class for requests without one: `DenConfig::traffic_class`,
    `DecentralizedEnvironmentalNotificationService::set_traffic_class` / `traffic_class`,
    `DenProtocol::default_traffic_class` (Python: `traffic_class=` of the service,
    `set_traffic_class`, `DENProtocol.default_traffic_class`). A request's own class still wins.
    Keep-Alive Forwarding now forwards with the GN traffic class of the received packet
    (`DenProtocol::receive_with_traffic_class`; Python `receive(..., traffic_class=)`), the default
    when unknown; it used TC 0.
  Tests: `cams_carry_the_configured_traffic_class`, `vams_carry_the_configured_traffic_class`,
  `denms_carry_the_configured_traffic_class`, `traffic_class_default_and_kaf`,
  `traffic_class_with_tc_id`; Python `tests/flexstack/facilities/test_traffic_class.py`.
- **Stack time source** (`security::time_service::set_time_source` / `reset_time_source`, mirrors
  FlexStack `TimeService.set_source` / `reset_source`): every clock read of the stack goes through
  `time_service::unix_time_us` (system clock by default): CAM / VAM `generationDeltaTime`, DENM
  `TimestampIts`, CAM reception time, the IEEE 1609.2 `generationTime` and certificate validity /
  freshness (sign and verify services), the LDM clock (`now_its_ms`) and the position-vector TST of a
  fix without acquisition time. Lets a simulator (or a GNSS-disciplined clock) drive the stack's time.
  Test: `tests/time_source.rs`.
- `generate_certificate_chain` example: `--certs-dir`, `--ats N`, `--extend` (add ATs to an existing
  chain), `--denm-ssp HEX` / `--no-denm-ssp`. ATs now carry a DENM BitmapSsp granting every cause code
  (ETSI TS 103 831 Table 10, `02FFFFFFFC`), without which the sign service refuses DENMs with a cause code.

- **PoTi time (ETSI EN 302 890-2 5.4.5 to 5.4.7, 6.3.4)**: `facilities::poti::time` with `ItsTimestamp` (TAI µs since
  the ITS epoch; UTC conversions in both directions through a leap-second table, including the inserted
  second 23:59:60 and ISO 8601 parsing of gpsd times), its encodings (TimestampIts, GenerationDeltaTime,
  TST, Time64, Time32, with resolution of the wrapped ones), `StationClock` / `SystemClock` with
  `ClockAccuracy`, and `pPoTiMaxTimeDiff` (20 ms, `MaxTimeDiff` for stricter service limits). Additive:
  existing conversions are unchanged. Mirrors FlexStack `flexstack.facilities.poti`.
- **PoTi entity (ETSI EN 302 890-2 5.4.2, 5.5, 6)**: `facilities::poti::{entity, state, geometry, source,
  geodesy, units}`. `Poti` turns position measurements into the kinematic state of reference point 0 with
  95 % confidences (input level conversion, station clock and lever-arm terms), reliability (no fix, stale,
  clock accuracy, confidence limit), prediction (`state_at`) and subscribers. Reference positions of all
  station types (cars, trailers, trucks, buses, two-wheelers, pedestrians, trams, RSUs) with RefPoints and
  the clause 6.2 provision rules; `PositionSource` with the gpsd TPV source (`altHAE`, `epx`/`epy` per-axis
  95 %); WGS84 distance and exact local tangent plane; SI ↔ CDD encodings with the CDD rounding rules.
  Additive: no service uses it yet.
- **Services on PoTi (EN 302 890-2 5.5)**: GeoNetworking builds its LPV from PoTi
  (`RouterHandle::update_from_poti`, `Router::update_from_poti_state`) with PAI by the EN 302 636-4-1 rule
  (semi-major confidence < itsGnPaiInterval / 2); CA (`start_with_poti`, `poti_callback`) and VA
  (`start_with_poti`) send CAMs / VAMs with the PoTi reference position, time and 95 % confidences;
  `DENRequest::from_poti` and `set_ego_position_from_poti`; the security header's generationLocation
  carries the PoTi altitude (IEEE 1609.2-2016 Elevation).

- **PoTi prediction**: `Poti::state_at` grows the horizontal confidence by
  |Δt| × (speed confidence + speed × heading confidence in rad); it ignored the heading error, so
  predicted states over-claimed their accuracy (65 % coverage of the 95 % ellipse with σheading 10°
  over 2 s, measured against ground truth in the simulator).

- **PoTi release 2 quantities and functions (EN 302 890-2)**, mirrored in FlexStack `flexstack.facilities.poti`:
  - `KinematicState.motion`: `Attitude` (vehicleOrientationAngle, pitch, roll; 6.1), `Dynamics`
    (accelerations and yaw / pitch / roll rates at the centre of gravity; 6.1),
    `Curvature` (positive left, with its calculation mode; 6.1), `DriveDirection`, and their 95 %
    confidences (`MotionConfidence`, 6.3.2.5); `PositionMeasurement.motion` carries them from the source.
    The curvature comes from the source, else yaw rate / speed, else the heading change between fixes
    over mean speed × Δt.
  - Dead reckoning (6.1): `Poti::update_motion(MotionMeasurement)` advances the state with odometry
    speed and yaw rate (constant turn rate; `state_at` also turns at the yaw rate), growing the
    confidences, timestamped with the sensors' acquisition time; reliable while the horizontal
    confidence is at most `PotiConfig::max_dead_reckoning_confidence_m` (default 40,93 m, the largest
    CDD SemiAxisLength) and, if set, within `max_dead_reckoning`; then
    `Unreliability::DeadReckoningLimit`. Without a yaw rate the heading confidence becomes
    unavailable. Without motion sensors PoTi does not extrapolate (the last state is `NoFix`).
    `KinematicState::dead_reckoned_since`.
  - Reactivation (5.4.2 NOTE 2): `Poti::reactivate`; `Unreliability::NotValidated` until
    `PotiConfig::reactivation_fixes` (2) consecutive fresh fixes meet the clock / confidence limits and
    agree with the prediction from the previous one.
  - GNSS-disciplined station clock (5.4.6): `GnssClock` with `TimeSample`s from gpsd PPS and TPV
    reports (`TpvSource::time_sample`); accuracy = sample uncertainty + drift × holdover; uncertain,
    less accurate and outlying samples rejected, steps followed after 3 consistent samples. TPV-only
    samples claim about 250 ms (`TPV_SYNC_LATENCY_BOUND`); 20 ms needs PPS. Position timestamps are
    the fix epoch regardless.
  - MF-SAP (5.5.3): `Poti::config` / `configure`.
  - Reference coordinate conversion (5.4.4): `geodesy::{vehicle_to_east_north, east_north_to_vehicle,
    to_vehicle_frame, from_vehicle_frame}`, `DeltaPosition` (DeltaReferencePosition).
  - `units`: YawRate, Acceleration, Curvature (values and confidences), CurvatureCalculationMode,
    DriveDirection, DeltaLatitude / DeltaLongitude / DeltaAltitude.
  - CAM: `apply_poti_state` fills drive direction, curvature, yaw rate and longitudinal / lateral /
    vertical accelerations from the state when it has them (after the in-vehicle data).

- `v2x_cli` on PoTi: a PoTi entity fed by gpsd TPV reports (`TpvSource`; no fix → `report_no_fix`,
  reconnection) or by the simulated track (exact positions, yaw rate); GN (`update_from_poti`, also the
  security generationLocation), CA / VA (`start_with_poti`), DEN keep-alive position and LDM centre take
  its states. New options `--antenna X,Y,Z` and `--clock-accuracy-ms`. Replaces `GpsdLocationService` /
  `LocationService` there. Test with a fake gpsd (`cargo test --example v2x_cli`).

- One station clock: `ChronyClock` (host clock disciplined by chrony with GNSS + PPS; accuracy from
  `chronyc -c tracking` = |offset| + root dispersion + ½ root delay) and `install_gnss_clock`
  (a `GnssClock` on the host clock installed as the stack's time source). `v2x_cli --chrony`.
- `poti::path`: `Waypoint`, `PathStep`, `chained_path` (CDD Path: first point relative to the reference,
  each next to the previous one, travel times), `PathHistory`; `units::path_delta_time`,
  `units::cartesian_angle`.
- DENM detection zone: the DEN service records the station's trajectory from its PoTi states
  (`set_ego_position_from_poti`, `recent_trajectory`); `DENRequest.trace` (default: that trajectory up
  to the detection time) becomes the first path of `detectionZonesToEventPosition` relative to the event
  position and detection time (TS 103 831 Annex A). It was one point with all offsets unavailable.
- VAM: acceleration (longitudinal, lateral, vertical), curvature + mode, yaw rate, orientation and roll
  angle from the PoTi state.
- `TpvSource::new(level, scale)`: per-receiver confidence level and scale of gpsd's `ep*` (gpsd
  documents their certainty as unknown); `gpsd_error_calibration` example computes them from a static
  recording on a surveyed point; `v2x_cli --gpsd-scale`.

- `poti::gpsd` (`watch`, `feed`, `run`): gpsd → PoTi for real stations, with the PPS / TPV time samples
  to a `GnssClock` when it is the station clock; `StaticSource` (R-ITS-S or fixed position);
  `GnssClock::local_now`. `v2x_cli` uses them; `v2x_cli_cv2x` moved onto PoTi as well (same options:
  `--antenna`, `--gpsd-scale`, `--chrony`, `--gnss-clock`, `--clock-accuracy-ms`; gpsd fed in the
  background so the Ctrl+C shutdown of the C-V2X flows is kept). `--gnss-clock` in both CLIs installs
  the GNSS-disciplined clock as the stack's time source.
- PoTi tests: provision on request and on trigger (EN 302 890-2 5.5.1), confidence ellipses complete
  or unavailable (Tables 1 and 4), confidences kept with the state (5.4.2).

- IEEE 1609.2 `generationLocation` without altitude: the last altitude PoTi reported (a 2D fix keeps
  it), before any 0 m above the ellipsoid (`units::ELEVATION_NO_ALTITUDE` = 4095) instead of 0xF000,
  which IEEE 1609.2-2016 reads as +5 734,5 m. FlexStack too.
- `LdmFacility::update_area_from_poti` (the CLIs use it); FlexStack `LDMFacility.update_area_from_poti`.
- `chrony_tracking_accuracy`: the CSV layout checked against chrony's `client.c`.

### Changed (CAM traffic class)
- CAMs default to GN TC ID 2 (`P_CAM_TRAFFIC_CLASS_ID`), `pCamTrafficClass` of the C2C-CC Basic
  System Profile R1.6.8 (RS_BSP_292): AC_BE on ITS-G5 (ETSI TS 103 836-4-2 Table 4), PPPP 3 on
  C-V2X (TS 103 836-4-3 Table 3). Before: TC 0 (AC_VO, PPPP 1), the most urgent class, which the
  profile leaves to dangerous-situation DENMs. `CooperativeAwarenessBasicService::set_traffic_class`
  still overrides it. The C-V2X CAM reservation follows (`Cv2xSpsConfig::default()`,
  `cv2x_flow::CAM_TRAFFIC_CLASS_ID` = 2: Telux `Priority` 2), so default CAMs and their SPS flow
  keep the same priority. FlexStack too (`P_CAM_TRAFFIC_CLASS_ID`, `CAM_TRAFFIC_CLASS_ID`).
- Tests: `cams_carry_the_configured_traffic_class`, the driven-service test and
  `priority_follows_ts_103_836_4_3_and_telux` check the new default; FlexStack
  `test_traffic_class`, `test_cv2x_flow`.

### Fixed (C-V2X firmware detection)
- `build.rs` chooses the Telux API from the symbols that `TELUX_LIB_DIR/libtelux_cv2x.so` exports
  (dynamic symbol table, read without external tools), then from the headers when no library is
  given. Firmware 20 exports `getCv2xRadioManager(cb)` only from `Cv2xFactoryImpl`, but its
  headers do not declare that class: before, the factory was chosen from the headers, and built
  with unmodified firmware 20 headers the wrapper called `Cv2xFactory::getCv2xRadioManager(cb)`,
  which firmware 20 does not export. `cv2x_wrapper.cpp` now declares `Cv2xFactoryImpl` itself
  unless the headers do (`TELUX_HEADER_HAS_FACTORY_IMPL`). Checked for the four sysroots (MK6C,
  firmware 19, Snaptel SDK 1.42.7, firmware 20, and firmware 20 with unmodified headers): the
  wrapper's Telux imports are all exported by the firmware's libraries.
- The wrapper (`cv2x_ffi/cv2x_wrapper.{h,cpp}`) is shared with CV2XLinkLayerLibrary, which builds
  the FlexStack Python module with the same detection (CMake).

### Fixed (PoTi)
- CAM path history: PathPoints were offsets from the current position (and times from now) instead
  of chained offsets (first from the reference position, each next from the previous point); times
  are now the positions' acquisition times. FlexStack too.

### Changed (PoTi release 2)
- `TpvSource` is a struct (level, scale) instead of a unit struct: `TpvSource::default()` replaces
  `TpvSource`.
- The antenna → reference point 0 shift uses the vehicle orientation (attitude yaw, or the heading
  reversed when the drive direction is backward) instead of the heading: reversing cars were shifted
  the wrong way. `StationGeometry::antenna_to_reference` takes an orientation.
- `KinematicState` has two new fields (`motion`, `dead_reckoned_since`): struct literals need them
  (`KinematicState::new` added); `PositionMeasurement` has `motion`.

### Changed (services on PoTi)
- GeoNetworking distances and area function F on WGS84 (ellipsoidal distance, exact local tangent plane)
  instead of a 6 371 km sphere (0,56 % off along a meridian at the equator).
- `DENRequest` has five new optional fields (`detection_time`, event position / altitude / speed /
  heading confidences): struct literals need `..DENRequest::default()`.
- Legacy gpsd parser: PAI by the EN 302 636-4-1 rule (was `epx`, `epy` ≤ 4 m); altitude from `altHAE`
  (was the deprecated `alt`, mean sea level).
- LDM clock (`now_its_ms`) is TimestampIts (TAI, leap seconds included), as the message timestamps.
- `GpsFix`, `LocationService` and `GpsdLocationService` are documented as deprecated (kept as adapters).

### Changed
- `v2x_cli` / `v2x_cli_cv2x`: `--at N` accepts any AT index of the certificate directory; every other
  `at<k>.cert` is loaded as a known peer AT.

### Added (driven stack)
- **Driven (thread-free) entry points**, for owners that run the stack on their own clock
  (discrete-event simulation, tests): every input is processed and every timer fired when the owner
  calls in, at the owner's time; the threaded entry points are unchanged and share the same code.
  - GeoNetworking: `Router::driven` → `DrivenRouter` (`process_pending`, `tick`, `next_deadline`) with
    the router's injectable clock (`set_clock`); `Router::handle_input` (used by the run loop).
  - BTP: `Router::driven` → `DrivenBtpRouter` (`process_pending`); `Router::handle_input`.
  - CA: `CooperativeAwarenessBasicService::start_driven` → `CaReception` (`process_pending`) and
    `check_cam_generation(now_ms)`, one T_CheckCamGen expiry (EN 302 637-2 generation conditions with
    T_GenCam_DCC). Mirrors FlexStack `start(driven=True)` / `check_cam_generation`.
  - DEN: `DecentralizedEnvironmentalNotificationService::driven` → `DenReception` (`process_pending`)
    and `next_deadline` (repetition, keep-alive, validity); `DENMReceptionManagement::register`. Mirrors
    FlexStack `next_deadline`.
  - LDM: `LdmFacility::new_driven` (no maintenance thread) and `maintain` (one cycle: expiry, area,
    subscriptions; `LdmMaintenance::run_cycle`). Subscription intervals are measured on the stack's
    time source (TimestampIts) instead of `Instant`. Mirrors FlexStack `LDMFacility.maintain` with the
    "Reactive" LDM. Test: `tests/driven_ldm.rs`.

### Known issue
- A GeoBroadcast whose area exceeds `itsGnMaxGeoAreaSize` (10 km²) is refused by GN
  (`GeographicalScopeTooLarge`, EN 302 636-4-1 Annex B.3), but the refusal does not reach the DEN
  service: a DENM with a relevance radius above ~1,78 km is accepted by AppDENM_trigger, scheduled for
  repetition and never sent, with nothing logged (FlexStack too).

### Not changed yet
- The threaded entry points still wait on host time (GN router default clock, T_CheckCamGen /
  T_CheckVamGen threads, DEN repetition thread, LDM maintenance thread, DCC period); use the driven
  entry points to run on another clock. The VA service has no driven entry point yet.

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

### Changed
- **Qualcomm Telematics C-V2X Multi-Firmware Compatibility**:
  - Added compile-time feature detection in `build.rs` and `cv2x_ffi/cv2x_wrapper.cpp` supporting Firmware 20 (`Cv2xFactoryImpl`), Firmware 19 (`Cv2xFactory`), and legacy MDM9150/MK6C SDKs.
  - Prevents runtime `undefined symbol` dynamic linker failures across varying Cohda firmware versions.

---

## [0.3.5] - 2026-11-03

### Added
- Canonical ETSI TS 103 097 v1.4.1 certificate format support and parser refinements.
- PKI enrollment compatibility (ETSI TS 102 941).
- Per-release documentation under `docs/releases/v0.3.5.md`.

---

## [0.3.4] - 2026-10-28

### Added
- CA Basic Service and Security full compliance.
- Python DCC reference synchronization and verification.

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


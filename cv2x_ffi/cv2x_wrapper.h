/*
 * C-compatible wrapper for the Qualcomm Telematics SDK (telux) C-V2X API.
 *
 * This thin layer exposes the telux C++ API through a pure C interface: it
 * initialises the radio, creates the SPS and event TX flows and receives
 * packets. Shared by RustFlexstack (cv2x_ffi/, used through the Rust FFI) and
 * CV2XLinkLayerLibrary (src/, wrapped by the pybind11 module of FlexStack):
 * keep both copies identical.
 *
 * Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#ifndef CV2X_WRAPPER_H
#define CV2X_WRAPPER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle — the actual struct lives in the .cpp translation unit. */
typedef struct cv2x_handle cv2x_handle_t;

/*
 * SPS reservation of the CAM flow.
 *
 *   sps_priority        Telux Priority / v2x_priority_et, 0 (MOST_URGENT) to
 *                       7 (PRIORITY_BACKGROUND): PPPP - 1, with PPPP = CAM
 *                       TC ID + 1 (ETSI TS 103 836-4-3 Table 3).
 *   sps_periodicity_ms  reservation period (100 ms: shortest CAM interval).
 *   sps_reserved_bytes  octets reserved every period: the largest CAM the
 *                       stack sends plus the Non-IP Type octet.
 */
typedef struct rfx_cv2x_config {
    uint8_t  sps_priority;
    uint64_t sps_periodicity_ms;
    uint32_t sps_reserved_bytes;
} rfx_cv2x_config_t;

/* Defaults: CAM TC 0 (PPPP 1), 100 ms, 522 octets (rustflexstack
 * link_layer::cv2x_flow, flexstack.linklayer.cv2x_flow). */
#define RFX_CV2X_DEFAULT_SPS_PRIORITY        0u
#define RFX_CV2X_DEFAULT_SPS_PERIODICITY_MS  100u
#define RFX_CV2X_DEFAULT_SPS_RESERVED_BYTES  522u

/*
 * Initialise the C-V2X radio stack.
 *
 * This blocks until the radio manager reports SERVICE_AVAILABLE, then creates:
 *   - one SPS TX flow    (service_id=1, port=2500, reservation from `cfg`)
 *   - one event TX flow  (service_id=1, port=2501)
 *   - one RX subscription (port=9000, wildcard service ID)
 *
 * `cfg` may be NULL for the defaults above.
 * Returns a heap-allocated handle on success, or NULL on failure.
 * The caller must eventually call rfx_cv2x_destroy() to release resources.
 */
cv2x_handle_t *rfx_cv2x_init_with(const rfx_cv2x_config_t *cfg);

/* rfx_cv2x_init_with(NULL). */
cv2x_handle_t *rfx_cv2x_init(void);

/*
 * Send a packet through the SPS (Semi-Persistent Scheduling) TX flow: CAMs.
 * The modem sends it at the flow's priority; `traffic_class` (IPv6 Traffic
 * Class, = PPPP) is set on the packet as well.
 *
 * Returns 0 on success, -1 on error.
 */
int rfx_cv2x_send_sps(cv2x_handle_t *h, const uint8_t *data, size_t len, uint8_t traffic_class);

/*
 * Send a packet through the event-driven TX flow: DENMs and every other
 * non-CAM message. The IPv6 Traffic Class sets its priority on the air:
 * v2x_convert_priority_to_traffic_class(priority) = priority + 1 = PPPP.
 *
 * Returns 0 on success, -1 on error.
 */
int rfx_cv2x_send_event(cv2x_handle_t *h, const uint8_t *data, size_t len, uint8_t traffic_class);

/*
 * Blocking receive from the RX subscription.
 *
 * Reads up to buf_len bytes into buf.
 * Returns the number of bytes received on success, or -1 on error.
 */
int rfx_cv2x_receive(cv2x_handle_t *h, uint8_t *buf, size_t buf_len);

/*
 * Return the raw RX socket file descriptor.
 * Useful for poll()/select() in the caller's event loop.
 *
 * Returns the fd on success, or -1 if the handle is invalid.
 */
int rfx_cv2x_get_rx_sock(cv2x_handle_t *h);

/*
 * Tear down all flows and subscriptions, then free the handle.
 * Safe to call with NULL (no-op).
 */
void rfx_cv2x_destroy(cv2x_handle_t *h);

#ifdef __cplusplus
}
#endif

#endif /* CV2X_WRAPPER_H */

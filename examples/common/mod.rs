// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Code shared by the example stations `v2x_cli` (raw Ethernet) and
//! `v2x_cli_cv2x` (C-V2X): configuration, security and the station above the
//! link layer. Each example includes it with `#[path = "common/mod.rs"] mod common;`.

pub mod config;
pub mod security;
pub mod station;

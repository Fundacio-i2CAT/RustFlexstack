// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Build script for rustflexstack.
//!
//! When the `cv2x` feature is enabled, the `cc` crate compiles
//! `cv2x_ffi/cv2x_wrapper.cpp` into a static library and links it
//! together with `libtelux_cv2x.so` and `libtelux_common.so` (dynamic).
//!
//! Set `TELUX_INCLUDE_DIR` to point to the Telux SDK headers.
//! Set `TELUX_LIB_DIR` if the `.so` files are not on the default library
//! search path.

/// Names of the symbols that a 64-bit little-endian ELF shared library
/// exports (defined entries of its dynamic symbol table), or `None` when
/// `elf` is not such a file.
#[cfg(feature = "cv2x")]
fn elf_exports(elf: &[u8]) -> Option<Vec<&[u8]>> {
    let u16_at = |o: usize| elf.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| {
        elf.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u64_at = |o: usize| {
        elf.get(o..o + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    };
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let shoff = u64_at(0x28)? as usize;
    let shentsize = u16_at(0x3A)? as usize;
    let section = |i: usize| shoff + i * shentsize;
    for i in 0..u16_at(0x3C)? as usize {
        let sh = section(i);
        if u32_at(sh + 4)? != 11 {
            continue; // not SHT_DYNSYM
        }
        let (off, size) = (u64_at(sh + 0x18)? as usize, u64_at(sh + 0x20)? as usize);
        let strtab = u64_at(section(u32_at(sh + 0x28)? as usize) + 0x18)? as usize;
        let mut names = Vec::new();
        for sym in (off..off + size).step_by(24) {
            if u16_at(sym + 6)? == 0 {
                continue; // SHN_UNDEF: an import
            }
            let start = strtab + u32_at(sym)? as usize;
            let len = elf.get(start..)?.iter().position(|&b| b == 0)?;
            names.push(&elf[start..start + len]);
        }
        return Some(names);
    }
    None
}

fn main() {
    #[cfg(feature = "cv2x")]
    {
        let mut build = cc::Build::new();
        build
            .cpp(true)
            .file("cv2x_ffi/cv2x_wrapper.cpp")
            .include("cv2x_ffi") // picks up cv2x_wrapper.h
            .flag("-std=c++14");

        // Telux API variant of the firmware (see cv2x_wrapper.cpp). Same
        // detection as CV2XLinkLayerLibrary/CMakeLists.txt.
        let factory_hpp = std::env::var("TELUX_INCLUDE_DIR").ok().and_then(|dir| {
            std::fs::read_to_string(std::path::Path::new(&dir).join("telux/cv2x/Cv2xFactory.hpp"))
                .ok()
        });
        let lib_symbols = std::env::var("TELUX_LIB_DIR").ok().and_then(|dir| {
            std::fs::read(std::path::Path::new(&dir).join("libtelux_cv2x.so")).ok()
        });
        if let Ok(inc_dir) = std::env::var("TELUX_INCLUDE_DIR") {
            build.include(&inc_dir);
        }
        let header_has_impl = factory_hpp
            .as_deref()
            .is_some_and(|h| h.contains("class Cv2xFactoryImpl"));
        let use_factory_impl = match lib_symbols.as_deref().and_then(elf_exports) {
            // The library decides: firmware 20 exports getCv2xRadioManager(cb)
            // only from Cv2xFactoryImpl (Cv2xFactory's is in its symbol table
            // but not exported).
            Some(exports) => {
                let exports = |prefix: &[u8]| exports.iter().any(|name| name.starts_with(prefix));
                exports(b"_ZN5telux4cv2x15Cv2xFactoryImpl19getCv2xRadioManager")
                    && !exports(b"_ZN5telux4cv2x11Cv2xFactory19getCv2xRadioManagerESt8function")
            }
            None => header_has_impl,
        };
        if use_factory_impl {
            build.define("TELUX_USE_FACTORY_IMPL", "1");
        }
        if header_has_impl {
            build.define("TELUX_HEADER_HAS_FACTORY_IMPL", "1");
        }
        if factory_hpp
            .as_deref()
            .is_some_and(|h| !h.contains("InitResponseCb"))
        {
            build.define("TELUX_LEGACY_FACTORY", "1");
        }

        build.compile("cv2x_wrapper_cpp");

        // If .so files live in a non-standard directory
        if let Ok(lib_dir) = std::env::var("TELUX_LIB_DIR") {
            println!("cargo:rustc-link-search=native={}", lib_dir);
            println!("cargo:rustc-link-arg=-Wl,-rpath-link,{}", lib_dir);
        }

        // Telux SDK shared libraries
        println!("cargo:rustc-link-lib=dylib=telux_cv2x");
        println!("cargo:rustc-link-lib=dylib=telux_common");

        // C++ standard library
        println!("cargo:rustc-link-lib=dylib=stdc++");

        println!("cargo:rerun-if-env-changed=TELUX_LIB_DIR");
        println!("cargo:rerun-if-env-changed=TELUX_INCLUDE_DIR");
        println!("cargo:rerun-if-changed=cv2x_ffi/cv2x_wrapper.cpp");
        println!("cargo:rerun-if-changed=cv2x_ffi/cv2x_wrapper.h");
    }
}

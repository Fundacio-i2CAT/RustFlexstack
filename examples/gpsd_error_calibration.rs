// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024 Fundació Privada Internet i Innovació Digital a Catalunya (i2CAT)

//! Static calibration of a GNSS receiver's gpsd error estimates for PoTi
//! (95 % confidences, EN 302 890-2 6.3.1 and 6.3.2).
//!
//! gpsd documents `epx`, `epy`, `epv`, `eps` as "Certainty unknown" ("guessed
//! to be 95% confidence, may also be 50%, one sigma, or two sigma", gpsd_json(5)),
//! and its FAQ says only a long recording (12 to 48 h) gives a good error
//! estimate. PoTi turns them into 95 % confidences, so the level must be known
//! per receiver. This tool compares them with the true errors of a receiver
//! standing still on a surveyed point:
//!
//! - the fraction of fixes whose error is within the estimate (about 68 % for
//!   1σ estimates, 95 % for 95 % estimates);
//! - the scale that makes the estimates 95 % per-axis bounds (the 95th
//!   percentile of |error| / estimate);
//! - the fraction of fixes inside PoTi's 95 % ellipse with the default
//!   [`TpvSource`] (95 % per axis) and with the recommended scale.
//!
//! It prints the `TpvSource::new(ConfidenceLevel::Percent95PerAxis, scale)`
//! (Python: `TpvSource(ConfidenceLevel.PERCENT_95_PER_AXIS, scale)`) to use.
//! The heading estimate (`epd`) cannot be checked standing still.
//!
//! ```text
//! gpspipe -w > receiver.log            # 12 to 48 h on the surveyed point
//! cargo run --example gpsd_error_calibration -- receiver.log \
//!     --lat 41.38510000 --lon 2.17340000 --alt-hae 52.30
//! ```
//! The surveyed position must be far more accurate than the receiver (a
//! geodetic survey or a long RTK fix) and refer to the antenna (ellipsoidal
//! height). `--mean` uses the mean of the fixes instead: it hides any bias, so
//! the result is optimistic.

use std::env;
use std::fs;

use rustflexstack::facilities::poti::geodesy::local_tangent_plane;
use rustflexstack::facilities::poti::state::{K_1D_95, K_2D_95};
use rustflexstack::facilities::poti::{HorizontalUncertainty, TpvReport, TpvSource};

/// One fix: errors (East, North, Up m; speed m/s, true speed 0) and the
/// receiver's estimates (`epx`, `epy`, `epv`, `eps`).
#[derive(Debug, Clone, Copy, PartialEq)]
struct Sample {
    error: [Option<f64>; 4],
    estimate: [Option<f64>; 4],
}

/// Coverage and 95 % scale of one estimate.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Field {
    samples: usize,
    covered: f64,
    scale_95: f64,
}

#[derive(Debug, Clone, PartialEq)]
struct Report {
    fixes: usize,
    /// epx, epy, epv, eps.
    fields: [Option<Field>; 4],
    /// Per-axis scale for the horizontal estimates together.
    horizontal_scale_95: Option<f64>,
    /// Fraction inside PoTi's 95 % ellipse: default, recommended scale.
    ellipse_default: Option<f64>,
    ellipse_scaled: Option<f64>,
}

const NAMES: [&str; 4] = ["epx (East)", "epy (North)", "epv (Up)", "eps (speed)"];

fn samples(lines: &[String], reference: (f64, f64, f64)) -> Vec<Sample> {
    let source = TpvSource::default();
    lines
        .iter()
        .filter_map(|line| match source.report(line) {
            TpvReport::Fix(m) => Some(m),
            _ => None,
        })
        .map(|m| {
            let (e, n, u) = local_tangent_plane(
                reference,
                (
                    m.latitude_deg,
                    m.longitude_deg,
                    m.altitude_hae_m.unwrap_or(reference.2),
                ),
            );
            let (epx, epy) = match m.horizontal_uncertainty {
                Some(HorizontalUncertainty::Axes { east_m, north_m }) => {
                    (Some(east_m), Some(north_m))
                }
                _ => (None, None),
            };
            Sample {
                error: [Some(e), Some(n), m.altitude_hae_m.map(|_| u), m.speed_mps],
                estimate: [epx, epy, m.vertical_uncertainty_m, m.speed_uncertainty_mps],
            }
        })
        .collect()
}

fn percentile_95(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    Some(v[((v.len() as f64 * 0.95).ceil() as usize).clamp(1, v.len()) - 1])
}

fn ratios(samples: &[Sample], i: usize) -> Vec<f64> {
    samples
        .iter()
        .filter_map(|s| match (s.error[i], s.estimate[i]) {
            (Some(e), Some(ep)) if ep > 0.0 => Some(e.abs() / ep),
            _ => None,
        })
        .collect()
}

/// Fraction of fixes inside the axis-aligned 95 % ellipse PoTi builds from
/// epx / epy at 95 % per axis (× K_2D_95 / K_1D_95), after `scale`.
fn ellipse_coverage(samples: &[Sample], scale: f64) -> Option<f64> {
    let k = K_2D_95 / K_1D_95 * scale;
    let inside: Vec<bool> = samples
        .iter()
        .filter_map(
            |s| match (s.error[0], s.error[1], s.estimate[0], s.estimate[1]) {
                (Some(e), Some(n), Some(a), Some(b)) if a > 0.0 && b > 0.0 => {
                    Some((e / (k * a)).powi(2) + (n / (k * b)).powi(2) <= 1.0)
                }
                _ => None,
            },
        )
        .collect();
    (!inside.is_empty()).then(|| inside.iter().filter(|x| **x).count() as f64 / inside.len() as f64)
}

fn calibrate(samples: &[Sample]) -> Report {
    let fields = std::array::from_fn(|i| {
        let r = ratios(samples, i);
        let n = r.len();
        let covered = r.iter().filter(|x| **x <= 1.0).count() as f64 / n.max(1) as f64;
        percentile_95(r).map(|scale_95| Field {
            samples: n,
            covered,
            scale_95,
        })
    });
    let mut horizontal = ratios(samples, 0);
    horizontal.extend(ratios(samples, 1));
    let horizontal_scale_95 = percentile_95(horizontal);
    Report {
        fixes: samples.len(),
        fields,
        horizontal_scale_95,
        ellipse_default: ellipse_coverage(samples, 1.0),
        ellipse_scaled: horizontal_scale_95.and_then(|k| ellipse_coverage(samples, k)),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut log = None;
    let (mut lat, mut lon, mut alt, mut mean) = (None, None, None, false);
    let mut i = 0;
    while i < args.len() {
        let num = |j: usize| args.get(j).and_then(|v| v.parse::<f64>().ok());
        match args[i].as_str() {
            "--lat" => {
                lat = num(i + 1);
                i += 1;
            }
            "--lon" => {
                lon = num(i + 1);
                i += 1;
            }
            "--alt-hae" => {
                alt = num(i + 1);
                i += 1;
            }
            "--mean" => mean = true,
            other => log = Some(other.to_string()),
        }
        i += 1;
    }
    let Some(log) = log else {
        eprintln!("usage: gpsd_error_calibration <gpspipe -w log> (--lat DEG --lon DEG --alt-hae M | --mean)");
        std::process::exit(1);
    };
    let lines: Vec<String> = fs::read_to_string(&log)
        .expect("read log")
        .lines()
        .map(str::to_string)
        .collect();
    let reference = if mean {
        let source = TpvSource::default();
        let pts: Vec<(f64, f64, f64)> = lines
            .iter()
            .filter_map(|l| match source.report(l) {
                TpvReport::Fix(m) => Some((
                    m.latitude_deg,
                    m.longitude_deg,
                    m.altitude_hae_m.unwrap_or(0.0),
                )),
                _ => None,
            })
            .collect();
        assert!(!pts.is_empty(), "no TPV fix in the log");
        let n = pts.len() as f64;
        println!("Reference: mean of the fixes (any bias is hidden: optimistic)");
        pts.iter().fold((0.0, 0.0, 0.0), |a, p| {
            (a.0 + p.0 / n, a.1 + p.1 / n, a.2 + p.2 / n)
        })
    } else {
        match (lat, lon, alt) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => {
                eprintln!("give the surveyed --lat, --lon and --alt-hae (or --mean)");
                std::process::exit(1);
            }
        }
    };
    let report = calibrate(&samples(&lines, reference));
    println!("Fixes: {}", report.fixes);
    for (name, field) in NAMES.iter().zip(report.fields.iter()) {
        match field {
            Some(f) => println!(
                "{name:12}: {:6.2} % of {} errors within the estimate; 95 % scale {:.3} (1σ ≈ 68 %, 95 % ≈ 95 %)",
                f.covered * 100.0, f.samples, f.scale_95
            ),
            None => println!("{name:12}: not in the log"),
        }
    }
    if let (Some(k), Some(d), Some(s)) = (
        report.horizontal_scale_95,
        report.ellipse_default,
        report.ellipse_scaled,
    ) {
        println!("PoTi 95 % ellipse: {:.2} % of fixes inside with the default, {:.2} % with scale {k:.3}", d * 100.0, s * 100.0);
        println!("Use: TpvSource::new(ConfidenceLevel::Percent95PerAxis, {k:.3})");
    }
    if report.fixes < 12 * 3600 {
        println!("Note: fewer fixes than 12 h at 1 Hz; gpsd recommends 12 to 48 h (errors are correlated in time).");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use rustflexstack::facilities::poti::geodesy::offset_position;

    /// N(0, 1) by the Box–Muller transform.
    fn normal(rng: &mut StdRng) -> f64 {
        let (u1, u2): (f64, f64) = (rng.gen_range(f64::EPSILON..1.0), rng.gen());
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }

    /// A receiver reporting 1σ (epx = epy = 1 m for N(0, 1 m) errors): about
    /// 68 % covered, scale ≈ 1,96, the default ellipse holding far fewer than
    /// 95 % of the fixes and the scaled one about 95 %.
    #[test]
    fn one_sigma_receiver_is_detected() {
        let reference = (41.3851, 2.1734, 52.3);
        let mut rng = StdRng::seed_from_u64(1);
        let lines: Vec<String> = (0..20_000)
            .map(|_| {
                let (e, n, u, v) = (normal(&mut rng), normal(&mut rng), normal(&mut rng), normal(&mut rng));
                let (lat, lon) = offset_position(reference.0, reference.1, e, n);
                format!(
                    r#"{{"class":"TPV","mode":3,"lat":{lat:.10},"lon":{lon:.10},"altHAE":{},"speed":{},"epx":1.0,"epy":1.0,"epv":1.0,"eps":1.0}}"#,
                    reference.2 + u,
                    (v * 0.1).abs()
                )
            })
            .collect();
        let r = calibrate(&samples(&lines, reference));
        assert_eq!(r.fixes, 20_000);
        for f in &r.fields[..3] {
            let f = f.unwrap();
            assert!((f.covered - 0.683).abs() < 0.015, "{f:?}");
            assert!((f.scale_95 - 1.96).abs() < 0.06, "{f:?}");
        }
        assert!(r.ellipse_default.unwrap() < 0.6);
        assert!(
            (r.ellipse_scaled.unwrap() - 0.95).abs() < 0.02,
            "{:?}",
            r.ellipse_scaled
        );
    }
}

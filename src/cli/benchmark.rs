//! Benchmark recommendation helpers.

use anyhow::{bail, Result};

use crate::actions::{FormatPbkdf, LuksVersion};
use crate::backend::CommandRunner;
use crate::benchmark;

pub(super) fn validate_target_seconds(value: f64) -> Result<f64> {
    if value.is_finite() && value > 0.0 {
        Ok(value)
    } else {
        bail!("target seconds must be a finite number greater than zero")
    }
}

pub(super) fn resolve_target_seconds(explicit: Option<f64>) -> Result<f64> {
    validate_target_seconds(
        explicit
            .or_else(crate::app::shared_target_unlock_secs)
            .unwrap_or(6.0),
    )
}

pub(super) fn recommendation_text(rec: &benchmark::Recommendation) -> String {
    match rec {
        benchmark::Recommendation::Argon2id { explanation, .. }
        | benchmark::Recommendation::Pbkdf2 { explanation, .. } => explanation.clone(),
    }
}

pub(super) fn run_benchmark_raw(runner: &dyn CommandRunner) -> Result<benchmark::Benchmark> {
    let out = runner.run("cryptsetup", &["benchmark"]);
    if !out.success {
        bail!("cryptsetup benchmark failed: {}", out.stderr.trim());
    }
    Ok(benchmark::parse(&out.stdout))
}

pub(super) fn recommend_from_benchmark(
    bench: &benchmark::Benchmark,
    version: LuksVersion,
    target_seconds: f64,
    memory_kib: Option<u64>,
    iter_time: Option<u64>,
    threads: Option<u32>,
) -> FormatPbkdf {
    match version {
        LuksVersion::Luks2 => {
            let argon = bench.argon2id.clone().unwrap_or(benchmark::Argon2Speed {
                iterations_per_sec: 3.0,
                memory_kib: 1_048_576,
                threads: 4,
            });
            match benchmark::recommend_argon2id(&argon, target_seconds, memory_kib, threads) {
                benchmark::Recommendation::Argon2id {
                    memory_kib,
                    threads,
                    estimated_secs,
                    ..
                } => FormatPbkdf::Argon2id {
                    memory_kib,
                    iter_time_ms: iter_time.unwrap_or_else(|| estimated_secs.max(1) * 1000),
                    threads,
                },
                _ => unreachable!(),
            }
        }
        LuksVersion::Luks1 => {
            let iters = bench
                .pbkdf2_sha512
                .or(bench.pbkdf2_sha256)
                .unwrap_or(100_000);
            match benchmark::recommend_pbkdf2(iters, target_seconds) {
                benchmark::Recommendation::Pbkdf2 { iterations, .. } => {
                    FormatPbkdf::Pbkdf2 { iterations }
                }
                _ => unreachable!(),
            }
        }
    }
}

/// `benchmark` subcommand: run `cryptsetup benchmark`, print recommendation.
pub(super) fn run_benchmark(
    runner: &dyn CommandRunner,
    json: bool,
    target_seconds: Option<f64>,
) -> Result<()> {
    let target_seconds = resolve_target_seconds(target_seconds)?;
    let bench = run_benchmark_raw(runner)?;
    let argon = bench
        .argon2id
        .as_ref()
        .map(|argon| crate::benchmark::recommend_argon2id(argon, target_seconds, None, None));
    let pbkdf2 = bench
        .pbkdf2_sha512
        .map(|iters| crate::benchmark::recommend_pbkdf2(iters, target_seconds));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "benchmark": bench,
                "argon2id": argon,
                "pbkdf2": pbkdf2,
            }))?
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&bench)?);
        if let Some(rec) = &argon {
            println!("# argon2id recommendation: {}", recommendation_text(rec));
        }
        if let Some(rec) = &pbkdf2 {
            println!("# pbkdf2 recommendation: {}", recommendation_text(rec));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::benchmark::{Argon2Speed, Benchmark};

    #[test]
    fn target_seconds_must_be_finite_and_positive() {
        assert_eq!(validate_target_seconds(0.25).unwrap(), 0.25);
        assert_eq!(validate_target_seconds(12.0).unwrap(), 12.0);

        for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(validate_target_seconds(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn explicit_target_seconds_takes_precedence() {
        assert_eq!(resolve_target_seconds(Some(4.0)).unwrap(), 4.0);
        assert!(resolve_target_seconds(Some(0.0)).is_err());
        assert!(resolve_target_seconds(Some(f64::NAN)).is_err());
    }

    #[test]
    fn explicit_pbkdf_overrides_take_precedence_over_target_seconds() {
        let bench = Benchmark {
            argon2id: Some(Argon2Speed {
                iterations_per_sec: 4.0,
                memory_kib: 1_048_576,
                threads: 4,
            }),
            pbkdf2_sha512: Some(3_000),
            ..Benchmark::default()
        };
        let pbkdf = recommend_from_benchmark(
            &bench,
            LuksVersion::Luks2,
            12.0,
            Some(262_144),
            Some(3_000),
            Some(2),
        );

        match pbkdf {
            FormatPbkdf::Argon2id {
                memory_kib,
                iter_time_ms,
                threads,
            } => {
                assert_eq!(memory_kib, 262_144);
                assert_eq!(iter_time_ms, 3_000);
                assert_eq!(threads, 2);
            }
            _ => panic!("wrong PBKDF"),
        }
    }
}

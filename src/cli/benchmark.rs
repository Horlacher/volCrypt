//! Benchmark recommendation helpers.

use anyhow::{bail, Result};

use crate::actions::{FormatPbkdf, LuksVersion};
use crate::backend::CommandRunner;
use crate::benchmark;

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
pub(super) fn run_benchmark(runner: &dyn CommandRunner, json: bool) -> Result<()> {
    let bench = run_benchmark_raw(runner)?;
    let argon = bench
        .argon2id
        .as_ref()
        .map(|argon| crate::benchmark::recommend_argon2id(argon, 6.0, None, None));
    let pbkdf2 = bench
        .pbkdf2_sha512
        .map(|iters| crate::benchmark::recommend_pbkdf2(iters, 6.0));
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

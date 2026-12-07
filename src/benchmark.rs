//! `cryptsetup benchmark` parsing and PBKDF parameter recommendation.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Argon2Speed {
    pub iterations_per_sec: f64,
    pub memory_kib: u64,
    pub threads: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Benchmark {
    pub pbkdf2_sha256: Option<u64>,
    pub pbkdf2_sha512: Option<u64>,
    pub argon2i: Option<Argon2Speed>,
    pub argon2id: Option<Argon2Speed>,
    pub ciphers: Vec<CipherSpeed>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CipherSpeed {
    pub name: String,
    pub throughput: String,
}

fn number_after<'a>(line: &'a str, needle: &str) -> Option<&'a str> {
    let rest = line.split_once(needle)?.1;
    rest.split_whitespace().next()
}

/// Parse the human output of `cryptsetup benchmark`.
pub fn parse(text: &str) -> Benchmark {
    let mut bench = Benchmark::default();
    for line in text.lines() {
        if line.contains("PBKDF2-sha256:") {
            bench.pbkdf2_sha256 = number_after(line, "PBKDF2-sha256:").and_then(|n| n.parse().ok());
        } else if line.contains("PBKDF2-sha512:") {
            bench.pbkdf2_sha512 = number_after(line, "PBKDF2-sha512:").and_then(|n| n.parse().ok());
        } else if line.contains("Argon2id:") {
            bench.argon2id = parse_argon2(line);
        } else if line.contains("Argon2i:") {
            bench.argon2i = parse_argon2(line);
        } else if line.starts_with("# Cipher-speed:") || line.contains("MiB/s") {
            if let Some(rest) = line.split_once("Cipher-speed:").map(|(_, r)| r) {
                let mut parts = rest.split_whitespace();
                if let Some(name) = parts.next() {
                    bench.ciphers.push(CipherSpeed {
                        name: name.to_string(),
                        throughput: parts.collect::<Vec<_>>().join(" "),
                    });
                }
            }
        }
    }
    bench
}

fn parse_argon2(line: &str) -> Option<Argon2Speed> {
    let iterations_per_sec = number_after(line, ":")?.parse().ok()?;
    let memory_kib = line
        .split_once("KiB memory usage")
        .and_then(|(left, _)| left.split_whitespace().last())
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_048_576);
    let threads = line
        .split_once("parallel threads")
        .and_then(|(left, _)| left.split_whitespace().last())
        .and_then(|n| n.parse().ok())
        .unwrap_or(1);
    Some(Argon2Speed {
        iterations_per_sec,
        memory_kib,
        threads,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Recommendation {
    Argon2id {
        memory_kib: u64,
        time_cost: u32,
        threads: u32,
        estimated_secs: u64,
        explanation: String,
    },
    Pbkdf2 {
        iterations: u64,
        estimated_secs: u64,
        explanation: String,
    },
}

impl Recommendation {
    pub fn estimated_secs(&self) -> u64 {
        match self {
            Recommendation::Argon2id { estimated_secs, .. }
            | Recommendation::Pbkdf2 { estimated_secs, .. } => *estimated_secs,
        }
    }
}

/// Choose argon2id parameters for a target unlock time.
pub fn recommend_argon2id(
    speed: &Argon2Speed,
    target_secs: f64,
    memory_override: Option<u64>,
    threads_override: Option<u32>,
) -> Recommendation {
    let memory_kib = memory_override.unwrap_or(speed.memory_kib.max(64 * 1024));
    let threads = threads_override.unwrap_or(speed.threads.max(1));
    // cryptsetup refuses Argon2 time costs below 4.
    let time_cost = ((target_secs * speed.iterations_per_sec).round() as u32).clamp(4, 64);
    let estimated = if speed.iterations_per_sec > 0.0 {
        (f64::from(time_cost) / speed.iterations_per_sec).round() as u64
    } else {
        0
    };
    let explanation = format!(
        "argon2id, m={memory_kib} KiB / t={time_cost} / p={threads} -> ~{estimated}s on this CPU (target {target_secs}s)"
    );
    Recommendation::Argon2id {
        memory_kib,
        time_cost,
        threads,
        estimated_secs: estimated,
        explanation,
    }
}

/// Choose PBKDF2 iterations for a target unlock time.
pub fn recommend_pbkdf2(iterations_per_sec: u64, target_secs: f64) -> Recommendation {
    let iterations = ((target_secs * iterations_per_sec as f64).round() as u64).max(1_000);
    let estimated = iterations
        .checked_div(iterations_per_sec)
        .map(|value| value.max(1))
        .unwrap_or(0);
    let explanation = format!(
        "pbkdf2, {iterations} iterations -> ~{estimated}s on this CPU (target {target_secs}s)"
    );
    Recommendation::Pbkdf2 {
        iterations,
        estimated_secs: estimated,
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BENCH: &str = "\
# Tests are approximate using memory only (no I/O benchmarks).
# PBKDF2-sha256:      9075 iterations per second for 256 key length
# PBKDF2-sha512:      2933 iterations per second for 256 key length
# Argon2i:            2 iterations per second, 1048576 KiB memory usage, 4 parallel threads
# Argon2id:           3 iterations per second, 1048576 KiB memory usage, 4 parallel threads
# Cipher-speed: aes-cbc 1000 MiB/s
";

    #[test]
    fn parses_benchmark_output() {
        let bench = parse(BENCH);
        assert_eq!(bench.pbkdf2_sha256, Some(9075));
        assert_eq!(bench.pbkdf2_sha512, Some(2933));
        let argon = bench.argon2id.unwrap();
        assert_eq!(argon.iterations_per_sec as u64, 3);
        assert_eq!(argon.memory_kib, 1_048_576);
        assert_eq!(argon.threads, 4);
        assert_eq!(bench.ciphers[0].name, "aes-cbc");
    }

    #[test]
    fn recommends_argon2id_near_target() {
        let speed = Argon2Speed {
            iterations_per_sec: 3.0,
            memory_kib: 1_048_576,
            threads: 4,
        };
        let rec = recommend_argon2id(&speed, 6.0, None, None);
        match rec {
            Recommendation::Argon2id {
                time_cost,
                estimated_secs,
                ..
            } => {
                assert_eq!(time_cost, 18);
                assert_eq!(estimated_secs, 6);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn argon2_time_cost_never_drops_below_cryptsetup_minimum() {
        let speed = Argon2Speed {
            iterations_per_sec: 3.0,
            memory_kib: 1_048_576,
            threads: 4,
        };
        match recommend_argon2id(&speed, 0.1, None, None) {
            Recommendation::Argon2id { time_cost, .. } => assert_eq!(time_cost, 4),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn recommends_pbkdf2_iterations() {
        let rec = recommend_pbkdf2(1000, 6.0);
        assert_eq!(
            rec,
            Recommendation::Pbkdf2 {
                iterations: 6000,
                estimated_secs: 6,
                explanation: "pbkdf2, 6000 iterations -> ~6s on this CPU (target 6s)".into(),
            }
        );
    }
}

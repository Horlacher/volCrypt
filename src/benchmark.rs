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

fn first_number(text: &str) -> Option<&str> {
    text.split_whitespace()
        .find(|token| token.parse::<f64>().is_ok())
}

fn number_before<'a>(line: &'a str, needle: &str) -> Option<&'a str> {
    let (left, _) = line.split_once(needle)?;
    left.split_whitespace().last()
}

/// Parse the human output of `cryptsetup benchmark`.
///
/// Handles both the modern table output (no colons, lowercase `argon2id`,
/// `N memory`) and the older `# PBKDF2-sha256: ...` / `# Argon2i: ...` style.
pub fn parse(text: &str) -> Benchmark {
    let mut bench = Benchmark::default();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("pbkdf2-sha256") {
            bench.pbkdf2_sha256 = first_number(line).and_then(|n| n.parse().ok());
        } else if lower.contains("pbkdf2-sha512") {
            bench.pbkdf2_sha512 = first_number(line).and_then(|n| n.parse().ok());
        } else if lower.contains("argon2id") {
            bench.argon2id = parse_argon2(&lower);
        } else if lower.contains("argon2i") {
            bench.argon2i = parse_argon2(&lower);
        } else if lower.contains("mib/s") {
            let rest = line.trim_start_matches('#').trim();
            let rest = rest
                .strip_prefix("Cipher-speed:")
                .or_else(|| rest.strip_prefix("cipher-speed:"))
                .unwrap_or(rest)
                .trim();
            let mut parts = rest.split_whitespace();
            if let Some(name) = parts.next() {
                bench.ciphers.push(CipherSpeed {
                    name: name.to_string(),
                    throughput: parts.collect::<Vec<_>>().join(" "),
                });
            }
        }
    }
    bench
}

fn parse_argon2(line: &str) -> Option<Argon2Speed> {
    let iterations_per_sec = first_number(line)?.parse().ok()?;
    let memory_kib = number_before(line, "kib memory usage")
        .or_else(|| number_before(line, "memory"))
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_048_576);
    let threads = number_before(line, "parallel threads")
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

/// Choose argon2id parameters for a target key-derivation time.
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

/// Choose PBKDF2 iterations for a target key-derivation time.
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

    const MODERN_BENCH: &str = "\
# Tests are approximate using memory only (no storage IO).
PBKDF2-sha1       123456 iterations per second for 256-bit key
PBKDF2-sha256     654321 iterations per second for 256-bit key
PBKDF2-sha512     321098 iterations per second for 256-bit key
PBKDF2-ripemd160  123456 iterations per second for 256-bit key
PBKDF2-whirlpool  1234 iterations per second for 256-bit key
argon2i       4 iterations, 1048576 memory, 4 parallel threads (CPUs) for 256-bit key (requested 2000 ms time)
argon2id      5 iterations, 1048576 memory, 4 parallel threads (CPUs) for 256-bit key (requested 2000 ms time)
#     Algorithm |       Key |      Encryption |      Decryption
        aes-cbc        128b      1234.5 MiB/s      1200.5 MiB/s
     serpent-cbc        128b       900.0 MiB/s       890.0 MiB/s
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
    fn parses_real_cryptsetup_benchmark_output() {
        let bench = parse(MODERN_BENCH);
        assert_eq!(bench.pbkdf2_sha256, Some(654_321));
        assert_eq!(bench.pbkdf2_sha512, Some(321_098));

        let argon = bench.argon2id.unwrap();
        assert_eq!(argon.iterations_per_sec, 5.0);
        assert_eq!(argon.memory_kib, 1_048_576);
        assert_eq!(argon.threads, 4);
        assert_eq!(bench.argon2i.unwrap().iterations_per_sec, 4.0);

        assert_eq!(bench.ciphers.len(), 2);
        assert_eq!(bench.ciphers[0].name, "aes-cbc");
        assert_eq!(
            bench.ciphers[0].throughput,
            "128b 1234.5 MiB/s 1200.5 MiB/s"
        );
        assert_eq!(bench.ciphers[1].name, "serpent-cbc");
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

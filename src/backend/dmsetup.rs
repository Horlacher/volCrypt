//! `dmsetup` helpers.

use crate::backend::CommandRunner;

/// Names of currently open device-mapper mappings.
pub fn open_mappings(runner: &dyn CommandRunner) -> Vec<String> {
    let out = runner.run("dmsetup", &["info", "-c", "--noheadings", "-o", "name"]);
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

//! LVM stacking detection (display only, never an LVM manager).

use crate::backend::CommandRunner;
use crate::model::LvmInfo;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvRow {
    pub pv_name: String,
    pub vg_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvRow {
    pub lv_path: String,
    pub vg_name: String,
    pub lv_name: String,
}

fn rows(runner: &dyn CommandRunner, program: &str, args: &[&str]) -> Vec<Vec<String>> {
    let out = runner.run(program, args);
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .map(|line| line.split_whitespace().map(str::to_string).collect())
        .collect()
}

pub fn pvs(runner: &dyn CommandRunner) -> Vec<PvRow> {
    rows(runner, "pvs", &["--noheadings", "-o", "pv_name,vg_name"])
        .into_iter()
        .filter_map(|fields| {
            Some(PvRow {
                pv_name: fields.first()?.clone(),
                vg_name: fields.get(1).cloned().unwrap_or_default(),
            })
        })
        .collect()
}

pub fn lvs(runner: &dyn CommandRunner) -> Vec<LvRow> {
    rows(
        runner,
        "lvs",
        &["--noheadings", "-o", "lv_path,vg_name,lv_name"],
    )
    .into_iter()
    .filter_map(|fields| {
        Some(LvRow {
            lv_path: fields.first()?.clone(),
            vg_name: fields.get(1).cloned().unwrap_or_default(),
            lv_name: fields.get(2).cloned().unwrap_or_default(),
        })
    })
    .collect()
}

/// Detect LUKS<->LVM stacking for an open mapper and its container.
pub fn detect(
    runner: &dyn CommandRunner,
    mapper: Option<&str>,
    container: Option<&str>,
) -> LvmInfo {
    if let Some(mapper) = mapper {
        let pv_rows = pvs(runner);
        let matching: Vec<&PvRow> = pv_rows
            .iter()
            .filter(|row| row.pv_name == mapper || row.pv_name == format!("/dev/mapper/{mapper}"))
            .collect();
        if !matching.is_empty() {
            let mut names: Vec<String> = matching
                .iter()
                .map(|row| row.vg_name.clone())
                .filter(|vg| !vg.is_empty())
                .collect();
            names.sort();
            names.dedup();
            if !names.is_empty() {
                return LvmInfo::LuksOnLvm { vgs: names };
            }
        }
    }

    if let Some(container) = container {
        for lv in lvs(runner) {
            if lv.lv_path == container || container == format!("/dev/{}/{}", lv.vg_name, lv.lv_name)
            {
                return LvmInfo::LvmOnLuks {
                    lv_path: lv.lv_path,
                    vg: (!lv.vg_name.is_empty()).then_some(lv.vg_name),
                    lv: (!lv.lv_name.is_empty()).then_some(lv.lv_name),
                };
            }
        }
    }

    LvmInfo::None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::MockRunner;

    #[test]
    fn detects_luks_on_lvm() {
        let runner = MockRunner::new();
        runner.on("pvs", |_, _| {
            CommandOutput::ok("  /dev/mapper/cryptroot   vg0\n  /dev/sdb   vg1\n")
        });
        runner.on("vgs", |_, _| CommandOutput::ok("  vg0\n  vg1\n"));
        let lvm = detect(&runner, Some("cryptroot"), Some("/dev/sda2"));
        assert_eq!(
            lvm,
            LvmInfo::LuksOnLvm {
                vgs: vec!["vg0".to_string()]
            }
        );
    }

    #[test]
    fn empty_vg_name_does_not_report_unrelated_vgs() {
        let runner = MockRunner::new();
        runner.on("pvs", |_, _| CommandOutput::ok("/dev/mapper/cryptroot\n"));
        runner.on("vgs", |_, _| CommandOutput::ok("vg1\n"));
        assert_eq!(
            detect(&runner, Some("cryptroot"), Some("/dev/sda2")),
            LvmInfo::None
        );
    }

    #[test]
    fn detects_lvm_on_luks() {
        let runner = MockRunner::new();
        runner.on("pvs", |_, _| CommandOutput::ok(""));
        runner.on("lvs", |_, _| {
            CommandOutput::ok("  /dev/vg0/root  vg0  root\n  /dev/vg0/data  vg0  data\n")
        });
        let lvm = detect(&runner, Some("cryptroot"), Some("/dev/vg0/data"));
        assert_eq!(
            lvm,
            LvmInfo::LvmOnLuks {
                lv_path: "/dev/vg0/data".into(),
                vg: Some("vg0".into()),
                lv: Some("data".into()),
            }
        );
    }

    #[test]
    fn no_lvm_returns_none() {
        let runner = MockRunner::new();
        assert_eq!(
            detect(&runner, Some("data"), Some("/dev/sda1")),
            LvmInfo::None
        );
    }
}

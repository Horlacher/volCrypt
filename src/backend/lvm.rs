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
    pub size: String,
    pub attr: String,
    pub pool_lv: Option<String>,
    pub data_percent: Option<u8>,
    pub metadata_percent: Option<u8>,
}

impl LvRow {
    pub fn kind_label(&self) -> &'static str {
        match self.attr.chars().next() {
            Some('t') => "thin pool",
            Some('V') => "thin volume",
            Some('r') => "raid",
            Some('-') => "normal",
            _ => "lv",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VgRow {
    pub vg_name: String,
    pub size: String,
    pub free: String,
    pub lv_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThinPoolRow {
    pub vg_name: String,
    pub lv_name: String,
    pub size: String,
    pub data_percent: Option<u8>,
    pub metadata_percent: Option<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LvmInventory {
    pub pvs: Vec<PvRow>,
    pub vgs: Vec<VgRow>,
    pub lvs: Vec<LvRow>,
    pub pools: Vec<ThinPoolRow>,
}

impl LvmInventory {
    pub fn scan(runner: &dyn CommandRunner) -> Self {
        if let Some(inv) = scan_fullreport(runner) {
            return inv;
        }
        let lvs = lvs(runner);
        let pools = lvs
            .iter()
            .filter(|lv| lv.attr.starts_with('t'))
            .map(|lv| ThinPoolRow {
                vg_name: lv.vg_name.clone(),
                lv_name: lv.lv_name.clone(),
                size: lv.size.clone(),
                data_percent: lv.data_percent,
                metadata_percent: lv.metadata_percent,
            })
            .collect();
        Self {
            pvs: pvs(runner),
            vgs: vgs(runner),
            lvs,
            pools,
        }
    }
}

fn scan_fullreport(runner: &dyn CommandRunner) -> Option<LvmInventory> {
    let out = runner.run(
        "lvm",
        &[
            "fullreport",
            "--reportformat",
            "json",
            "-o",
            "pv_name,vg_name,vg_size,vg_free,lv_count,lv_path,lv_name,lv_size,lv_attr,pool_lv,data_percent,metadata_percent",
        ],
    );
    if !out.success {
        return None;
    }
    parse_fullreport_json(&out.stdout)
}

fn parse_fullreport_json(text: &str) -> Option<LvmInventory> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let reports = v.get("report")?.as_array()?;
    let mut pvs_out = Vec::new();
    let mut vgs_out = Vec::new();
    let mut lvs_out = Vec::new();
    let mut saw_pv = false;
    let mut saw_vg = false;
    let mut saw_lv = false;
    for report in reports {
        if let Some(arr) = report.get("pv").and_then(|x| x.as_array()) {
            saw_pv = true;
            for row in arr {
                let pv_name = row
                    .get("pv_name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if pv_name.is_empty() {
                    continue;
                }
                pvs_out.push(PvRow {
                    pv_name,
                    vg_name: row
                        .get("vg_name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        if let Some(arr) = report.get("vg").and_then(|x| x.as_array()) {
            saw_vg = true;
            for row in arr {
                let vg_name = row
                    .get("vg_name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if vg_name.is_empty() {
                    continue;
                }
                vgs_out.push(VgRow {
                    vg_name,
                    size: row
                        .get("vg_size")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    free: row
                        .get("vg_free")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    lv_count: json_u64(row, "lv_count").unwrap_or(0) as usize,
                });
            }
        }
        if let Some(arr) = report.get("lv").and_then(|x| x.as_array()) {
            saw_lv = true;
            for row in arr {
                let lv_path = row
                    .get("lv_path")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if lv_path.is_empty() {
                    continue;
                }
                lvs_out.push(LvRow {
                    lv_path,
                    vg_name: row
                        .get("vg_name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    lv_name: row
                        .get("lv_name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    size: row
                        .get("lv_size")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    attr: row
                        .get("lv_attr")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    pool_lv: row
                        .get("pool_lv")
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                        .filter(|s| !s.is_empty()),
                    data_percent: json_percent(row, "data_percent"),
                    metadata_percent: json_percent(row, "metadata_percent"),
                });
            }
        }
    }
    let has_error_log = v
        .get("log")
        .and_then(|x| x.as_array())
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.get("log_type").and_then(|x| x.as_str()) == Some("error"))
        });
    let has_rows = !pvs_out.is_empty() || !vgs_out.is_empty() || !lvs_out.is_empty();
    // A fullreport that logged errors but yielded no usable rows is not a
    // successful inventory (e.g. exit-0 permission errors on this host) - fall
    // back to the per-command path. A report that did yield rows still parses.
    if has_error_log && !has_rows {
        return None;
    }
    // A non-empty report missing any expected pv/vg/lv section is likely a
    // format mismatch or partial output; fall back to the per-command path
    // rather than silently producing a partial inventory. An empty report
    // (no VGs) stays valid.
    let complete = reports.is_empty() || (saw_pv && saw_vg && saw_lv);
    if !complete {
        return None;
    }
    let pools = lvs_out
        .iter()
        .filter(|lv| lv.attr.starts_with('t'))
        .map(|lv| ThinPoolRow {
            vg_name: lv.vg_name.clone(),
            lv_name: lv.lv_name.clone(),
            size: lv.size.clone(),
            data_percent: lv.data_percent,
            metadata_percent: lv.metadata_percent,
        })
        .collect();
    Some(LvmInventory {
        pvs: pvs_out,
        vgs: vgs_out,
        lvs: lvs_out,
        pools,
    })
}

/// Parse an LVM percent (`"92.00"`, `"-"`) as round/clamp `0..=100`.
pub fn parse_percent(value: &str) -> Option<u8> {
    let value = value.trim();
    if value.is_empty() || value == "-" {
        return None;
    }
    let parsed: f32 = value.parse().ok()?;
    if !parsed.is_finite() {
        return None;
    }
    Some(parsed.round().clamp(0.0, 100.0) as u8)
}

fn json_u64(v: &serde_json::Value, key: &str) -> Option<u64> {
    let x = v.get(key)?;
    if let Some(s) = x.as_str() {
        return s.parse().ok();
    }
    // Mirror the string path: a count must be an integer, so fractional
    // numbers are rejected instead of silently truncated.
    x.as_u64().or_else(|| {
        x.as_f64()
            .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
            .map(|n| n as u64)
    })
}

fn json_percent(v: &serde_json::Value, key: &str) -> Option<u8> {
    let x = v.get(key)?;
    if let Some(s) = x.as_str() {
        return parse_percent(s);
    }
    let n = x.as_f64()?;
    if !n.is_finite() {
        return None;
    }
    Some(n.round().clamp(0.0, 100.0) as u8)
}

/// Device-mapper name for an LV (`<vg>-<lv>` with hyphens doubled inside
/// each component, matching LVM's /dev/mapper naming).
pub fn dm_name(vg: &str, lv: &str) -> String {
    format!("{}-{}", vg.replace('-', "--"), lv.replace('-', "--"))
}

/// Split on an explicit separator, keeping empty fields.
fn rows(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    separator: &str,
) -> Vec<Vec<String>> {
    let out = runner.run(program, args);
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.split(separator)
                .map(|f| f.trim().to_string())
                .collect()
        })
        .collect()
}

fn field(fields: &[String], index: usize) -> String {
    fields.get(index).cloned().unwrap_or_default()
}

fn opt_field(fields: &[String], index: usize) -> Option<String> {
    let value = field(fields, index);
    (!value.is_empty()).then_some(value)
}

pub fn pvs(runner: &dyn CommandRunner) -> Vec<PvRow> {
    rows(
        runner,
        "pvs",
        &["--noheadings", "--separator", "|", "-o", "pv_name,vg_name"],
        "|",
    )
    .into_iter()
    .filter_map(|fields| {
        let pv_name = fields.first()?.clone();
        if pv_name.is_empty() {
            return None;
        }
        Some(PvRow {
            pv_name,
            vg_name: field(&fields, 1),
        })
    })
    .collect()
}

pub fn vgs(runner: &dyn CommandRunner) -> Vec<VgRow> {
    rows(
        runner,
        "vgs",
        &[
            "--noheadings",
            "--separator",
            "|",
            "-o",
            "vg_name,vg_size,vg_free,lv_count",
        ],
        "|",
    )
    .into_iter()
    .filter_map(|fields| {
        let vg_name = fields.first()?.clone();
        if vg_name.is_empty() {
            return None;
        }
        Some(VgRow {
            vg_name,
            size: field(&fields, 1),
            free: field(&fields, 2),
            lv_count: field(&fields, 3).parse().unwrap_or(0),
        })
    })
    .collect()
}

pub fn lvs(runner: &dyn CommandRunner) -> Vec<LvRow> {
    rows(
        runner,
        "lvs",
        &[
            "--noheadings",
            "--separator",
            "|",
            "-o",
            "lv_path,vg_name,lv_name,lv_size,lv_attr,pool_lv,data_percent,metadata_percent",
        ],
        "|",
    )
    .into_iter()
    .filter_map(|fields| {
        let lv_path = fields.first()?.clone();
        if lv_path.is_empty() {
            return None;
        }
        Some(LvRow {
            lv_path,
            vg_name: field(&fields, 1),
            lv_name: field(&fields, 2),
            size: field(&fields, 3),
            attr: field(&fields, 4),
            pool_lv: opt_field(&fields, 5),
            data_percent: parse_percent(&field(&fields, 6)),
            metadata_percent: parse_percent(&field(&fields, 7)),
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
    fn dm_name_doubles_hyphens_inside_components() {
        assert_eq!(dm_name("my-vg", "data-1"), "my--vg-data--1");
        assert_eq!(dm_name("vg0", "home"), "vg0-home");
    }

    #[test]
    fn detects_luks_on_lvm() {
        let runner = MockRunner::new();
        runner.on("pvs", |_, _| {
            CommandOutput::ok("/dev/mapper/cryptroot|vg0\n/dev/sdb|vg1\n")
        });
        runner.on("vgs", |_, _| CommandOutput::ok("vg0|||\nvg1|||\n"));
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
        runner.on("pvs", |_, _| CommandOutput::ok("/dev/mapper/cryptroot|\n"));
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
            CommandOutput::ok("/dev/vg0/root|vg0|root|||||\n/dev/vg0/data|vg0|data|||||\n")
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

    #[test]
    fn inventory_parses_vgs_lvs_and_thin_pool() {
        let runner = MockRunner::new();
        runner.on("pvs", |args, _| {
            assert!(args.iter().any(|a| a == "|"), "{args:?}");
            CommandOutput::ok("/dev/mapper/cryptroot|vg0\n")
        });
        runner.on("vgs", |_, _| {
            CommandOutput::ok("vg0|100.00g|20.00g|3\nvg1|50g|50g|0\n")
        });
        runner.on("lvs", |_, _| {
            CommandOutput::ok(
                "/dev/vg0/root|vg0|root|50g|-wi-ao----||- |-\n\
                 /dev/vg0/pool|vg0|pool|900g|twiaotz---||92.50|40.00\n\
                 /dev/vg0/thin1|vg0|thin1|10g|Vwi-ao---- |pool|92.50|40.00\n",
            )
        });
        let inv = LvmInventory::scan(&runner);
        assert_eq!(inv.pvs.len(), 1);
        assert_eq!(inv.vgs[0].vg_name, "vg0");
        assert_eq!(inv.vgs[0].free, "20.00g");
        assert_eq!(inv.vgs[0].lv_count, 3);
        assert_eq!(inv.lvs.len(), 3);
        assert_eq!(inv.lvs[0].pool_lv, None);
        assert_eq!(inv.lvs[0].data_percent, None);
        assert_eq!(inv.lvs[0].kind_label(), "normal");
        assert_eq!(inv.lvs[2].pool_lv.as_deref(), Some("pool"));
        assert_eq!(inv.lvs[1].kind_label(), "thin pool");
        assert_eq!(inv.lvs[2].kind_label(), "thin volume");
        assert_eq!(inv.pools.len(), 1);
        assert_eq!(inv.pools[0].lv_name, "pool");
        assert_eq!(inv.pools[0].data_percent, Some(93));
        assert_eq!(inv.pools[0].metadata_percent, Some(40));
    }

    #[test]
    fn parse_fullreport_json_reads_real_shape() {
        let json = r#"{
          "report": [
            {
              "pv": [{"pv_name":"/dev/sda2","vg_name":"vg0"}],
              "vg": [{"vg_name":"vg0","vg_size":"<100.00g","vg_free":"10.00g","lv_count":"2"}],
              "lv": [
                {"lv_path":"/dev/vg0/root","vg_name":"vg0","lv_name":"root","lv_size":"50.00g","lv_attr":"-wi-ao----","pool_lv":"","data_percent":"","metadata_percent":""}
              ]
            }
          ]
        }"#;
        let inv = parse_fullreport_json(json).expect("parsed");
        assert_eq!(inv.pvs.len(), 1);
        assert_eq!(inv.vgs[0].vg_name, "vg0");
        assert_eq!(inv.lvs[0].lv_path, "/dev/vg0/root");
    }

    #[test]
    fn parse_fullreport_json_empty_report_is_some() {
        let inv = parse_fullreport_json(r#"{"report":[]}"#).expect("empty report is valid");
        assert!(inv.pvs.is_empty());
        assert!(inv.vgs.is_empty());
        assert!(inv.lvs.is_empty());
    }

    #[test]
    fn parse_fullreport_json_partial_report_is_none() {
        // Only a pv section: partial output must fall back, not parse as a
        // partial inventory.
        let pv_only = r#"{"report":[{"pv":[{"pv_name":"/dev/sda2","vg_name":"vg0"}]}]}"#;
        assert!(parse_fullreport_json(pv_only).is_none());
        let no_lv = r#"{"report":[{"pv":[{"pv_name":"/dev/sda2","vg_name":"vg0"}],"vg":[{"vg_name":"vg0","vg_size":"100.00g","vg_free":"10.00g","lv_count":"0"}]}]}"#;
        assert!(parse_fullreport_json(no_lv).is_none());
    }

    #[test]
    fn parse_fullreport_json_empty_report_with_error_log_is_none() {
        // Captured/sanitized shape: exit-0 fullreport on a host without dm
        // permission (LVM 2.03.39) - no rows, but an error log.
        let json = r#"{
            "report": [],
            "log": [
                {"log_seq_num":"1","log_type":"error","log_message":"/dev/mapper/control: open failed: Permission denied"},
                {"log_seq_num":"2","log_type":"error","log_message":"Failure to communicate with kernel device-mapper driver."}
            ]
        }"#;
        assert!(parse_fullreport_json(json).is_none());
    }

    #[test]
    fn parse_fullreport_json_warning_only_log_still_parses() {
        let json = r#"{
            "report": [{"pv":[],"vg":[],"lv":[]}],
            "log": [{"log_seq_num":"1","log_type":"warning","log_message":"something odd"}]
        }"#;
        let inv = parse_fullreport_json(json).expect("warnings do not block a complete report");
        assert!(inv.pvs.is_empty());
        assert!(inv.vgs.is_empty());
        assert!(inv.lvs.is_empty());
    }

    #[test]
    fn fullreport_error_log_falls_back_to_three_commands() {
        let runner = MockRunner::new();
        let json =
            r#"{"report":[],"log":[{"log_seq_num":"1","log_type":"error","log_message":"no dm"}]}"#
                .to_string();
        runner.on("lvm", move |_, _| CommandOutput::ok(json.clone()));
        runner.on("pvs", |_, _| CommandOutput::ok("/dev/sda2|vg0\n"));
        runner.on("vgs", |_, _| CommandOutput::ok("vg0|100.00g|10.00g|1\n"));
        runner.on("lvs", |_, _| {
            CommandOutput::ok("/dev/vg0/root|vg0|root|50g|-wi-ao----||- |-\n")
        });
        let inv = LvmInventory::scan(&runner);
        assert_eq!(inv.pvs.len(), 1);
        assert_eq!(inv.vgs.len(), 1);
        assert_eq!(inv.lvs.len(), 1);
        assert_eq!(runner.calls_for("lvm").len(), 1);
        assert_eq!(runner.calls_for("pvs").len(), 1);
        assert_eq!(runner.calls_for("vgs").len(), 1);
        assert_eq!(runner.calls_for("lvs").len(), 1);
    }

    #[test]
    fn parse_fullreport_json_accepts_string_and_number_values() {
        let json = r#"{
          "report": [
            {
              "pv": [{"pv_name":"/dev/sda2","vg_name":"vg0"}],
              "vg": [{"vg_name":"vg0","vg_size":"100.00g","vg_free":"10.00g","lv_count":3}],
              "lv": [
                {"lv_path":"/dev/vg0/pool","vg_name":"vg0","lv_name":"pool","lv_size":"900g","lv_attr":"twiaotz---","pool_lv":"","data_percent":92.5,"metadata_percent":40}
              ]
            }
          ]
        }"#;
        let inv = parse_fullreport_json(json).expect("parsed");
        assert_eq!(inv.vgs[0].lv_count, 3);
        assert_eq!(inv.lvs[0].data_percent, Some(93));
        assert_eq!(inv.lvs[0].metadata_percent, Some(40));
    }

    #[test]
    fn json_u64_accepts_integral_numbers_only() {
        let v = serde_json::json!({
            "string": "7",
            "integer": 8,
            "float_integral": 9.0,
            "float_fraction": 9.5,
            "negative": -1,
            "null": null,
        });
        assert_eq!(json_u64(&v, "string"), Some(7));
        assert_eq!(json_u64(&v, "integer"), Some(8));
        assert_eq!(json_u64(&v, "float_integral"), Some(9));
        assert_eq!(json_u64(&v, "float_fraction"), None);
        assert_eq!(json_u64(&v, "negative"), None);
        assert_eq!(json_u64(&v, "null"), None);
        assert_eq!(json_u64(&v, "missing"), None);
    }

    #[test]
    fn scan_fullreport_matches_fallback_inventory() {
        let fullreport = r#"{
          "report": [
            {
              "pv": [{"pv_name":"/dev/mapper/cryptroot","vg_name":"vg0"}],
              "vg": [{"vg_name":"vg0","vg_size":"100.00g","vg_free":"10.00g","lv_count":"3"}],
              "lv": [
                {"lv_path":"/dev/vg0/root","vg_name":"vg0","lv_name":"root","lv_size":"50g","lv_attr":"-wi-ao----","pool_lv":"","data_percent":"","metadata_percent":""},
                {"lv_path":"/dev/vg0/pool","vg_name":"vg0","lv_name":"pool","lv_size":"900g","lv_attr":"twiaotz---","pool_lv":"","data_percent":"92.50","metadata_percent":"40.00"},
                {"lv_path":"/dev/vg0/thin1","vg_name":"vg0","lv_name":"thin1","lv_size":"10g","lv_attr":"Vwi-ao----","pool_lv":"pool","data_percent":"92.50","metadata_percent":"40.00"}
              ]
            }
          ]
        }"#;
        let via_fullreport = MockRunner::new();
        let json = fullreport.to_string();
        via_fullreport.on("lvm", move |_, _| CommandOutput::ok(json.clone()));
        via_fullreport.on("pvs", |_, _| CommandOutput::ok(""));
        via_fullreport.on("vgs", |_, _| CommandOutput::ok(""));
        via_fullreport.on("lvs", |_, _| CommandOutput::ok(""));

        let via_fallback = MockRunner::new();
        via_fallback.on("lvm", |_, _| CommandOutput::fail(1, "no fullreport"));
        via_fallback.on("pvs", |_, _| {
            CommandOutput::ok("/dev/mapper/cryptroot|vg0\n")
        });
        via_fallback.on("vgs", |_, _| CommandOutput::ok("vg0|100.00g|10.00g|3\n"));
        via_fallback.on("lvs", |_, _| {
            CommandOutput::ok(
                "/dev/vg0/root|vg0|root|50g|-wi-ao----||- |-\n\
                 /dev/vg0/pool|vg0|pool|900g|twiaotz---||92.50|40.00\n\
                 /dev/vg0/thin1|vg0|thin1|10g|Vwi-ao----|pool|92.50|40.00\n",
            )
        });

        let inv_full = LvmInventory::scan(&via_fullreport);
        let inv_fallback = LvmInventory::scan(&via_fallback);
        assert_eq!(inv_full, inv_fallback);
        assert_eq!(via_fullreport.calls_for("lvm").len(), 1);
        assert_eq!(via_fullreport.calls_for("pvs").len(), 0);
        assert_eq!(via_fullreport.calls_for("vgs").len(), 0);
        assert_eq!(via_fullreport.calls_for("lvs").len(), 0);
        assert_eq!(via_fallback.calls_for("lvm").len(), 1);
        assert_eq!(via_fallback.calls_for("pvs").len(), 1);
        assert_eq!(via_fallback.calls_for("vgs").len(), 1);
        assert_eq!(via_fallback.calls_for("lvs").len(), 1);
    }

    #[test]
    fn missing_lvm_binaries_return_empty_inventory() {
        let runner = MockRunner::new();
        let inv = LvmInventory::scan(&runner);
        assert!(
            inv.pvs.is_empty() && inv.vgs.is_empty() && inv.lvs.is_empty() && inv.pools.is_empty()
        );
    }

    #[test]
    fn percent_parsing_rounds_clamps_and_rejects_dash() {
        assert_eq!(parse_percent("92.00"), Some(92));
        assert_eq!(parse_percent("105.4"), Some(100));
        assert_eq!(parse_percent("-"), None);
        assert_eq!(parse_percent(""), None);
        assert_eq!(parse_percent("x"), None);
    }
}

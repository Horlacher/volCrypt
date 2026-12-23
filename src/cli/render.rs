//! Plain-text rendering for the CLI: tables and inspect output.

use std::path::Path;

use crate::model::{Device, InspectReport, OpenState, Severity, WarningIndicator};
use crate::render::table::sanitize_controls;

const GREEN: &str = "\x1b[0;32m";
const RED: &str = "\x1b[0;31m";
const YELLOW: &str = "\x1b[0;33m";
const GREY: &str = "\x1b[0;90m";
const BLUE: &str = "\x1b[0;34m";
const CYAN: &str = "\x1b[0;36m";
const MAGENTA: &str = "\x1b[0;35m";
const LIGHT_MAGENTA: &str = "\x1b[0;95m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";

fn paint(enabled: bool, color: &str, text: &str) -> String {
    let text = sanitize_controls(text);
    if enabled {
        format!("{color}{text}{RESET}")
    } else {
        text
    }
}

pub(super) fn print_device_table(devices: &[Device], crypttab: &Path, color: bool) {
    println!(
        "=== All Encrypted Volumes (merged from disks and {}) ===",
        sanitize_controls(&crypttab.display().to_string())
    );
    println!();
    print!("{}", render_device_table(devices, color, terminal_width()));
    println!();
    println!("Legend:");
    println!("  State: OPENED / CLOSED / OFFLINE");
    println!("  Ctab:  YES (green) / NO (grey); filter `/yes` matches in-crypttab rows");
    println!("  Warn:  OK / WARN / ERROR; findings are listed in Inspect");
    println!("  Size:  container size; `-` when the backing device is absent");
    println!(
        "  Label: FS label and/or volume header label; header label in [brackets] when both differ"
    );
    println!("  UUID:  expands with width, shortened with `…` when tight; full value in inspect / --json");
    println!("  Format: LUKS1/LUKS2/BITLK/TCRYPT/PLAIN; shown in Inspect and --json");
}

/// Render the shared main table. Width is in terminal cells; output has no ANSI
/// when `color` is false. `COLUMNS` or terminal width controls UUID shrinking.
pub fn render_device_table(devices: &[Device], color: bool, total_width: usize) -> String {
    use crate::render::table::{
        format_size, pad_left, pad_right, responsive_layout, truncate_end, truncate_middle,
        uuid_display_with_peers, ContentWidths, MainColumn, MAIN_COLUMNS,
    };

    let mut content = ContentWidths::default();
    for device in devices {
        content.observe(MainColumn::Name, device.display_name());
        content.observe(MainColumn::Ctab, device.ctab_label());
        content.observe(MainColumn::State, device.open.label());
        content.observe(MainColumn::Warn, device.warning_indicator().label());
        let size = device
            .backing
            .as_ref()
            .and_then(|backing| backing.size.as_deref())
            .filter(|size| !size.is_empty())
            .unwrap_or("-");
        content.observe(MainColumn::Size, &format_size(size));
        content.observe(
            MainColumn::Device,
            device.device_path.as_deref().unwrap_or("-"),
        );
        content.observe(MainColumn::Label, &device.label_text());
        content.observe(MainColumn::Uuid, device.uid.as_deref().unwrap_or("-"));
    }
    let layout = responsive_layout(total_width, &content);
    let widths = layout.all_widths();
    let name_width = widths[0];
    let ctab_width = widths[1];
    let state_width = widths[2];
    let warn_width = widths[3];
    let size_width = widths[4];
    let device_width = widths[5];
    let label_width = layout.label_width;
    let uuid_width = layout.uuid_width;

    let mut visible_columns: Vec<&str> = MAIN_COLUMNS[..6].to_vec();
    if label_width.is_some() {
        visible_columns.push(MAIN_COLUMNS[6]);
    }
    if uuid_width.is_some() {
        visible_columns.push(MAIN_COLUMNS[7]);
    }
    let header_cells: Vec<String> = visible_columns
        .iter()
        .zip(widths.iter())
        .map(|(label, width)| pad_right(&truncate_end(label, *width), *width))
        .collect();
    let header = header_cells.join(" ");
    let rule = "=".repeat(header.chars().count());
    let mut lines = vec![header, rule];

    let mut sorted = devices.to_vec();
    sorted.sort_by(|left, right| {
        left.display_name()
            .cmp(right.display_name())
            .then_with(|| left.key.cmp(&right.key))
    });
    let uuid_peers: Vec<&str> = sorted
        .iter()
        .filter_map(|device| device.uid.as_deref())
        .filter(|uuid| !uuid.is_empty())
        .collect();

    for device in &sorted {
        let display_name = device.display_name();
        let name_raw = truncate_end(display_name, name_width);
        let name_cell = pad_right(&name_raw, name_width);
        let name_cell = if display_name == "-" {
            paint(color, GREY, &name_cell)
        } else {
            name_cell
        };

        let ctab_raw = pad_right(device.ctab_label(), ctab_width);
        let ctab_cell = if device.is_session() {
            paint(color, YELLOW, &ctab_raw)
        } else if device.in_crypttab() {
            paint(color, GREEN, &ctab_raw)
        } else {
            paint(color, GREY, &ctab_raw)
        };

        let state = device.open.label();
        let state_raw = pad_right(state, state_width);
        let state_cell = match device.open {
            OpenState::Opened => paint(color, GREEN, &state_raw),
            OpenState::Offline => paint(color, RED, &state_raw),
            OpenState::Closed => state_raw,
        };

        let warning = device.warning_indicator();
        let warn_raw = pad_right(warning.label(), warn_width);
        let warn_cell = match warning {
            WarningIndicator::NotAssessed => warn_raw,
            WarningIndicator::Assessed(Severity::Ok)
            | WarningIndicator::Assessed(Severity::Info) => paint(color, GREEN, &warn_raw),
            WarningIndicator::Assessed(Severity::Warn) => paint(color, YELLOW, &warn_raw),
            WarningIndicator::Assessed(Severity::Error) => paint(color, RED, &warn_raw),
        };

        let size = device
            .backing
            .as_ref()
            .and_then(|backing| backing.size.as_deref())
            .filter(|size| !size.is_empty())
            .unwrap_or("-");
        let size_cell = pad_left(&truncate_end(&format_size(size), size_width), size_width);

        let device_raw =
            truncate_middle(device.device_path.as_deref().unwrap_or("-"), device_width);
        let device_cell = pad_right(&device_raw, device_width);
        let device_cell = if device.device_path.is_none() {
            paint(color, GREY, &device_cell)
        } else {
            device_cell
        };

        let mut cells = vec![
            name_cell,
            ctab_cell,
            state_cell,
            warn_cell,
            size_cell,
            device_cell,
        ];
        if let Some(label_width) = label_width {
            cells.push(pad_right(
                &truncate_end(&device.label_text(), label_width),
                label_width,
            ));
        }
        if let Some(uuid_width) = uuid_width {
            cells.push(pad_right(
                &uuid_display_with_peers(device.uid.as_deref(), uuid_width, &uuid_peers),
                uuid_width,
            ));
        }
        lines.push(cells.join(" "));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn terminal_width() -> usize {
    if let Some(columns) = std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|columns| *columns > 0)
    {
        return columns;
    }
    crossterm::terminal::size()
        .map(|(width, _)| width as usize)
        .ok()
        .filter(|width| *width > 0)
        .unwrap_or(100)
}

pub(super) fn metadata_text(value: Option<&str>) -> String {
    match value {
        Some(value) if !value.is_empty() => sanitize_controls(value),
        _ => "(none)".into(),
    }
}

fn field(color: bool, label: &str, value: &str) -> String {
    field_rendered(color, label, &sanitize_controls(value))
}

fn field_rendered(color: bool, label: &str, value: &str) -> String {
    format!(
        "    {}{:<20}{} : {}",
        if color { GREY } else { "" },
        sanitize_controls(label),
        if color { RESET } else { "" },
        value
    )
}

fn section(color: bool, title: &str) -> String {
    format!(
        "\n  {}{}{}",
        if color { BOLD } else { "" },
        title,
        if color { RESET } else { "" }
    )
}

fn stack_tone_ansi(tone: crate::inspect_view::StackTone) -> &'static str {
    match tone {
        crate::inspect_view::StackTone::Physical => BLUE,
        crate::inspect_view::StackTone::Aggregate => CYAN,
        crate::inspect_view::StackTone::Virtual => MAGENTA,
        crate::inspect_view::StackTone::Encryption => YELLOW,
        crate::inspect_view::StackTone::File => LIGHT_MAGENTA,
        crate::inspect_view::StackTone::Storage => GREEN,
        crate::inspect_view::StackTone::Muted => GREY,
    }
}

fn stack_line(spans: &[crate::inspect_view::StackSpan], color: bool) -> String {
    let mut line = String::new();
    for span in spans {
        let text = sanitize_controls(&span.text);
        if !color {
            line.push_str(&text);
            continue;
        }
        let ansi = stack_tone_ansi(span.role.tone());
        if matches!(span.role, crate::inspect_view::StackRole::Layer(_)) {
            line.push_str(BOLD);
            line.push_str(ansi);
            line.push_str(&text);
            line.push_str(RESET);
        } else {
            line.push_str(ansi);
            line.push_str(&text);
            line.push_str(RESET);
        }
    }
    line
}

// CLI inspect output consumes the same section model as the TUI; formatting
// stays plain text, but content and order come from `build_sections`.
pub fn print_inspect(report: &InspectReport, color: bool) {
    use crate::inspect_view::{build_sections, InspectRow, SectionId};

    println!();
    println!(
        "{}{} {}: {}{}",
        if color { BOLD } else { "" },
        if color { "\x1b[0;36m" } else { "" },
        if report.device.mapper.is_some() {
            "Mapping"
        } else {
            "Device"
        },
        sanitize_controls(report.device.display_name()),
        if color { RESET } else { "" }
    );
    println!("{}", "-".repeat(60));

    let sections = build_sections(report, &[]);
    for sec in &sections {
        println!("{}", section(color, sec.title));
        if sec.id == SectionId::Filesystem {
            print_capacity(color, report, &sec.rows);
            continue;
        }
        if sec.id == SectionId::Lvm {
            print_lvm(report);
            continue;
        }
        for row in &sec.rows {
            match row {
                InspectRow::Field { label, value, .. } => {
                    println!("{}", field(color, label, value.text()));
                }
                InspectRow::Item { text, .. } => {
                    println!("    {}", sanitize_controls(text));
                }
                InspectRow::Stack { spans, .. } => {
                    println!("    {}", stack_line(spans, color));
                }
                InspectRow::Gauge {
                    percent_label,
                    used,
                    free,
                    total,
                    ..
                } => {
                    let text = match percent_label {
                        Some(pct) if !used.is_empty() => {
                            format!("{used} used ({pct}) of {total}, {free} free")
                        }
                        _ => "usage unavailable".to_string(),
                    };
                    println!("    {}", sanitize_controls(&text));
                }
            }
        }
    }
}

fn pool_text_lines(
    indent: &str,
    header: &str,
    data: Option<u8>,
    metadata: Option<u8>,
    bar_width: usize,
) -> Vec<String> {
    use crate::inspect_view::{bar_string, percent_cell};
    let mut lines = vec![format!("{}{}", indent, sanitize_controls(header))];
    for (label, percent) in [("data", data), ("metadata", metadata)] {
        let bar = bar_string(percent, bar_width);
        let pct = percent_cell(percent.map(|p| format!("{p}%")).as_deref());
        let warn = if percent.is_some_and(|p| p >= 90) {
            " ⚠"
        } else {
            ""
        };
        lines.push(format!(
            "{indent}  {:<8} {} {}{}",
            label,
            sanitize_controls(&bar),
            pct,
            warn
        ));
    }
    lines
}

fn print_pool_lines(
    indent: &str,
    header: &str,
    data: Option<u8>,
    metadata: Option<u8>,
    bar_width: usize,
) {
    for line in pool_text_lines(indent, header, data, metadata, bar_width) {
        println!("{line}");
    }
}

fn print_capacity(
    color: bool,
    report: &InspectReport,
    capacity_rows: &[crate::inspect_view::InspectRow],
) {
    use crate::inspect_view::{
        bar_string, capacity_groups, fill_capacity_pools, parse_df_percent, percent_cell,
        CapacityColumns,
    };
    let cols = CapacityColumns::for_width(100, 8);
    let mut groups = capacity_groups(&report.device.mounts);
    fill_capacity_pools(&mut groups, report);
    let detail = |group: &crate::inspect_view::CapacityGroup| match &group.df {
        Some(df) => format!("{} used · {} free · {}", df.used, df.avail, df.size),
        None => "usage unavailable".to_string(),
    };
    for group in &groups {
        let percent = group
            .df
            .as_ref()
            .and_then(|df| parse_df_percent(&df.percent));
        let bar = bar_string(percent, cols.bar as usize);
        let pct = percent_cell(percent.and(group.df.as_ref().map(|df| df.percent.as_str())));
        let usage = format!("{bar} {pct}  {}", detail(group));
        if group.mounts.len() == 1 {
            let mount = &group.mounts[0];
            let fstype = mount.fstype.as_deref().unwrap_or("?");
            let label = mount
                .label
                .as_deref()
                .map(|label| format!("[{label}] "))
                .unwrap_or_default();
            println!(
                "{}",
                field(color, &mount.target, &format!("({fstype}) {label}{usage}"))
            );
            // The label is already on the line above; only the UUID is new.
            if let Some(uuid) = &group.uuid {
                println!("    {}", sanitize_controls(&format!("UUID={uuid}")));
            }
        } else {
            let fstype = group.fstype.as_deref().unwrap_or("?");
            let identity = match &group.label {
                Some(label) if !label.is_empty() => format!("{label} · {fstype}"),
                _ => fstype.to_string(),
            };
            println!(
                "{}",
                field(
                    color,
                    &group.source,
                    &format!("({identity}) shared by {} mounts", group.mounts.len())
                )
            );
            if let Some(uuid) = &group.uuid {
                println!("    {}", sanitize_controls(&format!("UUID={uuid}")));
            }
            println!("    {}", sanitize_controls(&usage));
            for mount in &group.mounts {
                let fstype = mount.fstype.as_deref().unwrap_or("?");
                let label = mount
                    .label
                    .as_deref()
                    .map(|label| format!("[{label}]"))
                    .unwrap_or_default();
                let subvol = crate::inspect_view::subvol_detail(mount).unwrap_or_default();
                let text = format!("({fstype}) {label} {subvol}");
                println!("{}", field(color, &mount.target, text.trim_end()));
            }
        }
    }
    let available_rows: Vec<&crate::inspect_view::InspectRow> = capacity_rows
        .iter()
        .filter(|row| matches!(row.key(), crate::inspect_view::RowKey::Available { .. }))
        .collect();
    if groups.is_empty() && available_rows.is_empty() {
        println!("    nothing mounted");
    }
    let mut seen = std::collections::BTreeSet::new();
    for group in &groups {
        let Some(pool) = &group.pool else { continue };
        if seen.insert((pool.vg.clone(), pool.name.clone())) {
            print_pool_lines(
                "    ",
                &format!("thin pool {}/{}", pool.vg, pool.name),
                pool.data_percent,
                pool.metadata_percent,
                cols.bar as usize,
            );
        }
    }
    for row in &available_rows {
        if let crate::inspect_view::InspectRow::Item { text, .. } = row {
            println!("    {}", sanitize_controls(text));
        }
    }
}

fn lvm_lines(report: &InspectReport) -> Vec<String> {
    let Some(lvm) = &report.lvm else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for vg in &lvm.vgs {
        let mut parts: Vec<String> = Vec::new();
        if !vg.size.is_empty() {
            parts.push(vg.size.clone());
        }
        if !vg.free.is_empty() {
            parts.push(format!("{} free", vg.free));
        }
        parts.push(format!("{} LVs", vg.lv_count));
        lines.push(format!(
            "    VG {}  {}",
            sanitize_controls(&vg.name),
            sanitize_controls(&parts.join(" · "))
        ));
        for lv in lvm
            .lvs
            .iter()
            .filter(|lv| lv.vg == vg.name && !lv.attr.starts_with('t'))
        {
            let mut text = format!("{}  {}", lv.name, lv.size);
            let mounts: Vec<&crate::model::MountPoint> = report
                .device
                .mounts
                .iter()
                .filter(|mount| crate::inspect_view::lv_matches_source(lv, &mount.source))
                .collect();
            if let Some(first) = mounts.first() {
                if let Some(fstype) = &first.fstype {
                    text.push_str(&format!("  {fstype}"));
                }
                let targets: Vec<&str> = mounts.iter().map(|m| m.target.as_str()).collect();
                text.push_str(&format!("  {}", targets.join(" ")));
            }
            lines.push(format!("      {}", sanitize_controls(&text)));
        }
        for pool in lvm.pools.iter().filter(|pool| pool.vg == vg.name) {
            let bar = crate::inspect_view::CapacityColumns::for_width(100, 8).bar as usize;
            lines.extend(pool_text_lines(
                "    ",
                &format!("Thin pool {}/{}  {}", pool.vg, pool.name, pool.size),
                pool.data_percent,
                pool.metadata_percent,
                bar,
            ));
        }
    }
    lines
}

fn print_lvm(report: &InspectReport) {
    for line in lvm_lines(report) {
        println!("{line}");
    }
}

pub fn print_header_backup_check(check: &crate::model::HeaderBackupCheck, device: &str) {
    use crate::model::HeaderBackupVerdict;
    let age = check
        .age_secs
        .map(|secs| {
            if secs >= 86_400 {
                format!("{} days old", secs / 86_400)
            } else if secs >= 3_600 {
                format!("{} hours old", secs / 3_600)
            } else {
                format!("{} seconds old", secs)
            }
        })
        .unwrap_or_else(|| "age unknown".to_string());
    let size = if check.exists {
        format!("{} bytes", check.size)
    } else {
        "missing".to_string()
    };
    println!(
        "backup : {} ({}, {})",
        crate::render::table::sanitize_controls(&check.path.display().to_string()),
        age,
        size
    );
    let live = check
        .live_header
        .as_ref()
        .map(|h| format!("LUKS{}, UUID {}", h.version, h.uuid))
        .unwrap_or_else(|| "unknown".to_string());
    let backup = check
        .backup_header
        .as_ref()
        .map(|h| format!("LUKS{}, UUID {}", h.version, h.uuid))
        .unwrap_or_else(|| "unreadable".to_string());
    println!(
        "device : {} ({})",
        crate::render::table::sanitize_controls(device),
        crate::render::table::sanitize_controls(&live)
    );
    println!(
        "backup : {}",
        crate::render::table::sanitize_controls(&backup)
    );
    let summary = crate::actions::header::summarize_backup_check(check);
    let verdict = match check.verdict {
        HeaderBackupVerdict::Match => "MATCH",
        HeaderBackupVerdict::Stale => "STALE",
        HeaderBackupVerdict::Invalid => "INVALID",
        HeaderBackupVerdict::Unreadable => "UNREADABLE",
        HeaderBackupVerdict::Missing => "MISSING",
    };
    println!(
        "verdict: {} - {}",
        verdict,
        crate::render::table::sanitize_controls(&summary)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect_view::SECTION_ORDER;
    use crate::model::{
        Device, DeviceSource, HeaderProbe, LvInfo, LvmReport, OpenState, ThinPoolInfo, VgInfo,
        VolumeFormat,
    };

    #[test]
    fn stack_line_styles_roles_and_strips_controls() {
        use crate::inspect_view::{StackRole, StackSpan};
        use crate::model::StackKind;

        let spans = vec![
            StackSpan {
                text: "sda".into(),
                role: StackRole::Layer(StackKind::Disk),
            },
            StackSpan {
                text: " · ".into(),
                role: StackRole::Connector,
            },
            StackSpan {
                text: "1.8T".into(),
                role: StackRole::Size,
            },
            StackSpan {
                text: "\x1b[31m".into(),
                role: StackRole::Detail,
            },
        ];
        assert_eq!(stack_line(&spans, false), "sda · 1.8T\\x1b[31m");
        let colored = stack_line(&spans, true);
        assert!(
            colored.contains("\x1b[1m\x1b[0;34msda\x1b[0m"),
            "{colored:?}"
        );
        assert!(colored.contains("\x1b[0;36m1.8T\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\\x1b[31m"), "{colored:?}");
    }

    fn report() -> InspectReport {
        InspectReport {
            device: Device {
                stack: Vec::new(),
                key: "data".into(),
                name: "data".into(),
                display: None,
                source: DeviceSource::Standalone,
                container: Some("/dev/sda1".into()),
                device_path: Some("/dev/sda1".into()),
                crypttab: None,
                mapper: Some("data".into()),
                open: OpenState::Opened,
                header: HeaderProbe::Na,
                format: VolumeFormat::Unknown,
                uid: None,
                backing: None,
                fs: None,
                mounts: Vec::new(),
                lvm: Default::default(),
                warnings: Vec::new(),
            },
            keyfile: None,
            open_mode: None,
            fstab: Vec::new(),
            lvm: Some(LvmReport {
                vgs: vec![VgInfo {
                    name: "vg0".into(),
                    size: "100g".into(),
                    free: "20g".into(),
                    lv_count: 2,
                }],
                lvs: vec![
                    LvInfo {
                        path: "/dev/vg0/home".into(),
                        vg: "vg0".into(),
                        name: "home".into(),
                        size: "10g".into(),
                        pool: Some("pool".into()),
                        attr: "Vwi-ao----".into(),
                    },
                    LvInfo {
                        path: "/dev/vg0/pool".into(),
                        vg: "vg0".into(),
                        name: "pool".into(),
                        size: "90g".into(),
                        pool: None,
                        attr: "twi-aotz--".into(),
                    },
                ],
                pools: vec![ThinPoolInfo {
                    vg: "vg0".into(),
                    name: "pool".into(),
                    size: "90g".into(),
                    data_percent: Some(92),
                    metadata_percent: Some(40),
                }],
            }),
            available: Vec::new(),
            header_backup: None,
            container_file: None,
        }
    }

    #[test]
    fn inspect_sections_are_printed_in_the_pinned_order() {
        let report = report();
        let sections = crate::inspect_view::build_sections(&report, &[]);
        let positions: Vec<usize> = sections
            .iter()
            .map(|section| {
                SECTION_ORDER
                    .iter()
                    .position(|id| *id == section.id)
                    .unwrap()
            })
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "{positions:?}"
        );
    }

    #[test]
    fn lvm_lines_list_vg_lv_and_pool_without_duplicating_the_pool_lv() {
        let lines = lvm_lines(&report());
        let text = lines.join("\n");
        assert!(text.contains("VG vg0"), "{text}");
        assert!(text.contains("home  10g"), "{text}");
        assert!(text.contains("Thin pool vg0/pool"), "{text}");
        assert!(text.contains("92% ⚠"), "{text}");
        assert!(
            !lines
                .iter()
                .any(|line| line.trim_start().starts_with("pool  90g")),
            "pool LV listed as an LV row:\n{text}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("Thin pool vg0/pool"))
                .count(),
            1,
            "{text}"
        );
    }
}

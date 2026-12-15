//! Plain-text rendering for the CLI: tables and inspect output.

use std::path::Path;

use crate::model::{Device, InspectReport, OpenState, Severity, WarningIndicator};
use crate::render::table::sanitize_controls;

const GREEN: &str = "\x1b[0;32m";
const RED: &str = "\x1b[0;31m";
const YELLOW: &str = "\x1b[0;33m";
const GREY: &str = "\x1b[0;90m";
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
        uuid_display_with_peers, MAIN_COLUMNS,
    };

    let layout = responsive_layout(total_width);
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
            WarningIndicator::Assessed(Severity::Ok) => paint(color, GREEN, &warn_raw),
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

// CLI inspect output consumes the same section model as the TUI; formatting
// stays plain text, but content and order come from `build_sections`.
pub fn print_inspect(report: &InspectReport, color: bool) {
    use crate::inspect_view::{build_sections, InspectRow, RowKey, SectionId};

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
        sanitize_controls(&report.device.name),
        if color { RESET } else { "" }
    );
    println!("{}", "-".repeat(60));

    let sections = build_sections(report, &[]);
    for sec in &sections {
        println!("{}", section(color, sec.title));
        if sec.id == SectionId::Capacity {
            print_capacity(color, report);
            continue;
        }
        for row in &sec.rows {
            match row {
                InspectRow::Field { label, value, .. } => {
                    println!("{}", field(color, label, value.text()));
                }
                InspectRow::Item { key, text, .. } => match key {
                    RowKey::Fstab { target } => {
                        println!("{}", field(color, target, text));
                    }
                    _ => {
                        println!("    {}", sanitize_controls(text));
                    }
                },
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

fn print_capacity(color: bool, report: &InspectReport) {
    let groups = crate::inspect_view::capacity_groups(&report.device.mounts);
    for group in &groups {
        if group.mounts.len() == 1 {
            let mount = &group.mounts[0];
            println!("{}", field(color, &mount.target, &mount_usage_text(mount)));
        } else {
            let fstype = group.fstype.as_deref().unwrap_or("?");
            println!(
                "{}",
                field(
                    color,
                    &group.source,
                    &format!("({fstype}) shared by {} mounts", group.mounts.len())
                )
            );
            if let Some(first) = group.mounts.first() {
                if !first.stack.is_empty() {
                    println!("    {}", sanitize_controls(&first.stack.join(" → ")));
                }
            }
            for mount in &group.mounts {
                println!("{}", field(color, &mount.target, &mount_usage_text(mount)));
            }
        }
    }
    if groups.is_empty() {
        println!("    not mounted");
    }
}

fn mount_usage_text(mount: &crate::model::MountPoint) -> String {
    let usage = mount
        .df
        .as_ref()
        .map(|df| {
            format!(
                " - {} used ({}) of {}, {} free",
                df.used, df.percent, df.size, df.avail
            )
        })
        .unwrap_or_default();
    format!(
        "({}) {}{}",
        mount.fstype.as_deref().unwrap_or("?"),
        mount
            .label
            .as_deref()
            .map(|label| format!("[{label}]"))
            .unwrap_or_default(),
        usage
    )
}

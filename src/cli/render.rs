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

// NOTE: Inspect rendering is intentionally duplicated between the CLI text
// output and the TUI renderer. Both consume InspectReport but target different
// output media (plain/ANSI lines vs ratatui widgets). Keep fields in sync.
pub fn print_inspect(report: &InspectReport, color: bool) {
    print_inspect_preamble(report, color);

    if let Some(backing) = &report.device.backing {
        print_backing(color, backing);
    }

    print_volume_header(color, &report.device);

    print_findings(color, &report.device);

    if let Some(open_mode) = &report.open_mode {
        print_open_mode(color, open_mode);
    }

    print_filesystem(color, &report.device);

    if !report.device.mounts.is_empty() {
        print_mounts(color, &report.device.mounts);
    }

    if !report.fstab.is_empty() {
        print_fstab(color, &report.fstab);
    }
}

fn print_inspect_preamble(report: &InspectReport, color: bool) {
    let device = &report.device;
    println!();
    println!(
        "{}{} {}: {}{}",
        if color { BOLD } else { "" },
        if color { "\x1b[0;36m" } else { "" },
        if device.mapper.is_some() {
            "Mapping"
        } else {
            "Device"
        },
        sanitize_controls(&device.name),
        if color { RESET } else { "" }
    );
    println!("{}", "-".repeat(60));
    println!(
        "{}",
        field(
            color,
            "Device",
            device.device_path.as_deref().unwrap_or("(none)")
        )
    );
    let state = match device.open {
        OpenState::Opened => paint(color, GREEN, "OPENED"),
        OpenState::Closed => paint(color, GREY, "CLOSED"),
        OpenState::Offline => paint(color, RED, "OFFLINE"),
    };
    println!("{}", field_rendered(color, "State", &state));
    if let Some(mapper) = &device.mapper {
        println!(
            "{}",
            field_rendered(
                color,
                "Mapper",
                &paint(color, GREEN, &format!("/dev/mapper/{mapper}"))
            )
        );
    }
    let in_crypttab = if device.in_crypttab() {
        paint(color, GREEN, "YES")
    } else {
        paint(color, GREY, "NO")
    };
    println!("{}", field_rendered(color, "In crypttab", &in_crypttab));
    if let Some(entry) = &device.crypttab {
        println!("{}", field(color, "Options", &entry.options.join(",")));
    }
    if let Some(keyfile) = &report.keyfile {
        let text = if keyfile.exists {
            if keyfile.insecure {
                paint(
                    color,
                    YELLOW,
                    &format!(
                        "{} - {} - group/other bits set; should be 0600 or 0400",
                        keyfile.path,
                        keyfile.perms.as_deref().unwrap_or("?")
                    ),
                )
            } else {
                paint(color, GREEN, &keyfile.path)
            }
        } else {
            paint(color, RED, &format!("{} (missing)", keyfile.path))
        };
        println!("{}", field_rendered(color, "Keyfile", &text));
    }
}

fn print_backing(color: bool, backing: &crate::model::LsblkInfo) {
    println!("{}", section(color, "Backing device"));
    if let Some(model) = &backing.model {
        println!("{}", field(color, "Model", model));
    }
    if let Some(size) = &backing.size {
        println!("{}", field(color, "Size", size));
    }
    if let Some(sec) = backing.logical_sector {
        println!("{}", field(color, "Logical sector", &format!("{sec} B")));
    }
    if let Some(sec) = backing.physical_sector {
        println!("{}", field(color, "Physical sector", &format!("{sec} B")));
    }
    if backing.read_only {
        println!(
            "{}",
            field_rendered(color, "Read-only", &paint(color, YELLOW, "yes"))
        );
    }
    if let Some(partname) = &backing.partname {
        println!("{}", field(color, "Partition name", partname));
    }
    if let Some(parent) = &backing.pkname {
        println!("{}", field(color, "Parent device", parent));
    }
    if let Some(serial) = &backing.serial {
        println!("{}", field(color, "Serial", serial));
    }
    if let Some(wwn) = &backing.wwn {
        println!("{}", field(color, "WWN", wwn));
    }
}

fn print_volume_header(color: bool, device: &Device) {
    println!("{}", section(color, "Volume header"));
    match &device.header {
        crate::model::HeaderProbe::Valid(header) => print_valid_header(color, header),
        crate::model::HeaderProbe::Bitlk(header) => print_bitlk_header(color, header),
        crate::model::HeaderProbe::Tcrypt(header) => print_tcrypt_header(color, header),
        crate::model::HeaderProbe::Plain => print_plain_header(color, device.crypttab.as_ref()),
        crate::model::HeaderProbe::Invalid => {
            println!(
                "{}",
                field_rendered(color, "Header", &paint(color, RED, "INVALID"))
            );
        }
        crate::model::HeaderProbe::Na => {
            println!(
                "{}",
                field_rendered(color, "Header", &paint(color, YELLOW, "N/A"))
            );
        }
    }
}

fn print_valid_header(color: bool, header: &crate::model::LuksHeader) {
    println!(
        "{}",
        field_rendered(color, "Header", &paint(color, GREEN, "VALID"))
    );
    println!("{}", field(color, "Version", &header.version.to_string()));
    if let Some(cipher) = &header.cipher {
        println!("{}", field(color, "Cipher", cipher));
    }
    if let Some(key_size) = &header.key_size {
        println!("{}", field(color, "Key size", key_size));
    }
    if !header.uuid.is_empty() {
        println!("{}", field(color, "Volume UUID", &header.uuid));
    }
    if let Some(pbkdf) = &header.pbkdf {
        println!("{}", field(color, "PBKDF", pbkdf));
    }
    print_keyslots(color, header);
    if header.version == 2 {
        println!(
            "{}",
            field(color, "Label", header.label.as_deref().unwrap_or("(none)"))
        );
        println!(
            "{}",
            field(
                color,
                "Subsystem",
                header.subsystem.as_deref().unwrap_or("(none)")
            )
        );
    }
}

fn print_keyslots(color: bool, header: &crate::model::LuksHeader) {
    let slots = header.enabled_slots();
    let ids: Vec<String> = slots.iter().map(|slot| slot.id.to_string()).collect();
    println!(
        "{}",
        field(
            color,
            "Key slots in use",
            &format!(
                "{}{}",
                slots.len(),
                if ids.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", ids.join(","))
                }
            )
        )
    );
}

fn print_bitlk_header(color: bool, header: &crate::model::BitlkHeader) {
    println!(
        "{}",
        field_rendered(color, "Header", &paint(color, GREEN, "BITLK"))
    );
    if let Some(version) = &header.version {
        println!("{}", field(color, "Version", version));
    }
    if let Some(guid) = &header.guid {
        println!("{}", field(color, "GUID", guid));
    }
    if let Some(description) = &header.description {
        println!("{}", field(color, "Description", description));
    }
    if let Some(cipher) = &header.cipher {
        println!("{}", field(color, "Cipher", cipher));
    }
    if let Some(key_size) = &header.key_size {
        println!("{}", field(color, "Key size", key_size));
    }
    if let Some(created) = &header.created {
        println!("{}", field(color, "Created", created));
    }
    for slot in &header.keyslots {
        println!(
            "{}",
            field(
                color,
                &format!("Key slot {}", slot.id),
                slot.protection.as_deref().unwrap_or("(unknown protection)")
            )
        );
    }
}

fn print_tcrypt_header(color: bool, header: &crate::model::TcryptHeader) {
    let declared = header.cipher.is_none()
        && header.key_size.is_none()
        && !header.veracrypt
        && !header.hidden
        && !header.system;
    if declared {
        println!(
            "{}",
            field(
                color,
                "Header",
                &paint(
                    color,
                    YELLOW,
                    "TCRYPT (declared; passphrase required to dump)"
                )
            )
        );
    } else {
        println!(
            "{}",
            field_rendered(color, "Header", &paint(color, GREEN, "TCRYPT"))
        );
        if let Some(cipher) = &header.cipher {
            println!("{}", field(color, "Cipher", cipher));
        }
        if let Some(key_size) = &header.key_size {
            println!("{}", field(color, "Key size", key_size));
        }
    }
    if header.veracrypt {
        println!("{}", field(color, "VeraCrypt", "yes"));
    }
    if header.hidden {
        println!("{}", field(color, "Hidden header", "yes"));
    }
    if header.system {
        println!("{}", field(color, "System volume", "yes"));
    }
}

fn print_plain_header(color: bool, entry: Option<&crate::model::CrypttabEntry>) {
    println!(
        "{}",
        field_rendered(
            color,
            "Header",
            &paint(color, GREEN, "PLAIN (no on-disk header)")
        )
    );
    if let Some(entry) = entry {
        for option in &entry.options {
            if let Some(cipher) = option.strip_prefix("cipher=") {
                println!("{}", field(color, "Cipher", cipher));
            }
            if let Some(size) = option.strip_prefix("size=") {
                println!("{}", field(color, "Key size", size));
            }
        }
    }
}

fn print_findings(color: bool, device: &Device) {
    println!("{}", section(color, "Findings"));
    if device.warnings.is_empty() {
        match device.warning_indicator() {
            WarningIndicator::NotAssessed => {
                println!("{}", field(color, "N/A", "not assessed"));
            }
            WarningIndicator::Assessed(_) => {
                println!(
                    "{}",
                    field_rendered(color, "OK", &paint(color, GREEN, "no findings"))
                );
            }
        }
    } else {
        for warning in &device.warnings {
            let severity_color = match warning.severity {
                Severity::Ok => GREEN,
                Severity::Warn => YELLOW,
                Severity::Error => RED,
            };
            let message = format!("[{}] {}", warning.code, warning.message);
            println!(
                "{}",
                field_rendered(
                    color,
                    warning.severity.label(),
                    &paint(color, severity_color, &message),
                )
            );
        }
    }
}

fn print_open_mode(color: bool, open_mode: &crate::model::OpenMode) {
    println!("{}", section(color, "Open mode"));
    if let Some(cipher) = &open_mode.cipher {
        println!("{}", field(color, "Cipher", cipher));
    }
    if let Some(key_size) = &open_mode.key_size {
        println!("{}", field(color, "Key size", key_size));
    }
    if let Some(type_) = &open_mode.r#type {
        println!("{}", field(color, "Type", type_));
    }
    println!(
        "{}",
        field(
            color,
            "Mode",
            if open_mode.read_only {
                "read-only"
            } else {
                "read/write"
            }
        )
    );
}

fn print_filesystem(color: bool, device: &Device) {
    println!("{}", section(color, "Filesystem"));
    match &device.fs {
        Some(fs) => {
            println!("{}", field(color, "Type", &fs.fstype));
            if let Some(uuid) = &fs.uuid {
                println!("{}", field(color, "FS UUID", uuid));
            }
            if let Some(label) = &fs.label {
                println!("{}", field(color, "FS Label", label));
            }
        }
        None => println!("{}", field(color, "Type", "N/A")),
    }
}

fn print_mounts(color: bool, mounts: &[crate::model::MountPoint]) {
    println!("{}", section(color, "Mounts"));
    for mount in mounts {
        let df = mount
            .df
            .as_ref()
            .map(|df| {
                format!(
                    " - {} used ({}) of {}, {} free",
                    df.used, df.percent, df.size, df.avail
                )
            })
            .unwrap_or_default();
        println!(
            "{}",
            field(
                color,
                &mount.target,
                &format!(
                    "({}) {}{}",
                    mount.fstype.as_deref().unwrap_or("?"),
                    mount
                        .label
                        .as_deref()
                        .map(|l| format!(" [{l}]"))
                        .unwrap_or_default(),
                    df
                )
            )
        );
    }
}

fn print_fstab(color: bool, fstab: &[crate::model::FstabRef]) {
    println!("{}", section(color, "fstab"));
    for entry in fstab {
        println!(
            "{}",
            field(
                color,
                &entry.target,
                &format!("{} {} {}", entry.spec, entry.fstype, entry.options)
            )
        );
    }
}

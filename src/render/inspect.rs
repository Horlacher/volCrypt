//! Inspect panel, key-slot view and settings.

use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::app::{App, Screen};
use crate::model::{HeaderProbe, OpenState, Severity, WarningIndicator};
use crate::render::table::sanitize_controls;
use crate::render::{centered_area, colored, hint_line};

fn field(app: &App, label: &str, value: &str, color: Option<Color>) -> Line<'static> {
    let value_style = color.map(|c| colored(app, c)).unwrap_or_default();
    Line::from(vec![
        Span::styled(
            format!("    {:<20} : ", label),
            colored(app, Color::DarkGray),
        ),
        Span::styled(sanitize_controls(value), value_style),
    ])
}

fn section(app: &App, title: &str) -> Line<'static> {
    Line::from(Span::styled(
        format!("  {title}"),
        colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
    ))
}

pub fn render(frame: &mut Frame, app: &App, screen: &Screen) {
    match screen {
        Screen::Inspect {
            report,
            scroll,
            fstab_selected,
        } => render_inspect(frame, app, report.as_ref(), *scroll, *fstab_selected),
        Screen::Keys {
            device,
            header,
            selected,
            backup_exists,
        } => render_keys(
            frame,
            app,
            device,
            header.as_ref(),
            *selected,
            *backup_exists,
        ),
        Screen::Settings { selected, picker } => {
            render_settings(frame, app, *selected);
            if let Some(picker) = picker {
                crate::render::dialogs::render_picker(frame, app, picker);
            }
        }
        _ => {}
    }
}

// NOTE: Inspect rendering is intentionally duplicated between the CLI text
// output and the TUI renderer. Both consume InspectReport but target different
// output media (plain/ANSI lines vs ratatui widgets). Keep fields in sync.
fn render_inspect(
    frame: &mut Frame,
    app: &App,
    report: &crate::model::InspectReport,
    scroll: u16,
    fstab_selected: usize,
) {
    let device = &report.device;
    let mut lines = render_inspect_preamble(app, report);

    if let Some(backing) = &device.backing {
        lines.extend(render_backing(app, backing));
    }

    lines.extend(render_volume_header(app, device));
    lines.extend(render_findings(app, device));

    if let Some(mode) = &report.open_mode {
        lines.extend(render_open_mode(app, mode));
    }

    lines.extend(render_filesystem(app, device));

    if !device.mounts.is_empty() {
        lines.extend(render_mounts(app, device));
    }

    if !report.fstab.is_empty() {
        lines.extend(render_fstab(app, device, report, fstab_selected));
    }

    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(2)]).split(frame.area());
    let paragraph = Paragraph::new(lines)
        .block(Block::default().title(" Inspect ").borders(Borders::ALL))
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(paragraph, chunks[0]);

    frame.render_widget(
        Paragraph::new(render_inspect_footer(app, device, report))
            .block(Block::default().borders(Borders::TOP)),
        chunks[1],
    );
}

fn render_inspect_preamble(app: &App, report: &crate::model::InspectReport) -> Vec<Line<'static>> {
    let device = &report.device;
    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                " {} {}",
                if device.mapper.is_some() {
                    "Mapping:"
                } else {
                    "Device:"
                },
                sanitize_controls(&device.name)
            ),
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from("─".repeat(60)),
        field(
            app,
            "Device",
            device.device_path.as_deref().unwrap_or("(none)"),
            None,
        ),
    ];
    let (state, color) = match device.open {
        OpenState::Opened => ("OPENED", Color::Green),
        OpenState::Closed => ("CLOSED", Color::DarkGray),
        OpenState::Offline => ("OFFLINE", Color::Red),
    };
    lines.push(field(app, "State", state, Some(color)));
    let mount_text = match device.mounts.as_slice() {
        [] => "not mounted".to_string(),
        [only] => only.target.clone(),
        [first, rest @ ..] => format!("{} (and {} more)", first.target, rest.len()),
    };
    lines.push(field(
        app,
        "Mountpoint",
        &mount_text,
        Some(if device.mounts.is_empty() {
            Color::DarkGray
        } else {
            Color::Green
        }),
    ));
    if let Some(mapper) = &device.mapper {
        lines.push(field(
            app,
            "Mapper",
            &format!("/dev/mapper/{mapper}"),
            Some(Color::Green),
        ));
    }
    lines.push(field(
        app,
        "In crypttab",
        if device.in_crypttab() { "YES" } else { "NO" },
        Some(if device.in_crypttab() {
            Color::Green
        } else {
            Color::DarkGray
        }),
    ));
    if let Some(entry) = &device.crypttab {
        lines.push(field(app, "Options", &entry.options.join(","), None));
    }
    if let Some(keyfile) = &report.keyfile {
        if keyfile.exists {
            lines.push(field(
                app,
                "Keyfile",
                &format!(
                    "{}{}",
                    keyfile.path,
                    if keyfile.insecure {
                        " (group/other bits set; use 0600/0400)"
                    } else {
                        ""
                    }
                ),
                Some(if keyfile.insecure {
                    Color::Yellow
                } else {
                    Color::Green
                }),
            ));
        } else {
            lines.push(field(
                app,
                "Keyfile",
                &format!("{} (missing)", keyfile.path),
                Some(Color::Red),
            ));
        }
    }
    lines
}

fn render_inspect_footer(
    app: &App,
    device: &crate::model::Device,
    report: &crate::model::InspectReport,
) -> Line<'static> {
    let state_hint = match device.open {
        OpenState::Opened => "l lock",
        _ => "u unlock · U options",
    };
    let mount_hint = if report.fstab.is_empty() {
        ""
    } else if report.fstab.len() > 1 {
        " · ⇥ fstab · m mount"
    } else {
        " · m mount"
    };
    hint_line(
        app,
        &format!(" Esc back · j/k scroll · PgUp/PgDn · {state_hint}{mount_hint}"),
    )
}

fn render_backing(app: &App, backing: &crate::model::LsblkInfo) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "Backing device")];
    if let Some(model) = &backing.model {
        lines.push(field(app, "Model", model, None));
    }
    if let Some(size) = &backing.size {
        lines.push(field(app, "Size", size, None));
    }
    if let Some(sec) = backing.logical_sector {
        lines.push(field(app, "Logical sector", &format!("{sec} B"), None));
    }
    if let Some(sec) = backing.physical_sector {
        lines.push(field(app, "Physical sector", &format!("{sec} B"), None));
    }
    if backing.read_only {
        lines.push(field(app, "Read-only", "yes", Some(Color::Yellow)));
    }
    if let Some(partname) = &backing.partname {
        lines.push(field(app, "Partition name", partname, None));
    }
    if let Some(parent) = &backing.pkname {
        lines.push(field(app, "Parent device", parent, None));
    }
    if let Some(serial) = &backing.serial {
        lines.push(field(app, "Serial", serial, None));
    }
    if let Some(wwn) = &backing.wwn {
        lines.push(field(app, "WWN", wwn, None));
    }
    lines
}

fn render_volume_header(app: &App, device: &crate::model::Device) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "Volume header")];
    match &device.header {
        HeaderProbe::Valid(header) => lines.extend(render_valid_header(app, header)),
        HeaderProbe::Bitlk(header) => lines.extend(render_bitlk_header(app, header)),
        HeaderProbe::Tcrypt(header) => lines.extend(render_tcrypt_header(app, header)),
        HeaderProbe::Plain => lines.extend(render_plain_header(app, device)),
        HeaderProbe::Invalid => lines.push(field(app, "Header", "✖ INVALID", Some(Color::Red))),
        HeaderProbe::Na => lines.push(field(app, "Header", "⚠ N/A", Some(Color::Yellow))),
    }
    lines
}

fn render_valid_header(app: &App, header: &crate::model::LuksHeader) -> Vec<Line<'static>> {
    let mut lines = vec![field(app, "Header", "✔ VALID", Some(Color::Green))];
    lines.push(field(app, "Version", &header.version.to_string(), None));
    if let Some(cipher) = &header.cipher {
        lines.push(field(app, "Cipher", cipher, None));
    }
    if let Some(key_size) = &header.key_size {
        lines.push(field(app, "Key size", key_size, None));
    }
    if !header.uuid.is_empty() {
        lines.push(field(app, "Volume UUID", &header.uuid, None));
    }
    if let Some(pbkdf) = &header.pbkdf {
        lines.push(field(app, "PBKDF", pbkdf, None));
    }
    lines.extend(render_keyslots(app, header));
    if header.version == 2 {
        lines.push(field(
            app,
            "Label",
            header.label.as_deref().unwrap_or("(none)"),
            None,
        ));
        lines.push(field(
            app,
            "Subsystem",
            header.subsystem.as_deref().unwrap_or("(none)"),
            None,
        ));
    }
    lines
}

fn render_keyslots(app: &App, header: &crate::model::LuksHeader) -> Vec<Line<'static>> {
    let slots = header.enabled_slots();
    let ids: Vec<String> = slots.iter().map(|slot| slot.id.to_string()).collect();
    vec![field(
        app,
        "Key slots in use",
        &format!(
            "{}{}",
            slots.len(),
            if ids.is_empty() {
                String::new()
            } else {
                format!(" ({})", ids.join(","))
            }
        ),
        None,
    )]
}

fn render_bitlk_header(app: &App, header: &crate::model::BitlkHeader) -> Vec<Line<'static>> {
    let mut lines = vec![field(app, "Header", "✔ BITLK", Some(Color::Green))];
    if let Some(version) = &header.version {
        lines.push(field(app, "Version", version, None));
    }
    if let Some(guid) = &header.guid {
        lines.push(field(app, "GUID", guid, None));
    }
    if let Some(description) = &header.description {
        lines.push(field(app, "Description", description, None));
    }
    if let Some(cipher) = &header.cipher {
        lines.push(field(app, "Cipher", cipher, None));
    }
    if let Some(key_size) = &header.key_size {
        lines.push(field(app, "Key size", key_size, None));
    }
    if let Some(created) = &header.created {
        lines.push(field(app, "Created", created, None));
    }
    for slot in &header.keyslots {
        lines.push(field(
            app,
            &format!("Key slot {}", slot.id),
            slot.protection.as_deref().unwrap_or("(unknown protection)"),
            None,
        ));
    }
    lines
}

fn render_tcrypt_header(app: &App, header: &crate::model::TcryptHeader) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let declared = header.cipher.is_none()
        && header.key_size.is_none()
        && !header.veracrypt
        && !header.hidden
        && !header.system;
    if declared {
        lines.push(field(
            app,
            "Header",
            "TCRYPT (declared; passphrase required to dump)",
            Some(Color::Yellow),
        ));
    } else {
        lines.push(field(app, "Header", "✔ TCRYPT", Some(Color::Green)));
        if let Some(cipher) = &header.cipher {
            lines.push(field(app, "Cipher", cipher, None));
        }
        if let Some(key_size) = &header.key_size {
            lines.push(field(app, "Key size", key_size, None));
        }
    }
    if header.veracrypt {
        lines.push(field(app, "VeraCrypt", "yes", None));
    }
    if header.hidden {
        lines.push(field(app, "Hidden header", "yes", None));
    }
    if header.system {
        lines.push(field(app, "System volume", "yes", None));
    }
    lines
}

fn render_plain_header(app: &App, device: &crate::model::Device) -> Vec<Line<'static>> {
    let mut lines = vec![field(
        app,
        "Header",
        "PLAIN (no on-disk header)",
        Some(Color::Green),
    )];
    if let Some(entry) = &device.crypttab {
        for option in &entry.options {
            if let Some(cipher) = option.strip_prefix("cipher=") {
                lines.push(field(app, "Cipher", cipher, None));
            }
            if let Some(size) = option.strip_prefix("size=") {
                lines.push(field(app, "Key size", size, None));
            }
        }
    }
    lines
}

fn render_findings(app: &App, device: &crate::model::Device) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "Findings")];
    if device.warnings.is_empty() {
        match device.warning_indicator() {
            WarningIndicator::NotAssessed => lines.push(field(app, "N/A", "not assessed", None)),
            WarningIndicator::Assessed(_) => {
                lines.push(field(app, "OK", "no findings", Some(Color::Green)));
            }
        }
    } else {
        for warning in &device.warnings {
            let severity_color = match warning.severity {
                Severity::Ok => Color::Green,
                Severity::Warn => Color::Yellow,
                Severity::Error => Color::Red,
            };
            lines.push(field(
                app,
                warning.severity.label(),
                &format!("[{}] {}", warning.code, warning.message),
                Some(severity_color),
            ));
        }
    }
    lines
}

fn render_open_mode(app: &App, mode: &crate::model::OpenMode) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "Open mode")];
    if let Some(cipher) = &mode.cipher {
        lines.push(field(app, "Cipher", cipher, None));
    }
    if let Some(key_size) = &mode.key_size {
        lines.push(field(app, "Key size", key_size, None));
    }
    if let Some(type_) = &mode.r#type {
        lines.push(field(app, "Type", type_, None));
    }
    lines.push(field(
        app,
        "Mode",
        if mode.read_only {
            "read-only"
        } else {
            "read/write"
        },
        None,
    ));
    lines
}

fn render_filesystem(app: &App, device: &crate::model::Device) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "Filesystem")];
    match &device.fs {
        Some(fs) => {
            lines.push(field(app, "Type", &fs.fstype, None));
            if let Some(uuid) = &fs.uuid {
                lines.push(field(app, "FS UUID", uuid, None));
            }
            if let Some(label) = &fs.label {
                lines.push(field(app, "FS Label", label, None));
            }
        }
        None => lines.push(field(app, "Type", "N/A", None)),
    }
    lines
}

fn render_mounts(app: &App, device: &crate::model::Device) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "Mounts")];
    for mount in &device.mounts {
        let (usage, style) = match &mount.df {
            Some(df) => (
                format!(
                    "{} used ({}) of {}, {} free",
                    df.used, df.percent, df.size, df.avail
                ),
                usage_color(app, &df.percent),
            ),
            None => (String::new(), Style::default()),
        };
        lines.push(Line::from(vec![
            Span::styled(
                sanitize_controls(&format!("    {:<20} : ", mount.target)),
                colored(app, Color::DarkGray),
            ),
            Span::styled(
                sanitize_controls(&format!(
                    "{:<8} {}{}",
                    mount.fstype.as_deref().unwrap_or("?"),
                    mount
                        .label
                        .as_deref()
                        .map(|label| format!("[{label}] "))
                        .unwrap_or_default(),
                    usage
                )),
                style,
            ),
        ]));
    }
    lines
}

fn render_fstab(
    app: &App,
    device: &crate::model::Device,
    report: &crate::model::InspectReport,
    fstab_selected: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![section(app, "fstab")];
    for (index, entry) in report.fstab.iter().enumerate() {
        let mounted = device
            .mounts
            .iter()
            .any(|mount| mount.target == entry.target);
        let selected = index == fstab_selected;
        let marker = if selected { "▶" } else { " " };
        let color = if selected {
            Color::Cyan
        } else if mounted {
            Color::Green
        } else {
            Color::DarkGray
        };
        lines.push(Line::from(vec![
            Span::styled(
                sanitize_controls(&format!("  {marker} {:<18} : ", entry.target)),
                colored(app, Color::DarkGray),
            ),
            Span::styled(
                sanitize_controls(&format!(
                    "{} {} {}",
                    entry.spec, entry.fstype, entry.options
                )),
                colored(app, color),
            ),
        ]));
    }
    lines
}

fn usage_color(app: &App, percent: &str) -> Style {
    let value: u8 = percent.trim_end_matches('%').parse().unwrap_or(0);
    let color = if value >= 90 {
        Color::Red
    } else if value >= 80 {
        Color::Yellow
    } else {
        Color::Green
    };
    colored(app, color)
}

fn render_keys(
    frame: &mut Frame,
    app: &App,
    device: &str,
    header: Option<&crate::model::LuksHeader>,
    selected: usize,
    backup_exists: bool,
) {
    let area = centered_area(frame.area(), 86, 72);
    frame.render_widget(Clear, area);
    let block = Block::default().title(" Key slots ").borders(Borders::ALL);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(inner);
    let backup_path =
        crate::actions::default_header_backup_path(device.rsplit('/').next().unwrap_or(device));
    let backup_note = if backup_exists {
        "header backup: present".to_string()
    } else {
        format!(
            "WARNING: no header backup at {} - press b to back it up",
            backup_path.display()
        )
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" {}", sanitize_controls(device)),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!(" {}", sanitize_controls(&backup_note)),
                if backup_exists {
                    colored(app, Color::DarkGray)
                } else {
                    colored(app, Color::Yellow)
                },
            )),
        ])
        .wrap(Wrap { trim: false }),
        chunks[0],
    );
    let rows: Vec<Row> = header
        .map(|header| {
            header
                .keyslots
                .iter()
                .map(|slot| {
                    Row::new(vec![
                        slot.id.to_string(),
                        sanitize_controls(&slot.kind),
                        sanitize_controls(slot.pbkdf.as_deref().unwrap_or_default()),
                        slot.iterations.map(|v| v.to_string()).unwrap_or_default(),
                        slot.memory_kib.map(|v| v.to_string()).unwrap_or_default(),
                        slot.threads.map(|v| v.to_string()).unwrap_or_default(),
                    ])
                })
                .collect()
        })
        .unwrap_or_default();
    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(["slot", "kind", "PBKDF", "iterations", "memory", "threads"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .highlight_symbol("▶ ");
    let mut state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, chunks[1], &mut state);
    let destructive_key = colored(app, Color::Red).add_modifier(Modifier::BOLD);
    let destructive = colored(app, Color::Red);
    frame.render_widget(
        Paragraph::new(vec![
            hint_line(
                app,
                " c create · e edit · t test · b backup header · Esc back",
            ),
            Line::from(vec![
                Span::raw(" "),
                Span::styled("r", destructive_key),
                Span::styled(" remove (destructive)", destructive),
                Span::styled(" · ", colored(app, Color::DarkGray)),
                Span::styled("w", destructive_key),
                Span::styled(" wipe all (destructive)", destructive),
            ]),
        ]),
        chunks[2],
    );
}

fn render_settings(frame: &mut Frame, app: &App, selected: usize) {
    let settings = &app.settings;
    let rows = [
        ("unlock target (s)", settings.target_unlock_secs.to_string()),
        ("probe workers", app.ctx.workers.to_string()),
        (
            "color",
            if settings.color { "on" } else { "off" }.to_string(),
        ),
        (
            "df units",
            if app.ctx.df_human { "human" } else { "bytes" }.into(),
        ),
        (
            "key directory",
            sanitize_controls(&settings.keyfile_dir.display().to_string()),
        ),
        (
            "crypttab path",
            sanitize_controls(&app.ctx.crypttab_path.display().to_string()),
        ),
    ];
    let area = centered_area(frame.area(), 72, 60);
    frame.render_widget(Clear, area);
    let mut lines = vec![Line::from("")];
    for (index, (label, value)) in rows.iter().enumerate() {
        let focused = index == selected;
        lines.push(Line::from(vec![
            Span::styled(
                if focused { " ▶ " } else { "   " }.to_string(),
                colored(app, Color::Cyan),
            ),
            Span::styled(format!("{label:<20} : "), colored(app, Color::DarkGray)),
            Span::styled(
                sanitize_controls(value),
                if focused {
                    colored(app, Color::Cyan)
                } else {
                    Style::default()
                },
            ),
        ]));
        if *label == "probe workers" {
            lines.push(Line::from(Span::styled(
                "   Concurrent checks; output order is preserved.",
                colored(app, Color::DarkGray),
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(hint_line(
        app,
        " ↑↓ select · ←/→ change · ⏎ edit · F2/Ctrl+O pick · w workers · c color · d df · p crypttab · Esc back",
    ));
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().title(" Settings ").borders(Borders::ALL)),
        area,
    );
}

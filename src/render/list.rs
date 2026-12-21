//! Main device table.

use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::app::{App, SortColumn, Tab};
use crate::model::{Device, OpenState, Severity, WarningIndicator};
use crate::render::glyphs::{severity_style, state_glyph, volume_glyph, warning_glyph};
use crate::render::table::{
    format_size, pad_right, responsive_layout, truncate_end, truncate_middle,
    uuid_display_with_peers, MAIN_COLUMNS,
};
use crate::render::{colored, hint_line, hint_spans};

/// Gap between the fixed footer columns.
const FOOTER_GAP: usize = 2;

/// Comfortable widths for identity, mount and actions. The footer stops
/// growing once these fit; it never stretches across the full terminal.
const FOOTER_BASE_WIDTHS: [usize; 3] = [25, 24, 58];

/// The device column stays readable but never dominates: 14 to 25 cells.
const FOOTER_IDENTITY_MIN: usize = 14;

/// Fixed footer columns `[identity, mount, actions]` for a given width.
///
/// Columns keep their base width on wide terminals and shrink proportionally
/// as the terminal narrows, so content is ellipsized instead of losing its
/// alignment. The device column is clamped to a readable range while the
/// remaining room is split between the mount point and the actions hint.
fn footer_columns(total_width: usize) -> [usize; 3] {
    let available = total_width.saturating_sub(1 + 2 * FOOTER_GAP);
    let base_total: usize = FOOTER_BASE_WIDTHS.iter().sum();
    if available >= base_total {
        return FOOTER_BASE_WIDTHS;
    }
    let identity = (available * FOOTER_BASE_WIDTHS[0] / base_total)
        .clamp(FOOTER_IDENTITY_MIN, FOOTER_BASE_WIDTHS[0])
        .min(available);
    let rest = available - identity;
    let mount_base = FOOTER_BASE_WIDTHS[1];
    let mount = (rest * mount_base / (mount_base + FOOTER_BASE_WIDTHS[2])).min(mount_base);
    [identity, mount, rest - mount]
}

pub fn render_main(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(3),
    ])
    .split(area);

    crate::render::render_tab_header(frame, app, chunks[0], Tab::Volumes);
    render_table(frame, app, chunks[1]);
    render_footer(frame, app, chunks[2]);
}

fn render_table(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let table_width = area.width.saturating_sub(2) as usize;
    let layout = responsive_layout(table_width);
    let widths = layout.all_widths();
    let name_width = widths[0];
    let state_width = widths[2];
    let warn_width = widths[3];
    let size_width = widths[4];
    let device_width = widths[5];
    let label_width = layout.label_width;
    let uuid_width = layout.uuid_width;

    let indices = app.visible_indices();
    let uuid_peers: Vec<&str> = indices
        .iter()
        .filter_map(|index| app.devices[*index].uid.as_deref())
        .filter(|uuid| !uuid.is_empty())
        .collect();
    let rows: Vec<Row> = indices
        .iter()
        .map(|index| {
            let device = &app.devices[*index];
            let state_style = match device.open {
                OpenState::Opened => colored(app, Color::Green),
                OpenState::Offline => colored(app, Color::Red),
                OpenState::Closed => colored(app, Color::DarkGray),
            };
            let warning = device.warning_indicator();
            let warn_count = warning_count(device, warning);
            let warn_style = warning_style_for(app, warning);
            let state_g = state_glyph(device.open);
            let warn_g = warning_glyph(warning, warn_count);
            let size = format_size(
                device
                    .backing
                    .as_ref()
                    .and_then(|backing| backing.size.as_deref())
                    .filter(|size| !size.is_empty())
                    .unwrap_or("-"),
            );
            let ctab_style = match device.ctab_label() {
                "YES" => colored(app, Color::Cyan),
                "TMP" => colored(app, Color::Yellow),
                _ => colored(app, Color::DarkGray),
            };
            let name = device.display_name().to_string();
            let name_cell = if let Some(glyph) = volume_glyph(device) {
                let glyph_w = UnicodeWidthStr::width(glyph);
                let name_w = name_width.saturating_sub(glyph_w + 1);
                Cell::from(Line::from(vec![
                    Span::styled(glyph.to_string(), glyph_color(app, glyph)),
                    Span::raw(" "),
                    Span::raw(truncate_end(&name, name_w)),
                ]))
            } else {
                Cell::from(truncate_end(&name, name_width))
            };
            let mut cells = vec![
                name_cell,
                Cell::from(device.ctab_label()).style(ctab_style),
                Cell::from(truncate_end(
                    &format!("{state_g} {}", device.open.short_label()),
                    state_width,
                ))
                .style(state_style),
                Cell::from(truncate_end(&warn_g, warn_width)).style(warn_style),
                Cell::from(Line::from(truncate_end(&size, size_width)).alignment(Alignment::Right)),
                Cell::from(truncate_middle(
                    device.device_path.as_deref().unwrap_or("-"),
                    device_width,
                )),
            ];
            if let Some(label_width) = label_width {
                cells.push(Cell::from(truncate_end(&device.label_text(), label_width)));
            }
            if let Some(uuid_width) = uuid_width {
                cells.push(
                    Cell::from(uuid_display_with_peers(
                        device.uid.as_deref(),
                        uuid_width,
                        &uuid_peers,
                    ))
                    .style(colored(app, Color::DarkGray)),
                );
            }
            Row::new(cells)
        })
        .collect();

    let mut columns: Vec<(&str, usize, SortColumn)> = vec![
        (MAIN_COLUMNS[0], widths[0], SortColumn::Mapping),
        (MAIN_COLUMNS[1], widths[1], SortColumn::Crypttab),
        (MAIN_COLUMNS[2], widths[2], SortColumn::Status),
        (MAIN_COLUMNS[3], widths[3], SortColumn::Warn),
        (MAIN_COLUMNS[4], widths[4], SortColumn::Size),
        (MAIN_COLUMNS[5], widths[5], SortColumn::Device),
    ];
    if let Some(width) = label_width {
        columns.push((MAIN_COLUMNS[6], width, SortColumn::Label));
    }
    if let Some(width) = uuid_width {
        columns.push((MAIN_COLUMNS[7], width, SortColumn::Uid));
    }
    let headers: Vec<Cell> = columns
        .into_iter()
        .map(|(label, width, column)| {
            let active = app.sort == column;
            let mut text = label.to_string();
            if active {
                text.push(if app.sort_desc { '↓' } else { '↑' });
            }
            let style = if active {
                colored(app, Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                colored(app, Color::DarkGray)
            };
            Cell::from(truncate_end(&text, width)).style(style)
        })
        .collect();

    let constraints: Vec<Constraint> = widths
        .iter()
        .map(|width| Constraint::Length(*width as u16))
        .collect();
    let table = Table::new(rows, constraints)
        .header(Row::new(headers))
        .block(Block::default().borders(Borders::TOP))
        .row_highlight_style(Style::default().add_modifier(Modifier::BOLD))
        .highlight_symbol("▶ ");

    let mut state = TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

fn warning_count(device: &Device, indicator: WarningIndicator) -> usize {
    match indicator {
        WarningIndicator::Assessed(Severity::Error) => device
            .warnings
            .iter()
            .filter(|w| w.severity == Severity::Error)
            .count(),
        WarningIndicator::Assessed(Severity::Warn) => device
            .warnings
            .iter()
            .filter(|w| w.severity >= Severity::Warn)
            .count(),
        _ => 0,
    }
}

fn warning_style_for(app: &App, warning: WarningIndicator) -> Style {
    match warning {
        WarningIndicator::NotAssessed => colored(app, Color::DarkGray),
        WarningIndicator::Assessed(severity) => severity_style(app, severity),
    }
}

fn glyph_color(app: &App, glyph: &str) -> Style {
    use crate::render::glyphs::{FILE, LOOP, LUKS, LVM};
    match glyph {
        LUKS => colored(app, Color::Cyan),
        FILE => colored(app, Color::Magenta),
        LOOP => colored(app, Color::Magenta),
        LVM => colored(app, Color::Cyan),
        _ => Style::default(),
    }
}

fn render_footer(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let (identity, mount_text, mount_style, actions_text) = match app.selected_device() {
        Some(device) => {
            let display = device.display_name();
            let mut identity = if display == "-" || display.is_empty() {
                device
                    .device_path
                    .as_deref()
                    .unwrap_or(&device.key)
                    .to_string()
            } else {
                display.to_string()
            };
            if device.is_session() {
                identity.push_str(" (temporary)");
            }
            let (mount_text, mount_style) = match device.mounts.as_slice() {
                [] => ("○ not mounted".to_string(), colored(app, Color::DarkGray)),
                [only] => (format!("● {}", only.target), colored(app, Color::Green)),
                [first, rest @ ..] => (
                    format!("● {} (+{})", first.target, rest.len()),
                    colored(app, Color::Green),
                ),
            };
            let state_action = match device.open {
                OpenState::Opened => "l lock",
                OpenState::Closed | OpenState::Offline => "u unlock",
            };
            (
                identity,
                mount_text,
                mount_style,
                format!("⏎ inspect · {state_action} · f format · a add file"),
            )
        }
        None => (
            "(no device)".to_string(),
            String::new(),
            Style::default(),
            "f format · a add file".to_string(),
        ),
    };
    let [identity_width, mount_width, action_width] = footer_columns(area.width as usize);
    let badge = app.selected_device().and_then(|device| {
        let format = device.volume_format();
        (format != crate::model::VolumeFormat::Unknown).then(|| format.label())
    });
    let badge_width = badge.map_or(0, |label| label.chars().count() + FOOTER_GAP);
    let mut device_line = vec![Span::raw(" ")];
    if let Some(badge) = badge.filter(|_| identity_width > badge_width) {
        let name_width = identity_width - badge_width;
        device_line.push(Span::styled(
            pad_right(&truncate_end(&identity, name_width), name_width),
            Style::default().add_modifier(Modifier::BOLD),
        ));
        device_line.push(Span::raw(" ".repeat(FOOTER_GAP)));
        device_line.push(Span::styled(badge, colored(app, Color::Cyan)));
    } else {
        device_line.push(Span::styled(
            pad_right(&truncate_end(&identity, identity_width), identity_width),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }
    if !mount_text.is_empty() {
        device_line.push(Span::raw(" ".repeat(FOOTER_GAP)));
        device_line.push(Span::styled(
            pad_right(&truncate_end(&mount_text, mount_width), mount_width),
            mount_style,
        ));
    }
    device_line.push(Span::raw(" ".repeat(FOOTER_GAP)));
    device_line.extend(hint_spans(app, &truncate_end(&actions_text, action_width)));
    let footer = vec![
        Line::from(device_line),
        hint_line(
            app,
            " ↑↓ move · / filter · S sort · r refresh · h help · q quit",
        ),
    ];
    frame.render_widget(
        Paragraph::new(footer).block(Block::default().borders(Borders::TOP)),
        area,
    );
}

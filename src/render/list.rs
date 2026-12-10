//! Main device table.

use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::Frame;

use crate::app::{App, SortColumn};
use crate::model::{OpenState, Severity, WarningIndicator};
use crate::render::colored;
use crate::render::table::{
    format_size, pad_right, responsive_layout, truncate_end, truncate_middle,
    uuid_display_with_peers, MAIN_COLUMNS,
};

/// Gap between the fixed footer columns.
const FOOTER_GAP: usize = 2;

/// Comfortable widths for identity, mount and actions. The footer stops
/// growing once these fit; it never stretches across the full terminal.
const FOOTER_BASE_WIDTHS: [usize; 3] = [25, 24, 38];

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

    render_title(frame, app, chunks[0]);
    render_table(frame, app, chunks[1]);
    render_footer(frame, app, chunks[2]);
}

fn render_title(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let filter = app
        .filter_input
        .as_ref()
        .map(|input| format!("/{input}"))
        .or_else(|| (!app.filter.is_empty()).then(|| format!("/{}", app.filter)))
        .unwrap_or_default();
    let count = app.devices.len();
    let title = format!(
        " volCrypt  {count} volume{}  {filter} ",
        if count == 1 { "" } else { "s" },
    );
    let global_actions = " c crypttab · f format volume ";
    let top = Layout::horizontal([
        Constraint::Min(20),
        Constraint::Length(global_actions.chars().count() as u16),
    ])
    .split(area);
    frame.render_widget(
        Paragraph::new(title).style(Style::default().add_modifier(Modifier::BOLD)),
        top[0],
    );
    frame.render_widget(
        Paragraph::new(global_actions)
            .style(colored(app, Color::DarkGray))
            .alignment(Alignment::Right),
        top[1],
    );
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
                OpenState::Closed => Style::default(),
            };
            let warning = device.warning_indicator();
            let warning_style = match warning {
                WarningIndicator::NotAssessed => Style::default(),
                WarningIndicator::Assessed(Severity::Ok) => colored(app, Color::Green),
                WarningIndicator::Assessed(Severity::Warn) => colored(app, Color::Yellow),
                WarningIndicator::Assessed(Severity::Error) => colored(app, Color::Red),
            };
            let size = format_size(
                device
                    .backing
                    .as_ref()
                    .and_then(|backing| backing.size.as_deref())
                    .filter(|size| !size.is_empty())
                    .unwrap_or("-"),
            );
            let mut cells = vec![
                Cell::from(truncate_end(device.display_name(), name_width)),
                Cell::from(if device.in_crypttab() { "YES" } else { "NO" }),
                Cell::from(truncate_end(device.open.label(), state_width)).style(state_style),
                Cell::from(truncate_end(warning.label(), warn_width)).style(warning_style),
                Cell::from(
                    ratatui::text::Line::from(truncate_end(&size, size_width))
                        .alignment(ratatui::layout::Alignment::Right),
                ),
                Cell::from(truncate_middle(
                    device.device_path.as_deref().unwrap_or("-"),
                    device_width,
                )),
            ];
            if let Some(label_width) = label_width {
                cells.push(Cell::from(truncate_end(&device.label_text(), label_width)));
            }
            if let Some(uuid_width) = uuid_width {
                cells.push(Cell::from(uuid_display_with_peers(
                    device.uid.as_deref(),
                    uuid_width,
                    &uuid_peers,
                )));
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
            let mut style = Style::default().add_modifier(Modifier::BOLD);
            if active {
                style = style.add_modifier(Modifier::REVERSED);
            }
            Cell::from(truncate_end(&text, width)).style(style)
        })
        .collect();

    let constraints: Vec<Constraint> = widths
        .iter()
        .map(|width| Constraint::Length(*width as u16))
        .collect();
    let table = Table::new(rows, constraints)
        .header(Row::new(headers).style(Style::default().add_modifier(Modifier::BOLD)))
        .block(Block::default().borders(Borders::TOP))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");

    let mut state = TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_footer(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let (identity, mount_text, mount_style, state_action) = match app.selected_device() {
        Some(device) => {
            let display = device.display_name();
            let identity = if display == "-" || display.is_empty() {
                device
                    .device_path
                    .as_deref()
                    .unwrap_or(&device.key)
                    .to_string()
            } else {
                display.to_string()
            };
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
            (identity, mount_text, mount_style, state_action)
        }
        None => (
            "(no device)".to_string(),
            String::new(),
            Style::default(),
            "",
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
    if !state_action.is_empty() {
        device_line.push(Span::raw(" ".repeat(FOOTER_GAP)));
        device_line.push(Span::styled(
            truncate_end(
                &format!("Enter actions · i inspect · {state_action}"),
                action_width,
            ),
            colored(app, Color::DarkGray),
        ));
    }
    let footer = vec![
        Line::from(device_line),
        Line::from(Span::styled(
            " ↑↓ move · / filter · S sort · r/F5 refresh · h help · q quit",
            colored(app, Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(footer).block(Block::default().borders(Borders::TOP)),
        area,
    );
}

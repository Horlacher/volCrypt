//! Main device table.

use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::Frame;

use crate::app::App;
use crate::model::OpenState;
use crate::render::colored;

pub fn render_main(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(3),
    ])
    .split(area);

    let filter = app
        .filter_input
        .as_ref()
        .map(|input| format!("/{input}"))
        .or_else(|| (!app.filter.is_empty()).then(|| format!("/{}", app.filter)))
        .unwrap_or_default();
    let count = app.devices.len();
    let title = format!(
        " volcrypt  {count} volume{}  sort: {}{}  {} ",
        if count == 1 { "" } else { "s" },
        app.sort.label(),
        if app.sort_desc { "↓" } else { "↑" },
        filter
    );
    let global_actions = " c crypttab · f format volume ";
    let top = Layout::horizontal([
        Constraint::Min(20),
        Constraint::Length(global_actions.chars().count() as u16),
    ])
    .split(chunks[0]);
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

    let indices = app.visible_indices();
    let rows: Vec<Row> = indices
        .iter()
        .map(|index| {
            let device = &app.devices[*index];
            let status_style = match device.open {
                OpenState::Opened => colored(app, Color::Green),
                OpenState::Offline => colored(app, Color::Red),
                OpenState::Closed => Style::default(),
            };
            let header_style = match device.header.label() {
                "VALID" => colored(app, Color::Green),
                "INVALID" => colored(app, Color::Red),
                _ => colored(app, Color::Yellow),
            };
            Row::new(vec![
                Cell::from(device.device_path.as_deref().unwrap_or("-")),
                Cell::from(device.open.label()).style(status_style),
                Cell::from(device.name.clone()),
                Cell::from(if device.in_crypttab() { "YES" } else { "NO" }),
                Cell::from(device.header.label()).style(header_style),
                Cell::from(device.uid.clone().unwrap_or_default()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(28),
            Constraint::Length(8),
            Constraint::Percentage(22),
            Constraint::Length(6),
            Constraint::Length(9),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(["Volume path", "Status", "Mapping", "Ctab", "Header", "UID"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::TOP))
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .highlight_symbol("▶ ");

    let mut state = TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, chunks[1], &mut state);

    let (identity, mount_text, mount_style, state_action) = match app.selected_device() {
        Some(device) => {
            let identity = if device.name == "-" || device.name.is_empty() {
                device
                    .device_path
                    .as_deref()
                    .unwrap_or(&device.key)
                    .to_string()
            } else {
                device.name.clone()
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
    let mut device_line = vec![
        Span::raw(" "),
        Span::styled(identity, Style::default().add_modifier(Modifier::BOLD)),
    ];
    if !mount_text.is_empty() {
        device_line.push(Span::raw("  "));
        device_line.push(Span::styled(mount_text, mount_style));
    }
    if !state_action.is_empty() {
        device_line.push(Span::raw("   "));
        device_line.push(Span::styled(
            format!("Enter actions · i inspect · {state_action}"),
            colored(app, Color::DarkGray),
        ));
    }
    let footer = vec![
        Line::from(device_line),
        Line::from(Span::styled(
            " ↑↓ move · / filter · S sort · r refresh · h help · q quit",
            colored(app, Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(footer).block(Block::default().borders(Borders::TOP)),
        chunks[2],
    );
}

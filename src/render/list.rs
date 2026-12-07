//! Main device table.

use ratatui::layout::{Constraint, Layout};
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
        Constraint::Length(4),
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
    frame.render_widget(
        Paragraph::new(title).style(Style::default().add_modifier(Modifier::BOLD)),
        chunks[0],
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
        Row::new(["Device Path", "Status", "Mapping", "Ctab", "Header", "UID"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::TOP))
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .highlight_symbol("▶ ");

    let mut state = TableState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(table, chunks[1], &mut state);

    let selected = app
        .selected_device()
        .map(|device| {
            format!(
                " {}  {}  {}",
                device.name,
                device.device_path.as_deref().unwrap_or("-"),
                device.header.label()
            )
        })
        .unwrap_or_else(|| " (no device)".into());
    let help = [
        " ↑↓ move · Enter actions · i inspect · o/u unlock · l lock · c crypttab · f format volume",
        " / filter · S sort · r refresh · F1 help · q quit",
    ];
    let mut footer = vec![Line::from(selected)];
    footer.extend(help.map(|line| Line::from(Span::styled(line, colored(app, Color::DarkGray)))));
    frame.render_widget(
        Paragraph::new(footer).block(Block::default().borders(Borders::TOP)),
        chunks[2],
    );
}

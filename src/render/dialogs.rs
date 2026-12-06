//! Dialog-style screens: actions, forms, confirmations, crypttab editor,
//! format wizard and messages.

use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::actions;
use crate::app::{App, Screen, SortColumn};
use crate::render::{centered_area, colored};

pub fn render(frame: &mut Frame, app: &App) {
    match &app.screen {
        Screen::Actions { selected } => render_actions(frame, app, *selected),
        Screen::Form(form) => render_form(frame, app, form),
        Screen::Confirm {
            title, text, typed, ..
        } => render_confirm(frame, app, title, text, typed),
        Screen::Crypttab {
            doc,
            selected,
            dirty,
        } => render_crypttab(frame, app, doc, *selected, *dirty),
        Screen::Format(state) => render_format(frame, app, state),
        Screen::Message { title, text, .. } => render_message(frame, app, title, text),
        _ => {}
    }
}

fn popup_block(title: &str) -> Block<'static> {
    Block::default()
        .title(format!(" {title} "))
        .borders(Borders::ALL)
}

fn render_actions(frame: &mut Frame, app: &App, selected: usize) {
    let items = app.action_items();
    let area = centered_area(frame.area(), 56, 60);
    frame.render_widget(Clear, area);
    let entries: Vec<ListItem> = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {}. ", index + 1), colored(app, Color::DarkGray)),
                Span::raw(item.label()),
            ]))
        })
        .collect();
    let list = List::new(entries)
        .block(popup_block("Actions"))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶");
    let mut state = ratatui::widgets::ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_form(frame: &mut Frame, app: &App, form: &crate::app::Form) {
    let height = (form.fields.len() as u16 * 3 + 8).min(frame.area().height);
    let area = centered_area(
        frame.area(),
        64,
        (height * 100 / frame.area().height.max(1)).max(30),
    );
    frame.render_widget(Clear, area);
    let mut lines = Vec::new();
    for (index, field) in form.fields.iter().enumerate() {
        let focused = index == form.focus;
        let marker = if focused { "▶ " } else { "  " };
        let value = if field.secret {
            "•".repeat(field.value.chars().count())
        } else {
            field.value.clone()
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{marker}{} ", field.label),
                if focused {
                    colored(app, Color::Cyan)
                } else {
                    colored(app, Color::DarkGray)
                },
            ),
            Span::raw(value),
        ]));
        lines.push(Line::from(""));
    }
    if let Some(error) = &form.error {
        lines.push(Line::from(Span::styled(
            error.clone(),
            colored(app, Color::Red),
        )));
    }
    lines.push(Line::from(Span::styled(
        " Tab/↑↓ field · Enter submit · Esc cancel",
        colored(app, Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(popup_block(&form.title))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_confirm(frame: &mut Frame, app: &App, title: &str, text: &str, typed: &str) {
    let area = centered_area(frame.area(), 70, 40);
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(text.to_string()),
        Line::from(""),
        Line::from(vec![
            Span::styled("confirm: ", colored(app, Color::Yellow)),
            Span::raw(typed.to_string()),
            Span::styled("█", colored(app, Color::DarkGray)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Enter confirm · Esc cancel",
            colored(app, Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(popup_block(title))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_crypttab(
    frame: &mut Frame,
    app: &App,
    doc: &crate::crypttab::CrypttabDocument,
    selected: usize,
    dirty: bool,
) {
    let area = frame.area();
    let chunks = Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).split(area);
    frame.render_widget(
        Paragraph::new(format!(
            " crypttab: {}{}\n a add · e edit · d delete · s save (backup first) · Esc back",
            app.ctx.crypttab_path.display(),
            if dirty { "  [modified]" } else { "" }
        ))
        .block(Block::default().borders(Borders::BOTTOM)),
        chunks[0],
    );
    let items: Vec<ListItem> = doc
        .entries()
        .iter()
        .map(|entry| {
            ListItem::new(format!(
                "{}\t{}\t{}\t{}",
                entry.name,
                entry.device,
                entry.keyfile,
                entry.options.join(",")
            ))
        })
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    let mut state = ratatui::widgets::ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(list, chunks[1], &mut state);
}

fn render_format(frame: &mut Frame, app: &App, state: &crate::app::FormatState) {
    let area = frame.area();
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(2)]).split(area);
    let mut lines = vec![
        Line::from(Span::styled(
            " Format wizard",
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            " version: {}   cipher: {}   key size: {}",
            state.version.label(),
            state.options.cipher,
            state.options.key_size
        )),
        Line::from(format!(" pbkdf: {:?}", state.options.pbkdf)),
        Line::from(format!(" device: {}", state.options.device)),
        Line::from(""),
        Line::from(Span::styled(" partitions:", colored(app, Color::DarkGray))),
    ];
    for (index, partition) in state.partitions.iter().enumerate().take(12) {
        lines.push(Line::from(format!(
            "  {} {}",
            if index == state.selected { "▶" } else { " " },
            partition
        )));
    }
    if let Some(rec) = &state.recommendation {
        let text = match rec {
            crate::benchmark::Recommendation::Argon2id { explanation, .. }
            | crate::benchmark::Recommendation::Pbkdf2 { explanation, .. } => explanation,
        };
        lines.push(Line::from(Span::styled(
            format!(" recommendation: {text}"),
            colored(app, Color::Green),
        )));
    }
    if let Some(warning) = &state.warning {
        lines.push(Line::from(Span::styled(
            format!(" warning: {warning}"),
            colored(app, Color::Yellow),
        )));
    }
    if let Some(error) = &state.error {
        lines.push(Line::from(Span::styled(
            format!(" error: {error}"),
            colored(app, Color::Red),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " ↑↓ partition · 1 LUKS1 · 2 LUKS2 · b benchmark · K keyfile · m memory · t time · i iterations · Enter confirm · Esc cancel",
        colored(app, Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL))
            .wrap(Wrap { trim: false }),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(format!(
            " plan: {}",
            actions::format_plan(&state.options).shell_line()
        ))
        .block(Block::default().borders(Borders::TOP))
        .wrap(Wrap { trim: true }),
        chunks[1],
    );
}

fn render_message(frame: &mut Frame, app: &App, title: &str, text: &str) {
    let area = centered_area(frame.area(), 70, 45);
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(text.to_string()),
        Line::from(""),
        Line::from(Span::styled(
            " press any key to continue",
            colored(app, Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(popup_block(title))
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// Exposed for tests: the main-table column labels in order.
pub fn main_columns() -> [&'static str; 6] {
    ["Device Path", "Status", "Mapping", "Ctab", "Header", "UID"]
}

/// Exposed for tests: sort label.
pub fn sort_label(column: SortColumn) -> &'static str {
    column.label()
}

//! Inspect panel, key-slot view and settings.

use std::collections::BTreeSet;

use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Paragraph, Row, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Table, TableState, Wrap,
};
use ratatui::Frame;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::{App, Screen};
use crate::inspect_view::{
    build_sections, capacity_groups, summary_strip, Glyph, Group, InspectRow, InspectSection,
    RowKey, SectionId,
};
use crate::model::Severity;
use crate::render::table::{sanitize_controls, truncate_end};
use crate::render::{centered_area, colored, hint_line};

pub fn render(frame: &mut Frame, app: &App, screen: &Screen) {
    match screen {
        Screen::Inspect {
            report,
            selected,
            collapsed,
            loading,
            ..
        } => render_inspect(frame, app, report, selected, collapsed, *loading),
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

const ROW_INDENT: usize = 4;
const MARKER_W: usize = 2;

#[derive(Debug, Clone, Copy)]
struct Grid {
    label: usize,
}

impl Grid {
    fn compute(sections: &[InspectSection]) -> Self {
        let mut label = 0usize;
        for section in sections {
            for row in &section.rows {
                if let InspectRow::Field { label: text, .. } = row {
                    label = label.max(UnicodeWidthStr::width(text.as_str()));
                }
            }
        }
        Grid {
            label: label.clamp(8, 22),
        }
    }
}

fn char_w(ch: char) -> usize {
    UnicodeWidthChar::width(ch).unwrap_or(0)
}

fn split_cells(word: &str, cells: usize) -> Vec<String> {
    let cells = cells.max(1);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut width = 0usize;
    for ch in word.chars() {
        let w = char_w(ch);
        if width + w > cells && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            width = 0;
        }
        cur.push(ch);
        width += w;
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

/// Greedy word wrap; a word longer than a line is hard-split by cells.
fn wrap_text(text: &str, first_width: usize, rest_width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut limit = first_width.max(1);
    let place = |word: &str, cur: &mut String, limit: &mut usize, lines: &mut Vec<String>| {
        let word_w = UnicodeWidthStr::width(word);
        if word_w <= *limit {
            *cur = word.to_string();
            return;
        }
        let chunks = split_cells(word, *limit);
        let (last, heads) = chunks.split_last().unwrap();
        for chunk in heads {
            lines.push(chunk.clone());
            *limit = rest_width.max(1);
        }
        *cur = last.clone();
    };
    for word in text.split(' ') {
        if word.is_empty() {
            continue;
        }
        if cur.is_empty() {
            place(word, &mut cur, &mut limit, &mut lines);
        } else if UnicodeWidthStr::width(cur.as_str()) + 1 + UnicodeWidthStr::width(word) <= limit {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            limit = rest_width.max(1);
            place(word, &mut cur, &mut limit, &mut lines);
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn pad(text: &str, width: usize) -> String {
    let text = sanitize_controls(text);
    let len = UnicodeWidthStr::width(text.as_str());
    if len < width {
        format!("{text}{}", " ".repeat(width - len))
    } else {
        text
    }
}

fn sel_span(selected: bool) -> Span<'static> {
    Span::styled(
        if selected { "▶ " } else { "  " }.to_string(),
        Style::default().add_modifier(Modifier::BOLD),
    )
}

fn bolden(lines: &mut [Line<'static>]) {
    for line in lines.iter_mut() {
        for span in &mut line.spans {
            span.style = span
                .style
                .patch(Style::default().add_modifier(Modifier::BOLD));
        }
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Ok => Color::Green,
        Severity::Warn => Color::Yellow,
        Severity::Error => Color::Red,
    }
}

pub fn usage_color_value(percent: u8) -> Color {
    if percent >= 90 {
        Color::Red
    } else if percent >= 80 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn glyph_char(glyph: Glyph) -> &'static str {
    match glyph {
        Glyph::None => " ",
        Glyph::Bullet => "•",
        Glyph::Warn => "⚠",
        Glyph::Ok => "✔",
    }
}

fn field_lines(
    app: &App,
    grid: Grid,
    width: usize,
    label: &str,
    value: &str,
    selected: bool,
) -> Vec<Line<'static>> {
    let value_col = ROW_INDENT + MARKER_W + grid.label + 3;
    let avail = width.saturating_sub(value_col).max(1);
    let wrapped = wrap_text(&sanitize_controls(value), avail, avail);
    let mut lines = Vec::new();
    for (index, chunk) in wrapped.iter().enumerate() {
        if index == 0 {
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(ROW_INDENT)),
                sel_span(selected),
                Span::styled(
                    format!("{} : ", pad(label, grid.label)),
                    colored(app, Color::DarkGray),
                ),
                Span::raw(chunk.clone()),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(value_col)),
                Span::raw(chunk.clone()),
            ]));
        }
    }
    lines
}

fn item_lines(width: usize, glyph: Glyph, text: &str, selected: bool) -> Vec<Line<'static>> {
    let text_col = ROW_INDENT + MARKER_W;
    let avail = width.saturating_sub(text_col).max(1);
    let wrapped = wrap_text(&sanitize_controls(text), avail, avail);
    let mut lines = Vec::new();
    for (index, chunk) in wrapped.iter().enumerate() {
        if index == 0 {
            let marker = if selected { "▶" } else { glyph_char(glyph) };
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(ROW_INDENT)),
                Span::styled(
                    format!("{marker} "),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(chunk.clone()),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(text_col)),
                Span::raw(chunk.clone()),
            ]));
        }
    }
    lines
}

fn gauge_text(group: &crate::inspect_view::CapacityGroup) -> String {
    match &group.df {
        Some(df) => format!(
            "{} used ({}) of {}, {} free",
            df.used, df.percent, df.size, df.avail
        ),
        None => "usage unavailable".to_string(),
    }
}

fn render_capacity(
    app: &App,
    report: &crate::model::InspectReport,
    section: &InspectSection,
    width: usize,
    selected: &RowKey,
    items: &mut Vec<ListItem<'static>>,
    keys: &mut Vec<Option<RowKey>>,
) {
    let groups = capacity_groups(&report.device.mounts);
    if groups.is_empty() {
        for row in &section.rows {
            let is_sel = row.key() == selected;
            let mut lines = row_lines(app, Grid { label: 22 }, row, width, is_sel);
            if is_sel {
                bolden(&mut lines);
            }
            keys.push(Some(row.key().clone()));
            items.push(ListItem::new(lines));
        }
        return;
    }
    for group in &groups {
        if group.mounts.len() == 1 {
            let mount = &group.mounts[0];
            let key = RowKey::Mount {
                target: mount.target.clone(),
            };
            let is_sel = &key == selected;
            let usage = gauge_text(group);
            let mut lines = vec![Line::from(vec![
                Span::raw(" ".repeat(ROW_INDENT)),
                sel_span(is_sel),
                Span::raw(sanitize_controls(&mount.target)),
                Span::raw("  "),
                Span::styled(
                    sanitize_controls(mount.fstype.as_deref().unwrap_or("?")),
                    colored(app, Color::DarkGray),
                ),
                Span::raw("  "),
                Span::raw(sanitize_controls(&usage)),
            ])];
            if is_sel {
                bolden(&mut lines);
            }
            keys.push(Some(key));
            items.push(ListItem::new(lines));
        } else {
            let fstype = group.fstype.as_deref().unwrap_or("?");
            let mut header_lines = vec![Line::from(vec![
                Span::raw(" ".repeat(ROW_INDENT)),
                Span::styled(
                    format!("{fstype} · {}", sanitize_controls(&group.source)),
                    colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  shared by {} mounts", group.mounts.len()),
                    colored(app, Color::DarkGray),
                ),
            ])];
            if let Some(first) = group.mounts.first() {
                if !first.stack.is_empty() {
                    let _ = width;
                    header_lines.push(Line::from(Span::styled(
                        format!(
                            "{}{}",
                            " ".repeat(ROW_INDENT),
                            sanitize_controls(&first.stack.join(" → "))
                        ),
                        colored(app, Color::DarkGray),
                    )));
                }
            }
            header_lines.push(Line::from(vec![
                Span::raw(" ".repeat(ROW_INDENT + MARKER_W)),
                Span::raw(sanitize_controls(&gauge_text(group))),
            ]));
            keys.push(None);
            items.push(ListItem::new(header_lines));
            for mount in &group.mounts {
                let key = RowKey::Mount {
                    target: mount.target.clone(),
                };
                let text = section
                    .rows
                    .iter()
                    .filter_map(|row| match row {
                        InspectRow::Item { key: k, text, .. } if k == &key => Some(text.clone()),
                        _ => None,
                    })
                    .next()
                    .unwrap_or_else(|| mount.target.clone());
                let is_sel = &key == selected;
                let mut lines = item_lines(width, Glyph::Bullet, &text, is_sel);
                if is_sel {
                    bolden(&mut lines);
                }
                keys.push(Some(key));
                items.push(ListItem::new(lines));
            }
        }
    }
}

fn row_lines(
    app: &App,
    grid: Grid,
    row: &InspectRow,
    width: usize,
    selected: bool,
) -> Vec<Line<'static>> {
    match row {
        InspectRow::Field { label, value, .. } => {
            field_lines(app, grid, width, label, value.text(), selected)
        }
        InspectRow::Item { glyph, text, .. } => item_lines(width, *glyph, text, selected),
        InspectRow::Gauge {
            percent_label,
            used,
            free,
            total,
            key,
            ..
        } => {
            let text = match (percent_label, used.is_empty()) {
                (Some(pct), false) => {
                    format!("{used} used ({pct}) of {total}, {free} free")
                }
                _ => "usage unavailable".to_string(),
            };
            let _ = key;
            item_lines(width, Glyph::Bullet, &text, selected)
        }
    }
}

fn render_inspect(
    frame: &mut Frame,
    app: &App,
    report: &crate::model::InspectReport,
    selected: &RowKey,
    collapsed: &BTreeSet<SectionId>,
    loading: bool,
) {
    let volume_actions = crate::app::action_items_for(&report.device);
    let sections = build_sections(report, &volume_actions);
    let grid = Grid::compute(&sections);
    let area = frame.area();
    let block = Block::default().title(" Inspect ").borders(Borders::ALL);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .split(inner);

    let mut summary = summary_strip(report);
    if loading {
        summary.push_str(" · ⟳ refreshing");
    }
    let summary = truncate_end(&summary, chunks[0].width as usize);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            summary,
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
        ))),
        chunks[0],
    );

    let list_width = chunks[1].width as usize;
    let mut items: Vec<ListItem<'static>> = Vec::new();
    let mut keys: Vec<Option<RowKey>> = Vec::new();
    let mut previous_group: Option<Group> = None;
    for section in &sections {
        if previous_group.is_some() && previous_group != Some(section.group) {
            let label = match section.group {
                Group::Identity => "Identity",
                Group::Encryption => "Encryption",
                Group::Storage => "Storage",
                Group::Diagnostics => "Diagnostics",
            };
            keys.push(None);
            items.push(ListItem::new(Line::from(Span::styled(
                format!(" {label}"),
                colored(app, Color::DarkGray),
            ))));
        }
        previous_group = Some(section.group);
        let expanded = !collapsed.contains(&section.id);
        let header_key = RowKey::Section(section.id);
        let is_sel = &header_key == selected;
        let mut header_spans: Vec<Span<'static>> = vec![
            Span::raw(" "),
            if is_sel {
                Span::styled("▶ ", Style::default().add_modifier(Modifier::BOLD))
            } else {
                Span::raw("  ".to_string())
            },
            Span::styled(
                format!("{} {}", if expanded { "▾" } else { "▸" }, section.title),
                colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
            ),
        ];
        if let Some(badge) = &section.badge {
            let style = match badge.severity {
                Some(sev) => colored(app, severity_color(sev)).add_modifier(Modifier::BOLD),
                None => colored(app, Color::DarkGray),
            };
            header_spans.push(Span::styled(format!("  ({})", badge.text), style));
        }
        if !expanded {
            if let Some(summary) = &section.summary {
                header_spans.push(Span::styled(
                    format!("   {}", sanitize_controls(summary)),
                    colored(app, Color::DarkGray),
                ));
            }
        }
        keys.push(Some(header_key));
        items.push(ListItem::new(Line::from(header_spans)));

        if !expanded {
            continue;
        }
        if section.id == SectionId::Capacity {
            render_capacity(
                app, report, section, list_width, selected, &mut items, &mut keys,
            );
            continue;
        }
        for row in &section.rows {
            let row_selected = row.key() == selected;
            let lines = match row {
                InspectRow::Field { label, value, .. } => {
                    field_lines(app, grid, list_width, label, value.text(), row_selected)
                }
                InspectRow::Item { glyph, text, .. } => {
                    item_lines(list_width, *glyph, text, row_selected)
                }
                InspectRow::Gauge { .. } => row_lines(app, grid, row, list_width, row_selected),
            };
            let mut lines = lines;
            if row_selected {
                bolden(&mut lines);
            }
            let key = if row.is_selectable() {
                Some(row.key().clone())
            } else {
                None
            };
            keys.push(key);
            items.push(ListItem::new(lines));
        }
    }

    let selected_index = keys
        .iter()
        .position(|key| key.as_ref() == Some(selected))
        .unwrap_or(0);
    let list_chunks =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(1)]).split(chunks[1]);
    let list = List::new(items.clone());
    let mut state = ListState::default().with_selected(Some(selected_index));
    frame.render_stateful_widget(list, list_chunks[0], &mut state);
    let mut scrollbar_state = ScrollbarState::new(items.len()).position(selected_index);
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight);
    frame.render_stateful_widget(scrollbar, list_chunks[1], &mut scrollbar_state);

    frame.render_widget(
        Paragraph::new(hint_line(
            app,
            " Esc back · j/k move · Tab section · Space fold · E/C expand/collapse all · r refresh · h help",
        ))
        .block(Block::default().borders(Borders::TOP)),
        chunks[2],
    );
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
    }
    lines.push(Line::from(""));
    let hint = if matches!(selected, 4 | 5) {
        format!(
            "{}{}",
            crate::app::SETTINGS_HINT,
            crate::app::SETTINGS_BROWSE_HINT
        )
    } else {
        crate::app::SETTINGS_HINT.to_string()
    };
    lines.push(hint_line(app, &hint));
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().title(" Settings ").borders(Borders::ALL)),
        area,
    );
}

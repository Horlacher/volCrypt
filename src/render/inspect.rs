//! Inspect panel, key-slot view and settings.

use std::collections::BTreeSet;

use ratatui::layout::{Constraint, Layout, Rect};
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
    bar_filled, build_sections, capacity_groups, fill_capacity_pools, parse_df_percent,
    percent_cell, subvol_detail, summary_strip, CapacityColumns, CapacityForm, Glyph, Group,
    InspectRow, InspectSection, RowKey, SectionId, StackRole, StackSpan, StackTone, MARKER_W,
    ROW_INDENT,
};
use crate::model::Severity;
use crate::render::table::{pad_left, pad_right, sanitize_controls, truncate_end, truncate_middle};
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
            backup_check,
        } => render_keys(
            frame,
            app,
            device,
            header.as_ref(),
            *selected,
            *backup_exists,
            backup_check.as_deref(),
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
    let text = truncate_end(&sanitize_controls(text), width);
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
        Severity::Info => Color::DarkGray,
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
    let marker_col = ROW_INDENT + MARKER_W;
    let text_col = marker_col + MARKER_W;
    let avail = width.saturating_sub(text_col).max(1);
    let text = sanitize_controls(text);
    // Tree rows are indented with leading spaces; the word wrap would drop
    // them, so keep the indent on every wrapped line.
    let indent = " ".repeat(text.len() - text.trim_start_matches(' ').len());
    let wrapped = wrap_text(
        text.trim_start_matches(' '),
        avail.saturating_sub(indent.len()).max(1),
        avail.saturating_sub(indent.len()).max(1),
    );
    let mut lines = Vec::new();
    for (index, chunk) in wrapped.iter().enumerate() {
        if index == 0 {
            let marker = if selected { "▶" } else { glyph_char(glyph) };
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(marker_col)),
                Span::styled(
                    format!("{marker} "),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!("{indent}{chunk}")),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(text_col)),
                Span::raw(format!("{indent}{chunk}")),
            ]));
        }
    }
    lines
}

/// Shared Stack palette: each frontend maps the same tone to its colours.
fn stack_tone_color(tone: StackTone) -> Color {
    match tone {
        StackTone::Physical => Color::Blue,
        StackTone::Aggregate => Color::Cyan,
        StackTone::Virtual => Color::Magenta,
        StackTone::Encryption => Color::Yellow,
        StackTone::File => Color::LightMagenta,
        StackTone::Storage => Color::Green,
        StackTone::Muted => Color::DarkGray,
    }
}

fn stack_span_style(app: &App, role: StackRole) -> Style {
    let style = colored(app, stack_tone_color(role.tone()));
    if matches!(role, StackRole::Layer(_)) {
        style.add_modifier(Modifier::BOLD)
    } else {
        style
    }
}

/// Wrap styled spans by terminal cells, preferring the last space so names
/// stay whole, and keeping each piece's role.
fn wrap_stack_spans(spans: &[StackSpan], width: usize) -> Vec<Vec<StackSpan>> {
    let width = width.max(1);
    let chars = || {
        spans
            .iter()
            .flat_map(|span| span.text.chars().map(move |ch| (ch, span.role)))
    };
    let mut lines: Vec<Vec<(char, StackRole)>> = Vec::new();
    let mut current: Vec<(char, StackRole)> = Vec::new();
    let mut used = 0usize;
    for (ch, role) in chars() {
        let w = char_w(ch);
        if used + w > width && !current.is_empty() {
            // Prefer breaking before a chain arrow, so `→` starts the next
            // line instead of dangling at the end of this one; fall back to
            // the last space so names stay whole.
            let before_arrow = current
                .iter()
                .rposition(|(ch, _)| *ch == '→')
                .filter(|at| *at > 0);
            let break_at = before_arrow.or_else(|| {
                current
                    .iter()
                    .enumerate()
                    .rev()
                    .filter(|(_, (ch, _))| *ch == ' ')
                    .map(|(index, _)| index + 1)
                    .find(|at| {
                        *at > 0
                            && *at < current.len()
                            // Never strand an arrow at the end of a line.
                            && !current[..*at]
                                .iter()
                                .rev()
                                .find(|(ch, _)| *ch != ' ')
                                .is_some_and(|(ch, _)| *ch == '→')
                    })
            });
            match break_at {
                Some(at) => {
                    let rest = current.split_off(at);
                    lines.push(std::mem::take(&mut current));
                    current = rest;
                    used = current.iter().map(|(ch, _)| char_w(*ch)).sum();
                }
                None => {
                    lines.push(std::mem::take(&mut current));
                    used = 0;
                }
            }
        }
        current.push((ch, role));
        used += w;
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines.into_iter().map(coalesce_stack_chars).collect()
}

fn coalesce_stack_chars(chars: Vec<(char, StackRole)>) -> Vec<StackSpan> {
    let mut spans: Vec<StackSpan> = Vec::new();
    for (ch, role) in chars {
        match spans.last_mut() {
            Some(span) if span.role == role => span.text.push(ch),
            _ => spans.push(StackSpan {
                text: ch.to_string(),
                role,
            }),
        }
    }
    spans
}

fn stack_item_lines(
    app: &App,
    width: usize,
    spans: &[StackSpan],
    selected: bool,
) -> Vec<Line<'static>> {
    // Chain rows hang from the same column as field labels (no extra marker
    // cell); the branch prefix inside the spans carries the tree indent.
    let marker_col = ROW_INDENT;
    let text_col = marker_col + MARKER_W;
    let avail = width.saturating_sub(text_col).max(1);
    let spans: Vec<StackSpan> = spans
        .iter()
        .map(|span| StackSpan {
            text: sanitize_controls(&span.text),
            role: span.role,
        })
        .collect();
    let mut lines = Vec::new();
    for (index, chunk) in wrap_stack_spans(&spans, avail).into_iter().enumerate() {
        let mut row = Vec::new();
        if index == 0 {
            row.push(Span::raw(" ".repeat(marker_col)));
            row.push(Span::styled(
                format!("{} ", if selected { "▶" } else { " " }),
                Style::default().add_modifier(Modifier::BOLD),
            ));
        } else {
            row.push(Span::raw(" ".repeat(text_col)));
        }
        for span in chunk {
            row.push(Span::styled(span.text, stack_span_style(app, span.role)));
        }
        lines.push(Line::from(row));
    }
    lines
}

fn bar_spans(app: &App, percent: Option<u8>, width: usize) -> Vec<Span<'static>> {
    let filled = percent.map(|p| bar_filled(p, width)).unwrap_or(0);
    let color = percent.map(usage_color_value).unwrap_or(Color::DarkGray);
    vec![
        Span::styled("█".repeat(filled), colored(app, color)),
        Span::styled(
            "░".repeat(width.saturating_sub(filled)),
            colored(app, Color::DarkGray),
        ),
    ]
}

fn pct_span(app: &App, percent: Option<u8>, label: Option<&str>) -> Span<'static> {
    let label_owned = match label {
        Some(label) => label.to_string(),
        None => percent.map(|p| format!("{p}%")).unwrap_or_default(),
    };
    let color = percent.map(usage_color_value).unwrap_or(Color::DarkGray);
    Span::styled(percent_cell(Some(&label_owned)), colored(app, color))
}

fn pool_lines(
    app: &App,
    header: &str,
    data: Option<u8>,
    metadata: Option<u8>,
    bar_width: usize,
    width: usize,
    selected: bool,
) -> Vec<Line<'static>> {
    let indent = " ".repeat(ROW_INDENT);
    let marker = if selected {
        Span::styled("▶ ", Style::default().add_modifier(Modifier::BOLD))
    } else {
        Span::raw("  ")
    };
    let header_budget = width.saturating_sub(ROW_INDENT + MARKER_W).max(1);
    let mut lines = vec![Line::from(vec![
        Span::raw(indent.clone()),
        marker,
        Span::styled(
            truncate_end(&sanitize_controls(header), header_budget),
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
        ),
    ])];
    let inner_indent = " ".repeat(ROW_INDENT + MARKER_W);
    for (label, percent) in [("data", data), ("metadata", metadata)] {
        let mut spans = vec![
            Span::raw(inner_indent.clone()),
            Span::raw("  "),
            Span::styled(format!("{label:<8} "), colored(app, Color::DarkGray)),
        ];
        spans.extend(bar_spans(app, percent, bar_width));
        let pct_label = percent.map(|p| format!("{p}%"));
        spans.push(Span::raw(" "));
        spans.push(pct_span(app, percent, pct_label.as_deref()));
        if percent.is_some_and(|p| p >= 90) {
            spans.push(Span::styled(" ⚠", colored(app, Color::Yellow)));
        }
        lines.push(Line::from(spans));
    }
    lines
}

fn detail_text(df: Option<&crate::model::DfUsage>) -> String {
    match df {
        Some(df) => format!("{} used · {} free", df.used, df.avail),
        None => "usage unavailable".to_string(),
    }
}

fn size_spans(cols: CapacityColumns, df: Option<&crate::model::DfUsage>) -> Vec<Span<'static>> {
    let (used, free, total) = match df {
        Some(df) => (
            pad_left(
                &truncate_end(&df.used, cols.used as usize),
                cols.used as usize,
            ),
            pad_left(
                &truncate_end(&df.avail, cols.free as usize),
                cols.free as usize,
            ),
            pad_left(
                &truncate_end(&df.size, cols.total as usize),
                cols.total as usize,
            ),
        ),
        None => (
            pad_left("", cols.used as usize),
            pad_left("", cols.free as usize),
            pad_left("", cols.total as usize),
        ),
    };
    let mut spans = vec![
        Span::raw(" "),
        Span::raw(used),
        Span::raw(" "),
        Span::raw(free),
    ];
    if cols.total > 0 {
        spans.push(Span::raw(" "));
        spans.push(Span::raw(total));
    }
    spans
}

fn gauge_spans(
    app: &App,
    cols: CapacityColumns,
    percent: Option<u8>,
    percent_label: Option<&str>,
    df: Option<&crate::model::DfUsage>,
    detail_width: usize,
) -> Vec<Span<'static>> {
    let mut spans = bar_spans(app, percent, cols.bar as usize);
    spans.push(Span::raw(" "));
    spans.push(pct_span(app, percent, percent_label));
    match cols.form {
        CapacityForm::Full | CapacityForm::NoTotal => {
            spans.extend(size_spans(cols, df));
        }
        CapacityForm::Detail | CapacityForm::TwoLine => {
            spans.push(Span::raw("  "));
            spans.push(Span::raw(sanitize_controls(&truncate_end(
                &detail_text(df),
                detail_width,
            ))));
        }
    }
    spans
}

/// Dim, non-selectable `UUID=… · LABEL=…` line under a capacity group.
fn push_identity_detail(
    app: &App,
    group: &crate::inspect_view::CapacityGroup,
    width: usize,
    items: &mut Vec<ListItem<'static>>,
    keys: &mut Vec<Option<RowKey>>,
) {
    let Some(detail) = group.identity_detail() else {
        return;
    };
    let avail = width.saturating_sub(ROW_INDENT + MARKER_W);
    keys.push(None);
    items.push(ListItem::new(Line::from(vec![
        Span::raw(" ".repeat(ROW_INDENT + MARKER_W)),
        Span::styled(truncate_end(&detail, avail), colored(app, Color::DarkGray)),
    ])));
}

#[allow(clippy::too_many_arguments)]
fn render_capacity(
    app: &App,
    report: &crate::model::InspectReport,
    section: &InspectSection,
    width: usize,
    selected: &RowKey,
    items: &mut Vec<ListItem<'static>>,
    keys: &mut Vec<Option<RowKey>>,
    footer_actions: &mut Option<Vec<crate::inspect_view::RowAction>>,
) {
    let mut groups = capacity_groups(&report.device.mounts);
    fill_capacity_pools(&mut groups, report);
    if groups.is_empty() {
        for row in &section.rows {
            let is_sel = row.is_selectable() && row.key() == selected;
            let mut lines = row_lines(app, Grid { label: 22 }, row, width, is_sel);
            if is_sel {
                bolden(&mut lines);
                if !append_chips(app, &mut lines, row.actions(), width) {
                    *footer_actions = Some(row.actions().to_vec());
                }
            }
            keys.push(row.is_selectable().then(|| row.key().clone()));
            items.push(ListItem::new(lines));
        }
        return;
    }
    let max_target = groups
        .iter()
        .filter(|g| g.mounts.len() == 1)
        .map(|g| UnicodeWidthStr::width(g.mounts[0].target.as_str()) as u16)
        .max()
        .unwrap_or(8);
    let cols = CapacityColumns::for_width(width as u16, max_target);
    let target_w = cols.target as usize;
    let fs_w = cols.fs as usize;
    let bar_w = cols.bar as usize;
    let percent_w = cols.percent as usize;
    for group in &groups {
        let percent = group
            .df
            .as_ref()
            .and_then(|df| parse_df_percent(&df.percent));
        let percent_label = percent.and(group.df.as_ref().map(|df| df.percent.as_str()));
        if group.mounts.len() == 1 {
            let mount = &group.mounts[0];
            let key = RowKey::Mount {
                target: mount.target.clone(),
            };
            let is_sel = &key == selected;
            let target_text = pad_right(&truncate_middle(&mount.target, target_w), target_w);
            let fstype = pad_right(
                &truncate_end(mount.fstype.as_deref().unwrap_or("?"), fs_w),
                fs_w,
            );
            let mut lines: Vec<Line<'static>> = Vec::new();
            match cols.form {
                CapacityForm::TwoLine => {
                    let mut line1 = vec![
                        Span::raw(" ".repeat(ROW_INDENT)),
                        sel_span(is_sel),
                        Span::raw(target_text),
                    ];
                    if cols.fs > 0 {
                        line1.push(Span::raw("  "));
                        line1.push(Span::styled(fstype.clone(), colored(app, Color::DarkGray)));
                    }
                    if cols.source > 0 {
                        line1.push(Span::raw("  "));
                        line1.push(Span::styled(
                            truncate_middle(&mount.source, cols.source as usize),
                            colored(app, Color::DarkGray),
                        ));
                    }
                    lines.push(Line::from(line1));
                    let detail_w =
                        width.saturating_sub(ROW_INDENT + MARKER_W + bar_w + 1 + percent_w + 2);
                    let mut spans = vec![Span::raw(" ".repeat(ROW_INDENT + MARKER_W))];
                    spans.extend(gauge_spans(
                        app,
                        cols,
                        percent,
                        percent_label,
                        group.df.as_ref(),
                        detail_w,
                    ));
                    lines.push(Line::from(spans));
                }
                _ => {
                    let fs_cost = if cols.fs > 0 { 1 + fs_w } else { 0 };
                    let detail_w = width.saturating_sub(
                        ROW_INDENT + MARKER_W + target_w + fs_cost + 1 + bar_w + 1 + percent_w + 2,
                    );
                    let mut spans = vec![
                        Span::raw(" ".repeat(ROW_INDENT)),
                        sel_span(is_sel),
                        Span::raw(target_text),
                    ];
                    if cols.fs > 0 {
                        spans.push(Span::raw(" "));
                        spans.push(Span::styled(fstype.clone(), colored(app, Color::DarkGray)));
                    }
                    spans.push(Span::raw(" "));
                    spans.extend(gauge_spans(
                        app,
                        cols,
                        percent,
                        percent_label,
                        group.df.as_ref(),
                        detail_w,
                    ));
                    lines.push(Line::from(spans));
                }
            }
            if is_sel {
                bolden(&mut lines);
                let row_actions: Vec<crate::inspect_view::RowAction> = section
                    .rows
                    .iter()
                    .find(|r| r.key() == &key)
                    .map(|r| r.actions().to_vec())
                    .unwrap_or_default();
                if !append_chips(app, &mut lines, &row_actions, width) {
                    *footer_actions = Some(row_actions);
                }
            }
            keys.push(Some(key));
            items.push(ListItem::new(lines));
            push_identity_detail(app, group, width, &mut *items, &mut *keys);
            // Shared-filesystem groups list every target under the bar; the
            // single-mount case gets the same line for consistency.
            let detail = subvol_detail(mount)
                .map(|detail| format!("  {detail}"))
                .unwrap_or_default();
            keys.push(None);
            items.push(ListItem::new(item_lines(
                width,
                Glyph::Bullet,
                &format!("{}{detail}", mount.target),
                false,
            )));
        } else {
            let fstype = group.fstype.as_deref().unwrap_or("?");
            let identity = match &group.label {
                Some(label) if !label.is_empty() => format!("{label} · {fstype}"),
                _ => fstype.to_string(),
            };
            let mut header_lines: Vec<Line<'static>> = Vec::new();
            let short_suffix = format!(" ×{}", group.mounts.len());
            let long_suffix = format!("  shared by {} mounts", group.mounts.len());
            if cols.form == CapacityForm::TwoLine {
                let avail = width.saturating_sub(
                    ROW_INDENT + MARKER_W + UnicodeWidthStr::width(short_suffix.as_str()),
                );
                let identity_text = truncate_end(&identity, avail.max(1));
                header_lines.push(Line::from(vec![
                    Span::raw(" ".repeat(ROW_INDENT + MARKER_W)),
                    Span::styled(
                        format!("{identity_text}{short_suffix}"),
                        colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
                    ),
                ]));
            } else {
                let avail = width.saturating_sub(ROW_INDENT + MARKER_W);
                let full_fixed = UnicodeWidthStr::width(identity.as_str())
                    + 3
                    + UnicodeWidthStr::width(long_suffix.as_str()); // "identity · " + suffix, source fills rest
                if avail > full_fixed {
                    let source_w = avail.saturating_sub(full_fixed);
                    header_lines.push(Line::from(vec![
                        Span::raw(" ".repeat(ROW_INDENT + MARKER_W)),
                        Span::styled(
                            format!(
                                "{identity} · {}",
                                pad_right(&truncate_middle(&group.source, source_w), source_w)
                            ),
                            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(long_suffix, colored(app, Color::DarkGray)),
                    ]));
                } else {
                    // Fall back to short form; truncate identity to fit.
                    let identity_avail =
                        avail.saturating_sub(UnicodeWidthStr::width(short_suffix.as_str()));
                    let identity_text = truncate_end(&identity, identity_avail.max(1));
                    header_lines.push(Line::from(vec![
                        Span::raw(" ".repeat(ROW_INDENT + MARKER_W)),
                        Span::styled(
                            format!("{identity_text}{short_suffix}"),
                            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
                        ),
                    ]));
                }
            }
            if let Some(uuid) = &group.uuid {
                let text = truncate_end(
                    &format!("UUID={uuid}"),
                    width.saturating_sub(ROW_INDENT + MARKER_W),
                );
                header_lines.push(Line::from(Span::styled(
                    format!("{}{}", " ".repeat(ROW_INDENT + MARKER_W), text),
                    colored(app, Color::DarkGray),
                )));
            }
            let detail_w = width.saturating_sub(ROW_INDENT + MARKER_W + bar_w + 1 + percent_w + 2);
            let mut gauge_line = vec![Span::raw(" ".repeat(ROW_INDENT + MARKER_W))];
            gauge_line.extend(gauge_spans(
                app,
                cols,
                percent,
                percent_label,
                group.df.as_ref(),
                detail_w,
            ));
            header_lines.push(Line::from(gauge_line));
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
                    let row_actions: Vec<crate::inspect_view::RowAction> = section
                        .rows
                        .iter()
                        .find(|r| r.key() == &key)
                        .map(|r| r.actions().to_vec())
                        .unwrap_or_default();
                    if !append_chips(app, &mut lines, &row_actions, width) {
                        *footer_actions = Some(row_actions);
                    }
                }
                keys.push(Some(key));
                items.push(ListItem::new(lines));
            }
        }
    }
    let mut seen_pools = std::collections::BTreeSet::new();
    for group in &groups {
        let Some(pool) = &group.pool else { continue };
        if !seen_pools.insert((pool.vg.clone(), pool.name.clone())) {
            continue;
        }
        let header = format!("thin pool {}/{}", pool.vg, pool.name);
        keys.push(None);
        items.push(ListItem::new(pool_lines(
            app,
            &header,
            pool.data_percent,
            pool.metadata_percent,
            bar_w,
            width,
            false,
        )));
    }
    // Unmounted, mountable filesystems and fstab-only targets.
    for row in &section.rows {
        if !matches!(row.key(), RowKey::Available { .. }) {
            continue;
        }
        let is_sel = row.key() == selected;
        let mut lines = match row {
            InspectRow::Item { glyph, text, .. } => item_lines(width, *glyph, text, is_sel),
            other => row_lines(app, Grid { label: 22 }, other, width, is_sel),
        };
        if is_sel {
            bolden(&mut lines);
            if !append_chips(app, &mut lines, row.actions(), width) {
                *footer_actions = Some(row.actions().to_vec());
            }
        }
        keys.push(Some(row.key().clone()));
        items.push(ListItem::new(lines));
    }
}

#[allow(clippy::too_many_arguments)]
/// Preformatted grid rows (key slots, fstab): keep the text verbatim instead
/// of word-wrapping, which would collapse the column padding.
fn render_grid_rows(
    app: &App,
    section: &InspectSection,
    width: usize,
    selected: &RowKey,
    items: &mut Vec<ListItem<'static>>,
    keys: &mut Vec<Option<RowKey>>,
    footer_actions: &mut Option<Vec<crate::inspect_view::RowAction>>,
) {
    let marker_col = ROW_INDENT + MARKER_W;
    let text_col = marker_col + MARKER_W;
    let avail = width.saturating_sub(text_col).max(1);
    for row in &section.rows {
        let InspectRow::Item {
            glyph, text, key, ..
        } = row
        else {
            continue;
        };
        let is_sel = row.is_selectable() && key == selected;
        let marker = if is_sel { "▶" } else { glyph_char(*glyph) };
        let content = truncate_end(&sanitize_controls(text), avail);
        let mut spans = vec![
            Span::raw(" ".repeat(marker_col)),
            Span::styled(
                format!("{marker} "),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ];
        if row.is_selectable() {
            spans.push(Span::raw(content));
        } else {
            // Header row: dim, never selectable.
            spans.push(Span::styled(content, colored(app, Color::DarkGray)));
        }
        let mut lines = vec![Line::from(spans)];
        if is_sel {
            bolden(&mut lines);
            if !append_chips(app, &mut lines, row.actions(), width) {
                *footer_actions = Some(row.actions().to_vec());
            }
        }
        keys.push(if row.is_selectable() {
            Some(key.clone())
        } else {
            None
        });
        items.push(ListItem::new(lines));
    }
}

#[allow(clippy::too_many_arguments)]
fn render_lvm_rows(
    app: &App,
    report: &crate::model::InspectReport,
    section: &InspectSection,
    width: usize,
    selected: &RowKey,
    items: &mut Vec<ListItem<'static>>,
    keys: &mut Vec<Option<RowKey>>,
    footer_actions: &mut Option<Vec<crate::inspect_view::RowAction>>,
) {
    let Some(lvm) = &report.lvm else { return };
    for row in &section.rows {
        match row.key() {
            RowKey::LvmVg { name } => {
                let is_sel = row.key() == selected;
                let mut spans = vec![
                    Span::raw(" ".repeat(ROW_INDENT)),
                    sel_span(is_sel),
                    Span::styled(
                        format!("VG {name}"),
                        colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
                    ),
                ];
                if let Some(vg) = lvm.vgs.iter().find(|vg| &vg.name == name) {
                    let mut parts: Vec<String> = Vec::new();
                    if !vg.size.is_empty() {
                        parts.push(vg.size.clone());
                    }
                    if !vg.free.is_empty() {
                        parts.push(format!("{} free", vg.free));
                    }
                    parts.push(format!("{} LVs", vg.lv_count));
                    spans.push(Span::styled(
                        format!("  {}", parts.join(" · ")),
                        colored(app, Color::DarkGray),
                    ));
                }
                let mut lines = vec![Line::from(spans)];
                if is_sel {
                    bolden(&mut lines);
                }
                keys.push(Some(row.key().clone()));
                items.push(ListItem::new(lines));
            }
            RowKey::ThinPool { vg, name } => {
                let is_sel = row.key() == selected;
                let pool = lvm.pools.iter().find(|p| &p.vg == vg && &p.name == name);
                let (data, metadata, size) = match pool {
                    Some(p) => (p.data_percent, p.metadata_percent, p.size.clone()),
                    None => (None, None, String::new()),
                };
                let header = format!("Thin pool {vg}/{name} {size}").trim().to_string();
                let bar_w = CapacityColumns::for_width(width as u16, 8).bar as usize;
                let mut lines = pool_lines(app, &header, data, metadata, bar_w, width, is_sel);
                if is_sel {
                    bolden(&mut lines);
                }
                keys.push(Some(row.key().clone()));
                items.push(ListItem::new(lines));
            }
            _ => {
                let is_sel = row.key() == selected;
                let mut lines = match row {
                    InspectRow::Item { glyph, text, .. } => item_lines(width, *glyph, text, is_sel),
                    other => row_lines(app, Grid { label: 22 }, other, width, is_sel),
                };
                if is_sel {
                    bolden(&mut lines);
                    if !append_chips(app, &mut lines, row.actions(), width) {
                        *footer_actions = Some(row.actions().to_vec());
                    }
                }
                keys.push(Some(row.key().clone()));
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
        InspectRow::Stack { spans, .. } => stack_item_lines(app, width, spans, selected),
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

fn key_label(code: crossterm::event::KeyCode) -> String {
    use crossterm::event::KeyCode;
    match code {
        KeyCode::Enter => "⏎".to_string(),
        KeyCode::Tab => "⇥".to_string(),
        KeyCode::BackTab => "⇧⇥".to_string(),
        KeyCode::Esc => "Esc".to_string(),
        KeyCode::Backspace => "⌫".to_string(),
        KeyCode::Down => "↓".to_string(),
        KeyCode::Up => "↑".to_string(),
        KeyCode::Char(c) => c.to_string(),
        KeyCode::F(n) => format!("F{n}"),
        _ => "?".to_string(),
    }
}

fn chip_spans(
    app: &App,
    actions: &[crate::inspect_view::RowAction],
    keys_only: bool,
) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, action) in actions.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(" · ", colored(app, Color::DarkGray)));
        }
        let key_color = if action.destructive {
            Color::Red
        } else {
            Color::Cyan
        };
        spans.push(Span::styled(
            key_label(action.key),
            colored(app, key_color).add_modifier(Modifier::BOLD),
        ));
        if !keys_only {
            let label_color = if action.destructive {
                Color::Red
            } else {
                Color::DarkGray
            };
            spans.push(Span::styled(
                format!(" {}", action.label),
                colored(app, label_color),
            ));
        }
    }
    spans
}

fn chips_width(actions: &[crate::inspect_view::RowAction], keys_only: bool) -> usize {
    actions
        .iter()
        .map(|action| {
            let key_w = UnicodeWidthStr::width(key_label(action.key).as_str());
            if keys_only {
                key_w
            } else {
                key_w + 1 + UnicodeWidthStr::width(action.label)
            }
        })
        .sum::<usize>()
        + actions.len().saturating_sub(1) * 3
}

/// Append action chips to the first line; returns false when full labels did
/// not fit (keys-only may still be shown inline, labels go to the footer).
fn append_chips(
    app: &App,
    lines: &mut [Line<'static>],
    actions: &[crate::inspect_view::RowAction],
    width: usize,
) -> bool {
    if actions.is_empty() || lines.is_empty() {
        return true;
    }
    let current = lines[0].width();
    let full_w = chips_width(actions, false);
    if current + 2 + full_w <= width {
        let pad = width - current - full_w;
        lines[0].spans.push(Span::raw(" ".repeat(pad)));
        lines[0].spans.extend(chip_spans(app, actions, false));
        return true;
    }
    let keys_w = chips_width(actions, true);
    if current + 2 + keys_w <= width {
        let pad = width - current - keys_w;
        lines[0].spans.push(Span::raw(" ".repeat(pad)));
        lines[0].spans.extend(chip_spans(app, actions, true));
    }
    false
}

fn footer_lines(
    app: &App,
    width: usize,
    actions: Option<&[crate::inspect_view::RowAction]>,
) -> Vec<Line<'static>> {
    let nav: Vec<(String, String, bool)> = vec![
        ("Esc".into(), "back".into(), false),
        ("j/k".into(), "move".into(), false),
        ("Tab".into(), "section".into(), false),
        ("Space".into(), "fold".into(), false),
        ("h".into(), "help".into(), false),
    ];
    let mut groups: Vec<Vec<(String, String, bool)>> = Vec::new();
    if let Some(actions) = actions {
        let mut row: Vec<(String, String, bool)> = Vec::new();
        for action in actions {
            row.push((
                key_label(action.key),
                action.label.to_string(),
                action.destructive,
            ));
        }
        if !row.is_empty() {
            groups.push(row);
        }
    }
    groups.push(nav);

    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut spans: Vec<Span<'static>> = vec![Span::raw(" ")];
    let mut cur_w = 1usize;
    let mut first_in_line = true;
    for (gi, group) in groups.iter().enumerate() {
        if gi > 0 && !first_in_line {
            let sep = "  │  ";
            let sep_w = UnicodeWidthStr::width(sep);
            if cur_w + sep_w > width {
                lines.push(Line::from(std::mem::take(&mut spans)));
                spans = vec![Span::raw(" ")];
                cur_w = 1;
                first_in_line = true;
            } else {
                spans.push(Span::styled(sep.to_string(), colored(app, Color::DarkGray)));
                cur_w += sep_w;
            }
        }
        for (key, label, destructive) in group {
            let seg_w =
                UnicodeWidthStr::width(key.as_str()) + 1 + UnicodeWidthStr::width(label.as_str());
            let need = seg_w + if first_in_line { 0 } else { 3 };
            if !first_in_line && cur_w + need > width {
                lines.push(Line::from(std::mem::take(&mut spans)));
                spans = vec![Span::raw(" ")];
                cur_w = 1;
                first_in_line = true;
            }
            if !first_in_line {
                spans.push(Span::styled(" · ", colored(app, Color::DarkGray)));
                cur_w += 3;
            }
            spans.push(Span::styled(
                key.clone(),
                if *destructive {
                    colored(app, Color::Red).add_modifier(Modifier::BOLD)
                } else {
                    colored(app, Color::Cyan).add_modifier(Modifier::BOLD)
                },
            ));
            spans.push(Span::styled(
                format!(" {label}"),
                if *destructive {
                    colored(app, Color::Red)
                } else {
                    colored(app, Color::DarkGray)
                },
            ));
            cur_w += seg_w;
            first_in_line = false;
        }
    }
    lines.push(Line::from(spans));
    lines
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
    let loading_suffix = " · ⟳ refreshing";
    let budget = area.width.saturating_sub(4) as usize;
    let summary = summary_strip(report);
    let title = if loading {
        let summary_budget = budget.saturating_sub(loading_suffix.chars().count());
        format!("{}{loading_suffix}", truncate_end(&summary, summary_budget))
    } else {
        truncate_end(&summary, budget)
    };
    let block = Block::default()
        .title(Span::styled(
            format!(" {title} "),
            if loading {
                colored(app, Color::DarkGray)
            } else {
                Style::default()
            },
        ))
        .borders(Borders::ALL);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let list_width = inner.width.saturating_sub(1) as usize;
    let mut footer_actions: Option<Vec<crate::inspect_view::RowAction>> = None;
    let mut items: Vec<ListItem<'static>> = Vec::new();
    let mut keys: Vec<Option<RowKey>> = Vec::new();
    let mut previous_group: Option<Group> = None;
    for section in &sections {
        if previous_group != Some(section.group) {
            let label = section.group.label();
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
                let used: usize = header_spans
                    .iter()
                    .map(|span| UnicodeWidthStr::width(span.content.as_ref()))
                    .sum();
                let budget = list_width.saturating_sub(used + 3);
                if budget > 0 {
                    let summary = truncate_end(&sanitize_controls(summary), budget);
                    header_spans.push(Span::styled(
                        format!("   {summary}"),
                        colored(app, Color::DarkGray),
                    ));
                }
            }
        }
        keys.push(Some(header_key));
        let mut header_lines = vec![Line::from(header_spans)];
        if is_sel && !append_chips(app, &mut header_lines, &section.actions, list_width) {
            footer_actions = Some(section.actions.clone());
        }
        items.push(ListItem::new(header_lines));

        if !expanded {
            continue;
        }
        if section.id == SectionId::Filesystem {
            render_capacity(
                app,
                report,
                section,
                list_width,
                selected,
                &mut items,
                &mut keys,
                &mut footer_actions,
            );
            continue;
        }
        if section.id == SectionId::Lvm {
            render_lvm_rows(
                app,
                report,
                section,
                list_width,
                selected,
                &mut items,
                &mut keys,
                &mut footer_actions,
            );
            continue;
        }
        if section.id == SectionId::KeySlots || section.id == SectionId::Fstab {
            render_grid_rows(
                app,
                section,
                list_width,
                selected,
                &mut items,
                &mut keys,
                &mut footer_actions,
            );
            continue;
        }
        for row in &section.rows {
            let row_selected = row.is_selectable() && row.key() == selected;
            let lines = match row {
                InspectRow::Field { label, value, .. } => {
                    field_lines(app, grid, list_width, label, value.text(), row_selected)
                }
                InspectRow::Item { glyph, text, .. } => {
                    item_lines(list_width, *glyph, text, row_selected)
                }
                InspectRow::Stack { .. } => row_lines(app, grid, row, list_width, row_selected),
                InspectRow::Gauge { .. } => row_lines(app, grid, row, list_width, row_selected),
            };
            let mut lines = lines;
            if row_selected {
                bolden(&mut lines);
                if !append_chips(app, &mut lines, row.actions(), list_width) {
                    footer_actions = Some(row.actions().to_vec());
                }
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

    let footers = footer_lines(app, inner.width as usize, footer_actions.as_deref());
    let chunks = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(footers.len().max(1) as u16 + 1),
    ])
    .split(inner);
    let selected_index = keys
        .iter()
        .position(|key| key.as_ref() == Some(selected))
        .unwrap_or(0);
    let list_chunks =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(1)]).split(chunks[0]);
    let item_count = items.len();
    let padding = scroll_padding(chunks[0].height as usize);
    let list = List::new(items)
        .highlight_style(Style::default().add_modifier(Modifier::BOLD))
        .scroll_padding(padding);
    let mut state = ListState::default().with_selected(Some(selected_index));
    frame.render_stateful_widget(list, list_chunks[0], &mut state);
    let mut scrollbar_state =
        scrollbar_state(state.offset(), list_chunks[0].height as usize, item_count);
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight);
    frame.render_stateful_widget(scrollbar, list_chunks[1], &mut scrollbar_state);

    frame.render_widget(
        Paragraph::new(footers).block(Block::default().borders(Borders::TOP)),
        chunks[1],
    );
}

/// Scrollbar thumb position from the list's scroll offset, viewport height and
/// total item count.
fn scrollbar_state(offset: usize, viewport: usize, len: usize) -> ScrollbarState {
    let content_length = if len == 0 {
        0
    } else {
        len - viewport.min(len) + 1
    };
    ScrollbarState::new(content_length)
        .position(offset.min(content_length.saturating_sub(1)))
        .viewport_content_length(viewport)
}

pub(crate) fn scroll_padding(viewport: usize) -> usize {
    (viewport / 10).clamp(1, 5)
}

fn render_keys(
    frame: &mut Frame,
    app: &App,
    device: &str,
    header: Option<&crate::model::LuksHeader>,
    selected: usize,
    backup_exists: bool,
    backup_check: Option<&crate::model::HeaderBackupCheck>,
) {
    let area = centered_area(frame.area(), 86, 72);
    // The footer needs 75 cells; the percentage width gets too narrow on an
    // 80-column terminal, so widen the dialog up to its usual 86 cells there.
    let width = area.width.max(frame.area().width.saturating_sub(2).min(86));
    let area = Rect {
        x: frame.area().width.saturating_sub(width) / 2,
        width,
        ..area
    };
    frame.render_widget(Clear, area);
    let header_path = app
        .devices
        .iter()
        .find(|row| row.key == device)
        .and_then(|row| row.crypttab.as_ref())
        .and_then(|entry| entry.header_path());
    let title = match header_path {
        Some(path) => format!(
            " Key slots - {} (header: {}) ",
            sanitize_controls(device),
            sanitize_controls(path)
        ),
        None => format!(" Key slots - {} ", sanitize_controls(device)),
    };
    let block = Block::default().title(title).borders(Borders::ALL);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(inner);
    let backup_path = crate::paths::header_backup_path(
        &app.ctx.backup_dir,
        device.rsplit('/').next().unwrap_or(device),
    );
    let missing_note = format!(
        "WARNING: no header backup at {} - press b to back it up",
        backup_path.display()
    );
    let (backup_note, backup_color) = match backup_check {
        Some(check) => match check.verdict {
            crate::model::HeaderBackupVerdict::Match => (
                "header backup: verified - matches the current header".to_string(),
                Color::Green,
            ),
            crate::model::HeaderBackupVerdict::Stale => (
                format!(
                    "header backup: STALE - {}; press b to refresh",
                    crate::actions::summarize_backup_check(check)
                ),
                Color::Yellow,
            ),
            crate::model::HeaderBackupVerdict::Invalid => (
                "header backup: INVALID - do not rely on it; press b to create a new one"
                    .to_string(),
                Color::Red,
            ),
            crate::model::HeaderBackupVerdict::Unreadable => (
                format!(
                    "header backup: cannot compare - {}",
                    check.error.as_deref().unwrap_or("live header unreadable")
                ),
                Color::Red,
            ),
            crate::model::HeaderBackupVerdict::Missing => (missing_note, Color::Yellow),
        },
        None if backup_exists => (
            "header backup: present (press v to verify)".to_string(),
            Color::DarkGray,
        ),
        None => (missing_note, Color::Yellow),
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" {}", sanitize_controls(device)),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!(" {}", sanitize_controls(&backup_note)),
                colored(app, backup_color),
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
                    let toks: Vec<String> = header
                        .tokens_for_slot(slot.id)
                        .iter()
                        .map(|t| {
                            let short = t.kind.strip_prefix("systemd-").unwrap_or(&t.kind);
                            format!("{short} #{}", t.id)
                        })
                        .collect();
                    let token = if toks.is_empty() {
                        "--".to_string()
                    } else {
                        toks.join(",")
                    };
                    Row::new(vec![
                        slot.id.to_string(),
                        sanitize_controls(&slot.kind),
                        sanitize_controls(slot.pbkdf.as_deref().unwrap_or_default()),
                        slot.iterations.map(|v| v.to_string()).unwrap_or_default(),
                        slot.memory_kib.map(|v| v.to_string()).unwrap_or_default(),
                        slot.threads.map(|v| v.to_string()).unwrap_or_default(),
                        sanitize_controls(&token),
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
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new([
            "slot", "kind", "PBKDF", "iter", "memory", "threads", "token",
        ])
        .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .highlight_symbol("▶ ");
    let mut state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, chunks[1], &mut state);
    let destructive_key = colored(app, Color::Red).add_modifier(Modifier::BOLD);
    let destructive = colored(app, Color::Red);
    let normal_key = colored(app, Color::Cyan).add_modifier(Modifier::BOLD);
    let normal = colored(app, Color::DarkGray);
    let sep = || Span::styled(" · ", colored(app, Color::DarkGray));
    let mut line1: Vec<Span<'static>> = vec![Span::raw(" ")];
    let selected_slot = header.and_then(|h| h.keyslots.get(selected));
    let selected_token_bound = selected_slot
        .zip(header)
        .is_some_and(|(slot, h)| !h.tokens_for_slot(slot.id).is_empty());
    if let Some(slot) = selected_slot.map(|s| s.id) {
        line1.push(Span::styled(
            format!("slot {slot}"),
            Style::default().add_modifier(Modifier::BOLD),
        ));
        line1.push(Span::raw("   "));
    }
    let actions: Vec<(&str, &str, bool)> = if selected_token_bound {
        vec![("⏎", "token info", false), ("r", "remove", true)]
    } else {
        vec![
            ("⏎", "edit", false),
            ("t", "test", false),
            ("d", "re-derive", false),
            ("r", "remove", true),
        ]
    };
    for (i, (k, label, is_destructive)) in actions.into_iter().enumerate() {
        if i > 0 {
            line1.push(sep());
        }
        if is_destructive {
            line1.push(Span::styled(k.to_string(), destructive_key));
            let label = if app.settings.color {
                label.to_string()
            } else {
                format!("!{label}")
            };
            line1.push(Span::styled(format!(" {label}"), destructive));
        } else {
            line1.push(Span::styled(k.to_string(), normal_key));
            line1.push(Span::styled(format!(" {label}"), normal));
        }
    }
    line1.push(Span::raw("   "));
    line1.push(Span::styled("+", normal_key));
    line1.push(Span::styled(" c create", normal));

    let mut line2: Vec<Span<'static>> = vec![Span::raw(" ")];
    for (i, (k, label, is_destructive)) in [
        ("↑↓", "move", false),
        ("b", "backup header", false),
        ("R", "restore header", true),
        ("w", "wipe all slots", true),
        ("Esc", "back", false),
    ]
    .into_iter()
    .enumerate()
    {
        if i > 0 {
            line2.push(sep());
        }
        if is_destructive {
            line2.push(Span::styled(k.to_string(), destructive_key));
            let label = if app.settings.color {
                label.to_string()
            } else {
                format!("!{label}")
            };
            line2.push(Span::styled(format!(" {label}"), destructive));
        } else {
            line2.push(Span::styled(k.to_string(), normal_key));
            line2.push(Span::styled(format!(" {label}"), normal));
        }
    }
    frame.render_widget(
        Paragraph::new(vec![Line::from(line1), Line::from(line2)]),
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
    let hint = if matches!(selected, 3 | 4) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::StackKind;

    #[test]
    fn pad_truncates_an_over_long_label_before_padding() {
        assert_eq!(pad("short", 8), "short   ");
        let padded = pad(&"x".repeat(30), 22);
        assert_eq!(UnicodeWidthStr::width(padded.as_str()), 22);
        assert!(padded.ends_with('…'), "{padded}");
    }

    #[test]
    fn stack_item_lines_escape_controls_before_wrapping() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::new();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let app = crate::app::App::new(&ctx);

        let spans = vec![StackSpan {
            text: "evil\x1b[31mRED\x07".into(),
            role: StackRole::Detail,
        }];
        let lines = stack_item_lines(&app, 40, &spans, false);
        let text: String = lines
            .iter()
            .flat_map(|line| line.spans.iter())
            .map(|span| span.content.as_ref())
            .collect();
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.contains("\\x1b[31m"), "{text:?}");
        assert!(text.contains("\\x07"), "{text:?}");

        // Escaped controls are several cells wide, so the wrapper must measure
        // them instead of treating them as zero-width.
        let spans = vec![StackSpan {
            text: "\x1b\x1b\x1b".into(),
            role: StackRole::Detail,
        }];
        let lines = stack_item_lines(&app, 10, &spans, false);
        assert_eq!(lines.len(), 3, "{lines:?}");
    }

    #[test]
    fn stack_spans_wrap_by_cells_and_keep_their_roles() {
        let spans = vec![
            StackSpan {
                text: "disk → ".into(),
                role: StackRole::Layer(StackKind::Disk),
            },
            StackSpan {
                text: "a-very-long-partition-name · 100G".into(),
                role: StackRole::Detail,
            },
        ];
        let lines = wrap_stack_spans(&spans, 12);
        assert!(lines.len() > 1, "{lines:?}");
        for line in &lines {
            let width: usize = line
                .iter()
                .map(|span| UnicodeWidthStr::width(span.text.as_str()))
                .sum();
            assert!(width <= 12, "{line:?}");
        }
        let roles: Vec<StackRole> = lines.iter().flatten().map(|span| span.role).collect();
        assert!(roles.contains(&StackRole::Layer(StackKind::Disk)));
        assert!(roles.contains(&StackRole::Detail));
        let text: String = lines
            .iter()
            .flatten()
            .map(|span| span.text.as_str())
            .collect();
        assert_eq!(text, "disk → a-very-long-partition-name · 100G");
    }

    #[test]
    fn stack_spans_break_before_the_chain_arrow() {
        let spans = vec![
            StackSpan {
                text: "disk-name".into(),
                role: StackRole::Layer(StackKind::Disk),
            },
            StackSpan {
                text: " → ".into(),
                role: StackRole::Connector,
            },
            StackSpan {
                text: "partition-name".into(),
                role: StackRole::Layer(StackKind::Partition),
            },
        ];
        let lines = wrap_stack_spans(&spans, 12);
        for line in &lines {
            let text: String = line.iter().map(|span| span.text.as_str()).collect();
            assert!(
                !text.trim_end().ends_with('→'),
                "arrow left at line end: {text:?}"
            );
        }
        assert!(
            lines.iter().any(|line| {
                let text: String = line.iter().map(|span| span.text.as_str()).collect();
                text.starts_with('→')
            }),
            "arrow never starts a line: {lines:?}"
        );
        let text: String = lines
            .iter()
            .flatten()
            .map(|span| span.text.as_str())
            .collect();
        assert_eq!(text, "disk-name → partition-name");
    }

    fn wrapped_text(lines: &[Vec<StackSpan>]) -> String {
        lines
            .iter()
            .flatten()
            .map(|span| span.text.as_str())
            .collect()
    }

    fn wrapped_widths(lines: &[Vec<StackSpan>]) -> Vec<usize> {
        lines
            .iter()
            .map(|line| {
                line.iter()
                    .map(|span| UnicodeWidthStr::width(span.text.as_str()))
                    .sum()
            })
            .collect()
    }

    #[test]
    fn stack_spans_hard_break_without_spaces_or_arrows() {
        let spans = vec![StackSpan {
            text: "abcdefghij".into(),
            role: StackRole::Detail,
        }];
        let lines = wrap_stack_spans(&spans, 4);
        assert_eq!(
            lines
                .iter()
                .map(|line| line.iter().map(|s| s.text.as_str()).collect::<String>())
                .collect::<Vec<_>>(),
            vec!["abcd", "efgh", "ij"]
        );
        assert!(wrapped_widths(&lines).iter().all(|w| *w <= 4));
        assert_eq!(wrapped_text(&lines), "abcdefghij");
    }

    #[test]
    fn stack_spans_exact_fit_does_not_wrap() {
        let spans = vec![StackSpan {
            text: "abcde".into(),
            role: StackRole::Name,
        }];
        let lines = wrap_stack_spans(&spans, 5);
        assert_eq!(lines.len(), 1);
        assert_eq!(wrapped_text(&lines), "abcde");

        let spans = vec![StackSpan {
            text: "abcdef".into(),
            role: StackRole::Name,
        }];
        let lines = wrap_stack_spans(&spans, 5);
        assert_eq!(
            lines
                .iter()
                .map(|line| line.iter().map(|s| s.text.as_str()).collect::<String>())
                .collect::<Vec<_>>(),
            vec!["abcde", "f"]
        );
        assert_eq!(wrapped_text(&lines), "abcdef");
    }

    #[test]
    fn stack_spans_handle_wide_chars_at_boundary() {
        let spans = vec![StackSpan {
            text: "ab界c".into(),
            role: StackRole::Name,
        }];
        let lines = wrap_stack_spans(&spans, 3);
        assert_eq!(
            lines
                .iter()
                .map(|line| line.iter().map(|s| s.text.as_str()).collect::<String>())
                .collect::<Vec<_>>(),
            vec!["ab", "界c"]
        );
        assert!(wrapped_widths(&lines).iter().all(|w| *w <= 3));
        assert_eq!(wrapped_text(&lines), "ab界c");

        let spans = vec![StackSpan {
            text: "界x".into(),
            role: StackRole::Name,
        }];
        let lines = wrap_stack_spans(&spans, 1);
        assert_eq!(
            lines
                .iter()
                .map(|line| line.iter().map(|s| s.text.as_str()).collect::<String>())
                .collect::<Vec<_>>(),
            vec!["界", "x"]
        );
        // The wide char cannot fit in width 1: unavoidable overflow.
        assert_eq!(wrapped_widths(&lines), vec![2, 1]);
        assert_eq!(wrapped_text(&lines), "界x");
    }

    #[test]
    fn stack_spans_keep_zero_width_combining_mark_with_base() {
        let spans = vec![StackSpan {
            text: "e\u{301}x".into(),
            role: StackRole::Name,
        }];
        let lines = wrap_stack_spans(&spans, 1);
        assert_eq!(
            lines
                .iter()
                .map(|line| line.iter().map(|s| s.text.as_str()).collect::<String>())
                .collect::<Vec<_>>(),
            vec!["e\u{301}", "x"]
        );
        assert_eq!(wrapped_widths(&lines), vec![1, 1]);
        assert_eq!(wrapped_text(&lines), "e\u{301}x");
    }

    #[test]
    fn stack_spans_never_break_at_a_leading_arrow() {
        let spans = vec![
            StackSpan {
                text: "→ ".into(),
                role: StackRole::Connector,
            },
            StackSpan {
                text: "name".into(),
                role: StackRole::Name,
            },
        ];
        let lines = wrap_stack_spans(&spans, 4);
        let texts: Vec<String> = lines
            .iter()
            .map(|line| line.iter().map(|s| s.text.as_str()).collect())
            .collect();
        assert_eq!(texts, vec!["→ na", "me"]);
        assert!(texts.iter().all(|t| !t.is_empty()));
        assert_eq!(wrapped_text(&lines), "→ name");
    }

    #[test]
    fn stack_spans_break_before_arrow_not_after() {
        let spans = vec![
            StackSpan {
                text: "disk".into(),
                role: StackRole::Layer(StackKind::Disk),
            },
            StackSpan {
                text: "→x".into(),
                role: StackRole::Connector,
            },
        ];
        let lines = wrap_stack_spans(&spans, 5);
        let texts: Vec<String> = lines
            .iter()
            .map(|line| line.iter().map(|s| s.text.as_str()).collect())
            .collect();
        assert_eq!(texts, vec!["disk", "→x"]);
        assert_eq!(wrapped_text(&lines), "disk→x");
    }

    #[test]
    fn stack_spans_prefer_arrow_break_over_space() {
        let spans = vec![
            StackSpan {
                text: "disk ".into(),
                role: StackRole::Layer(StackKind::Disk),
            },
            StackSpan {
                text: "→ ".into(),
                role: StackRole::Connector,
            },
            StackSpan {
                text: "name".into(),
                role: StackRole::Name,
            },
        ];
        let lines = wrap_stack_spans(&spans, 6);
        let texts: Vec<String> = lines
            .iter()
            .map(|line| line.iter().map(|s| s.text.as_str()).collect())
            .collect();
        assert_eq!(texts, vec!["disk ", "→ name"]);
        assert!(texts.iter().all(|t| !t.trim_end().ends_with('→')));
        assert_eq!(wrapped_text(&lines), "disk → name");
    }

    #[test]
    fn usage_color_thresholds_are_80_and_90() {
        assert_eq!(usage_color_value(79), Color::Green);
        assert_eq!(usage_color_value(80), Color::Yellow);
        assert_eq!(usage_color_value(89), Color::Yellow);
        assert_eq!(usage_color_value(90), Color::Red);
    }

    #[test]
    fn field_lines_wrap_wide_values_within_the_width() {
        let runner = crate::testkit::MockRunner::new();
        let fs = crate::testkit::FakeFs::new();
        let ctx = crate::gather::Context::new(&runner, &fs);
        let app = crate::app::App::new(&ctx);
        let value = "データベースのラベルはとても長い値です";
        let lines = field_lines(&app, Grid { label: 10 }, 40, "ラベル", value, false);
        assert!(lines.len() > 1, "wide value did not wrap: {lines:?}");
        for line in &lines {
            assert!(
                line.width() <= 40,
                "line is {} cells: {line:?}",
                line.width()
            );
        }
        let value_col = ROW_INDENT + MARKER_W + 10 + 3;
        for line in lines.iter().skip(1) {
            assert_eq!(line.spans[0].content.chars().count(), value_col);
        }
        let joined: String = lines
            .iter()
            .flat_map(|line| {
                line.spans
                    .iter()
                    .skip(if line.spans.len() > 2 { 3 } else { 1 })
            })
            .map(|span| span.content.as_ref())
            .collect();
        assert_eq!(joined, value);
    }

    #[test]
    fn scrollbar_state_tracks_offset_viewport_and_len() {
        assert_eq!(
            scrollbar_state(3, 10, 50),
            ScrollbarState::new(41)
                .position(3)
                .viewport_content_length(10)
        );
        // len <= viewport: thumb fills the track.
        assert_eq!(
            scrollbar_state(0, 10, 5),
            ScrollbarState::new(1)
                .position(0)
                .viewport_content_length(10)
        );
        // len == 0: no scrollbar content.
        assert_eq!(
            scrollbar_state(0, 10, 0),
            ScrollbarState::new(0)
                .position(0)
                .viewport_content_length(10)
        );
    }

    #[test]
    fn scroll_padding_grows_with_viewport() {
        assert_eq!(scroll_padding(5), 1);
        assert_eq!(scroll_padding(10), 1);
        assert_eq!(scroll_padding(20), 2);
        assert_eq!(scroll_padding(30), 3);
        assert_eq!(scroll_padding(50), 5);
        assert_eq!(scroll_padding(100), 5);
    }
}

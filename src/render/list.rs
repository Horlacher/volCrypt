//! Main device table.

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
    TableState,
};
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::app::{action_items_for, ActionItem, App, SortColumn, Tab};
use crate::inspect_view::volume_row_action;
use crate::model::{Device, OpenState, Severity, WarningIndicator};
use crate::render::glyphs::{
    merged_glyph, severity_style, state_glyph, volume_glyph, warning_glyph,
};
use crate::render::table::{
    format_size, main_layout, sanitize_controls, truncate_end, truncate_middle,
    uuid_display_with_peers, MainColumn, MainLayout,
};
use crate::render::{append_chips, chips_width, colored, hint_spans, Chip};

pub fn render_main(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let filter_editing = app.filter_input.is_some();
    let chunks = if filter_editing {
        Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(area)
    } else {
        let c = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(area);
        // normalize to 4 slots (header, filter, table, footer)
        [c[0], Rect::default(), c[1], c[2]].into()
    };

    crate::render::render_tab_header(frame, app, chunks[0], Tab::Volumes);
    if filter_editing {
        render_filter_line(frame, app, chunks[1]);
    }
    render_table(frame, app, chunks[2]);
    render_footer(frame, app, chunks[3]);
}

fn render_filter_line(frame: &mut Frame, app: &App, area: Rect) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let query_raw = app.filter_input.as_deref().unwrap_or("");
    let query = sanitize_controls(query_raw);
    let count = app.visible_indices().len();
    let total = app.devices.len();
    let (count_text, hint) = if query_raw.is_empty() {
        (
            format!("{total} volume{}", if total == 1 { "" } else { "s" }),
            "Esc cancel".to_string(),
        )
    } else {
        (
            format!("{count} match{}", if count == 1 { "" } else { "es" }),
            "Esc cancel".to_string(),
        )
    };
    let right = format!(" {count_text} · {hint}");

    let width = area.width as usize;
    let prefix = " / ";
    let cursor = "█";
    let prefix_w = UnicodeWidthStr::width(prefix);
    let cursor_w = UnicodeWidthStr::width(cursor);
    let right_w = UnicodeWidthStr::width(right.as_str());

    // Drop right hint entirely when it does not fit; truncate query from start.
    let show_right = width > prefix_w + cursor_w + right_w + 1;
    let avail_for_query = if show_right {
        width.saturating_sub(prefix_w + cursor_w + right_w)
    } else {
        width.saturating_sub(prefix_w + cursor_w)
    };

    let query_display = if UnicodeWidthStr::width(query.as_str()) <= avail_for_query {
        query
    } else {
        // keep tail visible
        let keep = avail_for_query.saturating_sub(1);
        let tail = take_end_cells(&query, keep);
        format!("…{tail}")
    };

    let mut spans = vec![
        Span::styled(prefix, colored(app, Color::DarkGray)),
        Span::raw(query_display.clone()),
        Span::styled(
            cursor,
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
        ),
    ];
    let left_w = prefix_w + UnicodeWidthStr::width(query_display.as_str()) + cursor_w;
    if show_right {
        let pad = width.saturating_sub(left_w + right_w);
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(right, colored(app, Color::DarkGray)));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn take_end_cells(text: &str, cells: usize) -> String {
    if cells == 0 || text.is_empty() {
        return String::new();
    }
    // iterate char indices to find suffix that fits
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut width = 0usize;
    let mut start = chars.len();
    for i in (0..chars.len()).rev() {
        let ch_w = unicode_width::UnicodeWidthChar::width(chars[i].1).unwrap_or(0);
        if width + ch_w > cells {
            break;
        }
        width += ch_w;
        start = i;
    }
    if start >= chars.len() {
        String::new()
    } else {
        text[chars[start].0..].to_string()
    }
}

fn render_table(frame: &mut Frame, app: &App, area: Rect) {
    if area.height < 2 || area.width < 4 {
        // too small to render safely
        if area.height > 0 && area.width > 0 {
            frame.render_widget(Paragraph::new(""), area);
        }
        return;
    }

    let indices = app.visible_indices();
    let empty_list = app.devices.is_empty();
    let no_match = !empty_list && !app.filter.is_empty() && indices.is_empty();

    if empty_list || no_match {
        render_empty_state(frame, app, area, no_match);
        return;
    }

    let body_height = area.height.saturating_sub(2) as usize; // top border + header row
    let row_count = indices.len();
    let show_scrollbar = row_count > body_height && area.width > 3;
    let table_area_width = if show_scrollbar {
        area.width.saturating_sub(1)
    } else {
        area.width
    };

    let layout = main_layout(table_area_width as usize);
    let widths = layout_widths(&layout);

    let uuid_peers: Vec<&str> = indices
        .iter()
        .filter_map(|index| app.devices[*index].uid.as_deref())
        .filter(|uuid| !uuid.is_empty())
        .collect();

    let rows: Vec<Row> = indices
        .iter()
        .map(|index| {
            let device = &app.devices[*index];
            row_for_device(app, device, &layout, &widths, &uuid_peers)
        })
        .collect();

    let header = header_row(app, &layout, &widths);
    let constraints: Vec<Constraint> = layout
        .sections
        .iter()
        .map(|s| Constraint::Length(s.width as u16))
        .collect();

    let table = Table::new(rows, constraints)
        .header(Row::new(header))
        .block(Block::default().borders(Borders::TOP))
        .row_highlight_style(Style::default().add_modifier(Modifier::BOLD))
        .highlight_symbol("▶ ");

    let mut state =
        TableState::default().with_selected(Some(app.selected.min(row_count.saturating_sub(1))));
    let table_rect = Rect {
        x: area.x,
        y: area.y,
        width: table_area_width,
        height: area.height,
    };
    frame.render_stateful_widget(table, table_rect, &mut state);

    if show_scrollbar {
        let scrollbar_area = Rect {
            x: area.x + area.width.saturating_sub(1),
            y: area.y + 1,
            width: 1,
            height: area.height.saturating_sub(1),
        };
        let mut sb_state = ScrollbarState::new(row_count)
            .position(app.selected.min(row_count.saturating_sub(1)))
            .viewport_content_length(body_height.max(1));
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .style(colored(app, Color::DarkGray));
        frame.render_stateful_widget(scrollbar, scrollbar_area, &mut sb_state);
    }
}

fn layout_widths(layout: &MainLayout) -> Vec<usize> {
    layout.sections.iter().map(|s| s.width).collect()
}

fn render_empty_state(frame: &mut Frame, app: &App, area: Rect, no_match: bool) {
    // Render top border like a table area would, then centered message.
    let block = Block::default().borders(Borders::TOP);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let (line1, line2) = if no_match {
        let query = sanitize_controls(&app.filter);
        let q = truncate_end(&query, inner.width.saturating_sub(20) as usize);
        (
            format!("no volumes match \"{q}\""),
            "Esc clear filter · / edit filter · a add file".to_string(),
        )
    } else {
        (
            "no volumes found".to_string(),
            "a add a file · f format · r rescan · , settings".to_string(),
        )
    };

    let width = inner.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    let y_offset = inner
        .height
        .saturating_sub(if inner.height >= 3 { 2 } else { 1 })
        / 2;
    // vertical padding
    for _ in 0..y_offset {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        truncate_end(&line1, width),
        Style::default(),
    )));
    if inner.height >= 3 {
        lines.push(Line::from(""));
        lines.push(Line::from(hint_spans(app, &truncate_end(&line2, width))));
    }

    // center horizontally by padding each line
    let centered: Vec<Line> = lines
        .into_iter()
        .map(|line| {
            let w = line.width();
            if w >= width {
                line
            } else {
                let pad = (width - w) / 2;
                let mut spans = vec![Span::raw(" ".repeat(pad))];
                spans.extend(line.spans);
                Line::from(spans)
            }
        })
        .collect();

    frame.render_widget(Paragraph::new(centered), inner);
}

fn row_for_device(
    app: &App,
    device: &Device,
    layout: &MainLayout,
    _widths: &[usize],
    uuid_peers: &[&str],
) -> Row<'static> {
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

    let ctab_style = match device.ctab_label() {
        "YES" => colored(app, Color::Cyan),
        "TMP" => colored(app, Color::Yellow),
        _ => colored(app, Color::DarkGray),
    };

    let size = format_size(
        device
            .backing
            .as_ref()
            .and_then(|backing| backing.size.as_deref())
            .filter(|size| !size.is_empty())
            .unwrap_or("-"),
    );

    let mut cells: Vec<Cell> = Vec::with_capacity(layout.sections.len());
    for section in &layout.sections {
        let w = section.width;
        let cell = match section.column {
            MainColumn::Name => {
                let name = device.display_name().to_string();
                if let Some(glyph) = volume_glyph(device) {
                    let glyph_w = UnicodeWidthStr::width(glyph);
                    let name_w = w.saturating_sub(glyph_w + 1);
                    let name_trunc = truncate_end(&name, name_w);
                    let glyph_style = glyph_color(app, glyph);
                    Cell::from(Line::from(vec![
                        Span::styled(glyph.to_string(), glyph_style),
                        Span::raw(" "),
                        Span::raw(name_trunc),
                    ]))
                } else {
                    Cell::from(truncate_end(&name, w))
                }
            }
            MainColumn::Ctab => Cell::from(truncate_end(device.ctab_label(), w)).style(ctab_style),
            MainColumn::State => {
                if layout.merged_state {
                    let merged = merged_glyph(device.open, warning);
                    // color by state, but if warning is present we still show state color; glyph carries meaning
                    // Use state style; warn glyph is part of text but we can color whole cell by state unless error/warn?
                    // Spec says "●⚠" / "●✖" - keep state color for state glyph meaning; simpler to use state style
                    // but better: if warn/error present use warn style? No, would lose state color.
                    // Use state style as base.
                    // Render as spans: state glyph in state color, warn glyph in warn color
                    let state_only = state_g.to_string();
                    let merged_full = merged.clone();
                    if merged_full == state_only {
                        Cell::from(truncate_end(&merged_full, w)).style(state_style)
                    } else {
                        let warn_part = &merged_full[state_only.len()..];
                        Cell::from(Line::from(vec![
                            Span::styled(state_only, state_style),
                            Span::styled(warn_part.to_string(), warn_style),
                        ]))
                    }
                } else {
                    let text = format!("{} {}", state_g, device.open.short_label());
                    Cell::from(truncate_end(&text, w)).style(state_style)
                }
            }
            MainColumn::Warn => Cell::from(truncate_end(&warn_g, w)).style(warn_style),
            MainColumn::Size => {
                Cell::from(Line::from(truncate_end(&size, w)).alignment(Alignment::Right))
            }
            MainColumn::Device => Cell::from(truncate_middle(
                device.device_path.as_deref().unwrap_or("-"),
                w,
            )),
            MainColumn::Label => Cell::from(truncate_end(&device.label_text(), w)),
            MainColumn::Uuid => Cell::from(uuid_display_with_peers(
                device.uid.as_deref(),
                w,
                uuid_peers,
            ))
            .style(colored(app, Color::DarkGray)),
        };
        cells.push(cell);
    }

    Row::new(cells)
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

fn header_row(app: &App, layout: &MainLayout, _widths: &[usize]) -> Vec<Cell<'static>> {
    let mut cells = Vec::with_capacity(layout.sections.len());
    for section in &layout.sections {
        let (label, sort_col) = match section.column {
            MainColumn::Name => ("Name", SortColumn::Mapping),
            MainColumn::Ctab => ("Ctab", SortColumn::Crypttab),
            MainColumn::State => {
                if layout.merged_state {
                    ("St", SortColumn::Status)
                } else {
                    ("State", SortColumn::Status)
                }
            }
            MainColumn::Warn => ("Warn", SortColumn::Warn),
            MainColumn::Size => ("Size", SortColumn::Size),
            MainColumn::Device => ("Device", SortColumn::Device),
            MainColumn::Label => ("Label", SortColumn::Label),
            MainColumn::Uuid => ("UUID", SortColumn::Uid),
        };
        let active = app.sort == sort_col;
        let mut text = label.to_string();
        if active {
            text.push(if app.sort_desc { '↓' } else { '↑' });
        }
        let style = if active {
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            colored(app, Color::DarkGray)
        };
        // Size is right-aligned in body; keep header aligned naturally (left) for simplicity
        // but spec doesn't demand right-aligned header.
        let mut cell = Cell::from(truncate_end(&text, section.width)).style(style);
        if section.column == MainColumn::Size {
            cell = Cell::from(
                Line::from(truncate_end(&text, section.width)).alignment(Alignment::Right),
            )
            .style(style);
        }
        cells.push(cell);
    }
    cells
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let width = area.width as usize;
    let selected = app.selected_device();

    let mut chips = footer_chips(selected);
    // destructive chips already last by footer_chips construction; stable-sort destructive last
    let (non_dest, dest): (Vec<Chip>, Vec<Chip>) = chips.into_iter().partition(|c| !c.destructive);
    chips = non_dest;
    chips.extend(dest);

    let line1 = build_footer_line1(app, selected, &chips, width);
    let line2 = build_footer_line2(app, width);

    let footer = Paragraph::new(vec![line1, line2]).block(Block::default().borders(Borders::TOP));
    frame.render_widget(footer, area);
}

fn footer_chips(device: Option<&Device>) -> Vec<Chip> {
    let Some(device) = device else {
        return vec![
            Chip {
                key: crossterm::event::KeyCode::Char('a'),
                label: "add file",
                destructive: false,
            },
            Chip {
                key: crossterm::event::KeyCode::Char(','),
                label: "settings",
                destructive: false,
            },
        ];
    };

    let mut chips: Vec<Chip> = Vec::new();
    // 1. Enter inspect
    chips.push(Chip {
        key: crossterm::event::KeyCode::Enter,
        label: "inspect",
        destructive: false,
    });

    // 2. the state action
    let action_items = action_items_for(device);
    let state_action = match device.open {
        OpenState::Opened => Some(ActionItem::Lock),
        _ => {
            // prefer Unlock (direct) else UnlockDialog
            if action_items.contains(&ActionItem::Unlock) {
                Some(ActionItem::Unlock)
            } else if action_items.contains(&ActionItem::UnlockDialog) {
                Some(ActionItem::UnlockDialog)
            } else {
                None
            }
        }
    };

    let mut used: Vec<ActionItem> = Vec::new();
    if let Some(item) = state_action {
        let ra = volume_row_action(item);
        chips.push(Chip {
            key: ra.key,
            label: ra.label,
            destructive: ra.destructive,
        });
        used.push(item);
        // if we picked Unlock, also mark UnlockDialog as used? no, only the one we picked
        // but spec says "state action is removed from the remaining list before appending"
    }

    // 3. f format, a add file
    chips.push(Chip {
        key: crossterm::event::KeyCode::Char('f'),
        label: "format",
        destructive: false,
    });
    chips.push(Chip {
        key: crossterm::event::KeyCode::Char('a'),
        label: "add file",
        destructive: false,
    });

    // 4. remaining action_items_for(device), mapped through volume_row_action; stable-sort destructive ones last
    for item in action_items {
        if used.contains(&item) {
            continue;
        }
        // skip unlock variants if we already added one as state action
        if matches!(item, ActionItem::Unlock | ActionItem::UnlockDialog) && state_action.is_some() {
            continue;
        }
        // Skip Lock if it was state action
        if item == ActionItem::Lock && state_action == Some(ActionItem::Lock) {
            continue;
        }
        let ra = volume_row_action(item);
        // avoid duplicates by label/key
        if chips.iter().any(|c| c.key == ra.key && c.label == ra.label) {
            continue;
        }
        chips.push(Chip {
            key: ra.key,
            label: ra.label,
            destructive: ra.destructive,
        });
    }

    chips
}

fn build_footer_line1(
    app: &App,
    device: Option<&Device>,
    chips: &[Chip],
    width: usize,
) -> Line<'static> {
    let Some(device) = device else {
        let spans = vec![
            Span::raw(" "),
            Span::styled("(no device)", Style::default().add_modifier(Modifier::BOLD)),
        ];
        let mut lines = vec![Line::from(spans)];
        append_chips(app, &mut lines, chips, width);
        return lines.remove(0);
    };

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

    let format_badge = {
        let format = device.volume_format();
        (format != crate::model::VolumeFormat::Unknown).then(|| format.label().to_string())
    };
    let key_count = match &device.header {
        crate::model::HeaderProbe::Valid(h) => {
            let n = h.enabled_slots().len();
            if n > 0 {
                Some(format!("{n} key{}", if n == 1 { "" } else { "s" }))
            } else {
                None
            }
        }
        _ => None,
    };

    let (mount_text, mount_style) = match device.mounts.as_slice() {
        [] => (
            Some("○ not mounted".to_string()),
            colored(app, Color::DarkGray),
        ),
        [only] => (
            Some(format!("● {}", only.target)),
            colored(app, Color::Green),
        ),
        [first, rest @ ..] => (
            Some(format!("● {} (+{})", first.target, rest.len())),
            colored(app, Color::Green),
        ),
    };

    // Build with drop order
    let mut show_key_count = key_count.is_some();
    let mut show_badge = format_badge.is_some();
    let mut chips_mode: u8 = 2; // 2=full,1=keys-only,0=none
    let mut show_mount = mount_text.is_some();
    let mut mount_trunc: Option<usize> = None; // Some(n) => truncate to n cells
    let mut identity_limit: usize;

    // We try to fit by dropping in order.
    // Helper to compute width
    let compute = |id_lim: usize,
                   show_kc: bool,
                   show_b: bool,
                   cmode: u8,
                   show_m: bool,
                   m_trunc: Option<usize>|
     -> usize {
        let mut w = 1usize; // leading space
        let id = truncate_end(&identity, id_lim);
        w += UnicodeWidthStr::width(id.as_str());
        if show_b {
            if let Some(b) = &format_badge {
                w += 2 + UnicodeWidthStr::width(b.as_str());
            }
        }
        if show_kc {
            if let Some(kc) = &key_count {
                w += 2 + UnicodeWidthStr::width(kc.as_str());
            }
        }
        if show_m {
            if let Some(mt) = &mount_text {
                let mt2 = if let Some(n) = m_trunc {
                    truncate_end(mt, n)
                } else {
                    mt.clone()
                };
                w += 2 + UnicodeWidthStr::width(mt2.as_str());
            }
        }
        if cmode == 2 {
            let cw = chips_width(chips, false);
            if cw > 0 {
                w += 2 + cw;
            }
        } else if cmode == 1 {
            let cw = chips_width(chips, true);
            if cw > 0 {
                w += 2 + cw;
            }
        }
        w
    };

    // initial identity limit is full
    identity_limit = UnicodeWidthStr::width(identity.as_str());

    // Iteratively drop
    loop {
        if compute(
            identity_limit,
            show_key_count,
            show_badge,
            chips_mode,
            show_mount,
            mount_trunc,
        ) <= width
        {
            break;
        }
        if show_key_count {
            show_key_count = false;
            continue;
        }
        if show_badge {
            show_badge = false;
            continue;
        }
        if chips_mode == 2 {
            chips_mode = 1;
            continue;
        }
        if chips_mode == 1 {
            chips_mode = 0;
            continue;
        }
        if show_mount && mount_trunc.is_none() {
            mount_trunc = Some(8);
            continue;
        }
        if show_mount {
            show_mount = false;
            continue;
        }
        if identity_limit > 4 {
            // shrink identity to fit
            identity_limit = identity_limit.saturating_sub(1);
            if identity_limit < 4 {
                identity_limit = 4;
            }
            continue;
        }
        break;
    }
    if identity_limit < 4 {
        identity_limit = 4;
    }

    // Render
    let mut spans: Vec<Span<'static>> = Vec::new();
    spans.push(Span::raw(" "));
    let id_text = truncate_end(&identity, identity_limit);
    spans.push(Span::styled(
        id_text,
        Style::default().add_modifier(Modifier::BOLD),
    ));
    if show_badge {
        if let Some(b) = &format_badge {
            spans.push(Span::raw("  "));
            spans.push(Span::styled(b.clone(), colored(app, Color::Cyan)));
        }
    }
    if show_key_count {
        if let Some(kc) = &key_count {
            spans.push(Span::raw("  "));
            spans.push(Span::styled(kc.clone(), colored(app, Color::DarkGray)));
        }
    }
    if show_mount {
        if let Some(mt) = &mount_text {
            let mt2 = if let Some(n) = mount_trunc {
                truncate_end(mt, n)
            } else {
                mt.clone()
            };
            spans.push(Span::raw("  "));
            spans.push(Span::styled(mt2, mount_style));
        }
    }

    // Chips right-aligned on the line
    let mut line = Line::from(spans);
    if chips_mode == 2 {
        // use append_chips which handles padding; but we already have left content
        let mut lines = vec![line];
        let fitted = append_chips(app, &mut lines, chips, width);
        let _ = fitted;
        line = lines.remove(0);
    } else if chips_mode == 1 {
        let mut lines = vec![line];
        // force keys-only by trying append_chips: it will do full or keys-only; we want keys-only
        // append_chips tries full then keys-only, which is fine if full didn't fit (we checked)
        append_chips(app, &mut lines, chips, width);
        line = lines.remove(0);
    }

    // If we computed that chips don't fit (mode 0) we just don't append.
    // Ensure no overflow: truncate spans by rebuilding if needed (rare)
    line
}

fn build_footer_line2(app: &App, width: usize) -> Line<'static> {
    let segments = [
        " ↑↓ move",
        " / filter",
        " S sort",
        " R reverse",
        " r refresh",
        " h help",
        " q quit",
    ];
    let mut out: Vec<Span<'static>> = Vec::new();
    let mut used = 0usize;
    for seg in segments.iter() {
        let add = if out.is_empty() {
            (*seg).to_string()
        } else {
            format!(" ·{}", &seg[1..]) // seg starts with space
        };
        let add_w = UnicodeWidthStr::width(add.as_str());
        if used + add_w > width {
            break;
        }
        let spans = hint_spans(app, &add);
        out.extend(spans);
        used += add_w;
    }
    if out.is_empty() {
        // fallback minimal
        let s = truncate_end(" ↑↓ / S r h q", width);
        return Line::from(s);
    }
    Line::from(out)
}

//! Dialog-style screens: actions, forms, confirmations, crypttab editor,
//! format wizard and messages.

use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

use crate::actions;
use crate::app::{App, ConfirmAction, HelpView, Screen, SortColumn, Tab};
use crate::picker::Browse;
use crate::render::table::{sanitize_controls, sanitize_text_block};
use crate::render::{centered_area, colored};

pub fn render(frame: &mut Frame, app: &App, screen: &Screen) {
    match screen {
        Screen::Actions { selected } => render_actions(frame, app, *selected),
        Screen::Form(form) => render_form(frame, app, form),
        Screen::Confirm {
            title,
            text,
            typed,
            action,
        } => render_confirm(frame, app, title, text, typed, action),
        Screen::Crypttab {
            doc,
            selected,
            dirty,
        } => render_crypttab(frame, app, doc, *selected, *dirty),
        Screen::Format(state) => render_format(frame, app, state),
        Screen::Message { title, text, .. } => render_message(frame, app, title, text),
        Screen::Help { scroll, view } => render_help(frame, app, *scroll, *view),
        _ => {}
    }
}

fn popup_block(title: &str) -> Block<'static> {
    Block::default()
        .title(format!(" {} ", sanitize_controls(title)))
        .borders(Borders::ALL)
}

fn render_actions(frame: &mut Frame, app: &App, selected: usize) {
    let items = app.action_items();
    let area = centered_area(frame.area(), 56, 60);
    frame.render_widget(Clear, area);
    let block = popup_block("Actions");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    let entries: Vec<ListItem> = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let style = if item.is_destructive() {
                colored(app, Color::Red)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {}. ", index + 1), colored(app, Color::DarkGray)),
                Span::styled(item.label(), style),
            ]))
        })
        .collect();
    let list = List::new(entries)
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶");
    let mut state = ratatui::widgets::ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(list, chunks[0], &mut state);
    frame.render_widget(
        Paragraph::new(" Enter select · Esc back · 1-9 jump").style(colored(app, Color::DarkGray)),
        chunks[1],
    );
}

fn render_form(frame: &mut Frame, app: &App, form: &crate::app::Form) {
    if let Some(picker) = &form.picker {
        render_picker(frame, app, picker);
        return;
    }
    let note_lines = form
        .note
        .as_deref()
        .map(|note| note.lines().count() as u16 + 1)
        .unwrap_or(0);
    let height = (form.fields.len() as u16 * 3 + note_lines + 8).min(frame.area().height);
    let area = centered_area(
        frame.area(),
        64,
        (height * 100 / frame.area().height.max(1)).max(30),
    );
    frame.render_widget(Clear, area);
    let mut lines = Vec::new();
    if let Some(note) = &form.note {
        let note = sanitize_text_block(note);
        for line in note.lines() {
            lines.push(Line::from(Span::styled(
                format!(" {line}"),
                colored(app, Color::Yellow),
            )));
        }
        lines.push(Line::from(""));
    }
    let label_width = form
        .fields
        .iter()
        .map(|field| field.label.chars().count())
        .max()
        .unwrap_or(0);
    for (index, field) in form.fields.iter().enumerate() {
        lines.extend(render_form_field(app, form, index, field, label_width));
    }
    if let Some(error) = &form.error {
        lines.push(Line::from(Span::styled(
            format!("✖ {error}"),
            colored(app, Color::Red),
        )));
    }
    let can_browse = form
        .fields
        .get(form.focus)
        .is_some_and(|field| field.browse != Browse::None);
    let hint = if form.fields.len() > 1 {
        if can_browse {
            " Tab/↑↓ field · Enter submit · F2 browse · Esc cancel"
        } else {
            " Tab/↑↓ field · Enter submit · Esc cancel"
        }
    } else if can_browse {
        " Enter submit · F2 browse · Esc cancel"
    } else {
        " Enter submit · Esc cancel"
    };
    lines.push(Line::from(Span::styled(
        hint,
        colored(app, Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(popup_block(&form.title))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_form_field(
    app: &App,
    form: &crate::app::Form,
    index: usize,
    field: &crate::app::FormField,
    label_width: usize,
) -> Vec<Line<'static>> {
    let focused = index == form.focus;
    let marker = if focused { "▶ " } else { "  " };
    let (value, placeholder) = render_form_value(field, focused, form.cursor);
    let value_span = if placeholder {
        Span::styled(sanitize_controls(&value), colored(app, Color::DarkGray))
    } else {
        Span::raw(sanitize_controls(&value))
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!("{marker}{:<label_width$} ", sanitize_controls(&field.label)),
            if focused {
                colored(app, Color::Cyan)
            } else {
                colored(app, Color::DarkGray)
            },
        ),
        value_span,
    ])];
    lines.extend(render_form_hint(app, form, &field.label));
    lines.push(Line::from(""));
    lines
}

/// Render a field value; the flag marks a placeholder shown for an empty,
/// unfocused field.
fn render_form_value(
    field: &crate::app::FormField,
    focused: bool,
    cursor: usize,
) -> (String, bool) {
    if field.is_choice() {
        let value = if focused {
            format!("◀ {} ▶  (space/←→ to change)", field.value)
        } else {
            format!("  {}  ", field.value)
        };
        return (value, false);
    }
    if !focused && !field.secret && field.value.is_empty() {
        if let Some(placeholder) = &field.placeholder {
            return (placeholder.clone(), true);
        }
    }
    let mut chars: Vec<char> = if field.secret {
        "•".repeat(field.value.chars().count()).chars().collect()
    } else {
        field.value.chars().collect()
    };
    if focused {
        let cursor = cursor.min(chars.len());
        chars.insert(cursor, '█');
    }
    (chars.into_iter().collect(), false)
}

fn render_form_hint(app: &App, form: &crate::app::Form, field_label: &str) -> Vec<Line<'static>> {
    let Some(hint) = rendered_field_hint(form, field_label) else {
        return Vec::new();
    };
    sanitize_text_block(&hint)
        .lines()
        .map(|line| {
            Line::from(Span::styled(
                format!("   {line}"),
                colored(app, Color::Yellow),
            ))
        })
        .collect()
}

fn rendered_field_hint(form: &crate::app::Form, field_label: &str) -> Option<String> {
    match (&form.purpose, field_label) {
        (crate::app::FormPurpose::CrypttabEntry { .. }, "key file") => {
            Some("Key file '-' means *no* key file.".into())
        }
        (crate::app::FormPurpose::CrypttabEntry { .. }, "existing source") => {
            Some("Required to authorize adding the new key slot.".into())
        }
        (crate::app::FormPurpose::CrypttabEntry { .. }, "create keyfile") => Some(
            "Create an additional key slot with a random keyfile in /etc/volume-keys for use in crypttab"
                .into(),
        ),
        (crate::app::FormPurpose::CrypttabEntry { .. }, "options") => {
            Some(crate::app::CRYPTTAB_COMMON_OPTIONS_NOTE.into())
        }
        (crate::app::FormPurpose::EditLabel { .. }, "label") => Some(
            "An empty field clears the label. Changing a label can break crypttab/fstab \
             LABEL= references, initramfs and /dev/disk/by-label symlinks."
                .into(),
        ),
        (crate::app::FormPurpose::FormatLabels { .. }, "label") => Some(
            "The label is optional and limited to 48 bytes. \
             An empty field leaves the header label unset."
                .into(),
        ),
        _ => None,
    }
}

fn render_picker(frame: &mut Frame, app: &App, picker: &crate::picker::Picker) {
    let area = centered_area(frame.area(), 80, 80);
    frame.render_widget(Clear, area);
    let title = match picker.mode {
        Browse::OpenFile => "Open file",
        Browse::SaveFile => "Save file",
        Browse::None => "Path",
    };
    let block = popup_block(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut constraints = vec![Constraint::Length(1), Constraint::Min(3)];
    if picker.mode == Browse::SaveFile {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(1)); // filter
    constraints.push(Constraint::Length(1)); // hints
    if picker.error.is_some() {
        constraints.push(Constraint::Length(1));
    }
    let chunks = Layout::vertical(constraints).split(inner);

    frame.render_widget(
        Paragraph::new(format!(
            " {}",
            sanitize_controls(&picker.cwd.display().to_string())
        ))
        .style(colored(app, Color::Cyan)),
        chunks[0],
    );

    let items: Vec<ListItem> = picker
        .entries
        .iter()
        .map(|entry| render_picker_entry(app, entry))
        .collect();
    let list = List::new(items)
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶");
    let mut state = ratatui::widgets::ListState::default().with_selected(Some(picker.selected));
    frame.render_stateful_widget(list, chunks[1], &mut state);

    let mut index = 2;
    if picker.mode == Browse::SaveFile {
        let mut chars: Vec<char> = picker.name.chars().collect();
        if picker.name_focus {
            chars.insert(picker.name_cursor.min(chars.len()), '█');
        }
        let style = if picker.name_focus {
            colored(app, Color::Yellow)
        } else {
            colored(app, Color::DarkGray)
        };
        frame.render_widget(
            Paragraph::new(format!(
                " file: {}",
                sanitize_controls(&chars.into_iter().collect::<String>())
            ))
            .style(style),
            chunks[index],
        );
        index += 1;
    }

    let filter = picker.filter_input.as_deref().unwrap_or(&picker.filter);
    let filter_line = if picker.filter_input.is_some() {
        format!(" /{filter}█")
    } else if filter.is_empty() {
        String::new()
    } else {
        format!(" /{filter}")
    };
    frame.render_widget(
        Paragraph::new(sanitize_controls(&filter_line)).style(colored(app, Color::Yellow)),
        chunks[index],
    );
    index += 1;

    let hint = render_picker_hint(picker);
    frame.render_widget(
        Paragraph::new(hint).style(colored(app, Color::DarkGray)),
        chunks[index],
    );
    index += 1;
    if let Some(error) = &picker.error {
        frame.render_widget(
            Paragraph::new(sanitize_controls(error)).style(colored(app, Color::Red)),
            chunks[index],
        );
    }
}

fn render_picker_entry(app: &App, entry: &crate::picker::PickerEntry) -> ListItem<'static> {
    let style = if entry.name == ".." {
        colored(app, Color::DarkGray)
    } else if entry.is_dir {
        colored(app, Color::Cyan)
    } else {
        Style::default()
    };
    let suffix = if entry.is_dir && entry.name != ".." {
        "/"
    } else {
        ""
    };
    ListItem::new(Line::from(vec![
        Span::styled(format!(" {}", sanitize_controls(&entry.name)), style),
        Span::styled(suffix, colored(app, Color::DarkGray)),
    ]))
}

fn render_picker_hint(picker: &crate::picker::Picker) -> &'static str {
    if picker.filter_input.is_some() {
        " Enter apply · Esc cancel"
    } else if picker.name_focus {
        " Enter save · Esc back to list"
    } else if picker.mode == Browse::SaveFile {
        " ↑↓ move · Enter open · Tab name · s save · . hidden · / filter · Esc cancel"
    } else {
        " ↑↓ move · Enter select · ⌫ parent · . hidden · / filter · Esc cancel"
    }
}

fn render_confirm(
    frame: &mut Frame,
    app: &App,
    title: &str,
    text: &str,
    typed: &str,
    action: &ConfirmAction,
) {
    let area = centered_area(frame.area(), 70, 40);
    frame.render_widget(Clear, area);
    let destructive = action.is_destructive();
    let requires_token = action.requires_token();
    let title_style = if destructive {
        colored(app, Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    let border_style = if destructive {
        colored(app, Color::Red)
    } else {
        Style::default()
    };
    let mut lines: Vec<Line> = sanitize_text_block(text)
        .lines()
        .map(|line| Line::from(line.to_string()))
        .collect();
    if lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(""));
    if requires_token {
        lines.push(Line::from(vec![
            Span::styled(
                "confirm: ",
                if destructive {
                    colored(app, Color::Red)
                } else {
                    colored(app, Color::Yellow)
                },
            ),
            Span::raw(sanitize_controls(typed)),
            Span::styled("█", colored(app, Color::DarkGray)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        if requires_token {
            " Enter confirm · Esc cancel"
        } else {
            " Enter to confirm · Esc cancel"
        },
        colored(app, Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .title(Line::from(Span::styled(
                        format!(" {} ", sanitize_controls(title)),
                        title_style,
                    )))
                    .borders(Borders::ALL)
                    .border_style(border_style),
            )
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
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(area);
    crate::render::render_tab_header(frame, app, chunks[0], Tab::Crypttab);
    let rows: Vec<Row> = doc
        .entries()
        .iter()
        .map(|entry| {
            let keyfile_style = if crate::model::is_disabled_keyfile(&entry.keyfile) {
                colored(app, Color::DarkGray)
            } else if app.ctx.fs.path_exists(&entry.keyfile) {
                colored(app, Color::Green)
            } else {
                colored(app, Color::Red)
            };
            Row::new(vec![
                Cell::from(sanitize_controls(&entry.name)),
                Cell::from(sanitize_controls(&entry.device)),
                Cell::from(sanitize_controls(&entry.keyfile)).style(keyfile_style),
                Cell::from(sanitize_controls(&entry.options.join(","))),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Percentage(38),
            Constraint::Percentage(22),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(["Name", "Device", "Key file", "Options"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::TOP)
            .title(" crypttab editor "),
    )
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
    .highlight_symbol("▶ ");
    let mut state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, chunks[1], &mut state);
    // Style the hint text itself, not the paragraph: a paragraph-wide
    // style would also dim the footer's top border, unlike Volumes.
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(
                " Tab switch tab · c create · e/Enter edit · d delete · s save (auto-backup) · Esc volumes{}",
                if dirty { "  [modified]" } else { "" }
            ),
            colored(app, Color::DarkGray),
        )))
        .block(Block::default().borders(Borders::TOP)),
        chunks[2],
    );
}

fn render_format(frame: &mut Frame, app: &App, state: &crate::app::FormatState) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(area);
    crate::render::render_tab_header(frame, app, chunks[0], Tab::Format);
    let mut lines = vec![
        Line::from(format!(
            " version: {}   cipher: {}   key size: {}",
            state.version.label(),
            sanitize_controls(&state.options.cipher),
            state.options.key_size
        )),
        Line::from(format!(" pbkdf: {:?}", state.options.pbkdf)),
        Line::from(format!(
            " device: {}",
            sanitize_controls(&state.options.device)
        )),
        Line::from(format!(
            " label: {}   subsystem: {}",
            sanitize_controls(state.options.label.as_deref().unwrap_or("(none)")),
            sanitize_controls(state.options.subsystem.as_deref().unwrap_or("(none)"))
        )),
        Line::from(""),
        Line::from(Span::styled(" partitions:", colored(app, Color::DarkGray))),
    ];
    let total = state.partitions.len();
    let window = 12usize.min(total);
    let start = if total <= window {
        0
    } else {
        let half = window / 2;
        let max_start = total - window;
        state.selected.saturating_sub(half).min(max_start)
    };
    if start > 0 {
        lines.push(Line::from(Span::styled(
            format!("  … {} more above", start),
            colored(app, Color::DarkGray),
        )));
    }
    for (offset, partition) in state.partitions.iter().skip(start).take(window).enumerate() {
        let index = start + offset;
        lines.push(Line::from(format!(
            "  {} {}",
            if index == state.selected { "▶" } else { " " },
            sanitize_controls(partition)
        )));
    }
    let below = total.saturating_sub(start + window);
    if below > 0 {
        lines.push(Line::from(Span::styled(
            format!("  … {below} more below"),
            colored(app, Color::DarkGray),
        )));
    }
    if let Some(rec) = &state.recommendation {
        let text = match rec {
            crate::benchmark::Recommendation::Argon2id { explanation, .. }
            | crate::benchmark::Recommendation::Pbkdf2 { explanation, .. } => explanation,
        };
        lines.push(Line::from(Span::styled(
            format!(" recommendation: {}", sanitize_controls(text)),
            colored(app, Color::Green),
        )));
    }
    if let Some(warning) = &state.warning {
        lines.push(Line::from(Span::styled(
            format!(" ⚠ warning: {}", sanitize_controls(warning)),
            colored(app, Color::Yellow),
        )));
    }
    if let Some(error) = &state.error {
        lines.push(Line::from(Span::styled(
            format!(" ✖ error: {}", sanitize_controls(error)),
            colored(app, Color::Red),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " ↑↓ partition · v version · b benchmark · K keyfile · L label · m memory · t time · i iterations · Enter confirm · Esc volumes · Tab switch tab",
        colored(app, Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Format wizard "),
            )
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(format!(
            " plan: {}",
            sanitize_controls(&actions::format_plan(&state.options).shell_line())
        ))
        .block(Block::default().borders(Borders::TOP))
        .wrap(Wrap { trim: true }),
        chunks[2],
    );
}

fn render_message(frame: &mut Frame, app: &App, title: &str, text: &str) {
    let area = centered_area(frame.area(), 70, 45);
    frame.render_widget(Clear, area);
    let lower = title.to_lowercase();
    let (icon, color) =
        if lower.contains("fail") || lower.contains("error") || lower.contains("permission") {
            ("✖ ", Color::Red)
        } else if lower.contains("warn") || lower.starts_with("not ") || lower.contains("cancelled")
        {
            ("⚠ ", Color::Yellow)
        } else if lower.contains("ok") || lower.contains("restored") {
            ("✔ ", Color::Green)
        } else {
            ("", Color::Gray)
        };

    let block = Block::default()
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled(icon, colored(app, color)),
            Span::styled(sanitize_controls(title), colored(app, color)),
            Span::raw(" "),
        ]))
        .borders(Borders::ALL)
        .border_style(colored(app, color));

    let mut lines: Vec<Line> = sanitize_text_block(text)
        .lines()
        .map(|line| {
            if line.starts_with("$ ") {
                Line::from(Span::styled(
                    line.to_string(),
                    colored(app, Color::DarkGray),
                ))
            } else if icon == "✖ " {
                Line::from(Span::styled(line.to_string(), colored(app, Color::Red)))
            } else if icon == "⚠ " {
                Line::from(Span::styled(line.to_string(), colored(app, Color::Yellow)))
            } else {
                Line::from(line.to_string())
            }
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " press any key to continue",
        colored(app, Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// Command list for one view: only keys that work on that screen.
fn help_sections(
    view: HelpView,
) -> &'static [(&'static str, &'static [(&'static str, &'static str)])] {
    match view {
        HelpView::Volumes => &[
            (
                "Navigation",
                &[
                    ("↑↓ / j k", "move"),
                    ("Home / End", "first / last"),
                    ("Enter", "actions"),
                    ("Tab / ⇧Tab", "switch tab"),
                    ("1 / 2 / 3", "volumes / crypttab / format tab"),
                    ("/", "filter"),
                    ("S / R", "sort / reverse"),
                    ("r / F5", "refresh"),
                    (",", "settings"),
                    ("h / F1 / ?", "this help"),
                    ("q", "quit"),
                ],
            ),
            (
                "Volume actions",
                &[
                    ("i", "inspect"),
                    ("o / u", "unlock"),
                    ("O / U", "unlock with options"),
                    ("l", "lock"),
                    ("K", "manage keys"),
                    ("p", "change passphrase"),
                    ("b", "backup header"),
                    ("L / F2", "edit label"),
                ],
            ),
        ],
        HelpView::Crypttab => &[
            (
                "Navigation",
                &[
                    ("↑↓ / j k", "move"),
                    ("Tab / ⇧Tab", "switch tab"),
                    ("1 / 2 / 3", "volumes / crypttab / format tab"),
                    ("Esc / q", "volumes tab (dirty asks first)"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Crypttab editor",
                &[
                    ("c", "create entry"),
                    ("e / Enter", "edit"),
                    ("d / Del", "delete"),
                    ("s", "save with backup"),
                ],
            ),
        ],
        HelpView::Format => &[
            (
                "Navigation",
                &[
                    ("↑↓ / j k", "select partition"),
                    ("Tab / ⇧Tab", "switch tab"),
                    ("1 / 2 / 3", "volumes / crypttab / format tab"),
                    ("Esc / q", "volumes tab"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Format",
                &[
                    ("v", "toggle LUKS1 / LUKS2"),
                    ("K", "create keyfile"),
                    ("L", "label (LUKS2)"),
                    ("m", "memory (argon2id)"),
                    ("t", "time cost"),
                    ("i", "iterations (PBKDF2)"),
                    ("b", "benchmark"),
                    ("Enter", "confirm format (destructive)"),
                ],
            ),
        ],
        HelpView::Inspect => &[
            (
                "Navigation",
                &[
                    ("Esc / q / ⌫", "back"),
                    ("↑↓ / j k", "scroll"),
                    ("PgUp / PgDn", "scroll page"),
                    ("Tab / ⇧Tab", "cycle fstab entry"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Volume actions",
                &[
                    ("m", "mount"),
                    ("o / u", "unlock"),
                    ("O / U", "unlock with options"),
                    ("l", "lock"),
                ],
            ),
        ],
        HelpView::Keys => &[
            (
                "Navigation",
                &[
                    ("Esc / q / ⌫", "back"),
                    ("↑↓ / j k", "select slot"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Key slots",
                &[
                    ("c", "create key slot"),
                    ("e / Enter", "edit keyslot"),
                    ("t", "test key slot"),
                    ("r / Del", "remove key (destructive)"),
                    ("b", "backup header"),
                    ("w", "wipe all keys (destructive)"),
                ],
            ),
        ],
        HelpView::Settings => &[
            (
                "Navigation",
                &[
                    ("Esc / q", "back"),
                    ("↑↓ / j k", "select"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Settings",
                &[
                    ("← / →", "change value"),
                    ("+ / -", "change value"),
                    ("Enter", "edit / toggle"),
                    ("p", "crypttab path"),
                    ("c", "color"),
                    ("d", "human sizes"),
                    ("w", "workers"),
                ],
            ),
        ],
        HelpView::Actions => &[(
            "Navigation",
            &[
                ("↑↓ / j k", "move"),
                ("Enter", "select"),
                ("1-9", "jump to item (runs it)"),
                ("Esc / q / ⌫", "back"),
                ("h / F1 / ?", "this help"),
            ],
        )],
    }
}

fn render_help(frame: &mut Frame, app: &App, scroll: u16, view: HelpView) {
    let area = centered_area(frame.area(), 64, 90);
    frame.render_widget(Clear, area);
    let title = format!("Commands — {}", view.title());
    let block = popup_block(&title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    let mut lines = Vec::new();
    for &(title, entries) in help_sections(view) {
        lines.push(Line::from(Span::styled(
            format!(" {title}"),
            colored(app, Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        for &(key, desc) in entries {
            let destructive = desc.contains("(destructive)");
            let key_style = if destructive {
                colored(app, Color::Red)
            } else {
                colored(app, Color::Yellow)
            };
            let desc_style = if destructive {
                colored(app, Color::Red)
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("   {:<12}", key), key_style),
                Span::styled(desc.to_string(), desc_style),
            ]));
        }
        lines.push(Line::from(""));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(" Esc close · j/k scroll").style(colored(app, Color::DarkGray)),
        chunks[1],
    );
}

/// Exposed for tests: the main-table column labels in order.
pub fn main_columns() -> [&'static str; 8] {
    crate::render::table::MAIN_COLUMNS
}

/// Exposed for tests: sort label.
pub fn sort_label(column: SortColumn) -> &'static str {
    column.label()
}

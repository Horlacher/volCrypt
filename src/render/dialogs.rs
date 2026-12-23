//! Dialog-style screens: actions, forms, confirmations, crypttab editor,
//! format wizard and messages.

use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

use crate::app::{App, ConfirmAction, HelpView, Screen, SortColumn, Tab};
use crate::picker::Browse;
use crate::render::table::{sanitize_controls, sanitize_text_block};
use crate::render::{centered_area, colored, hint_line};

pub fn render(frame: &mut Frame, app: &App, screen: &Screen) {
    match screen {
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
    let mut note_lines = Vec::new();
    if let Some(note) = &form.note {
        let note = sanitize_text_block(note);
        for line in note.lines() {
            note_lines.push(Line::from(Span::styled(
                format!(" {line}"),
                colored(app, Color::Yellow),
            )));
        }
        note_lines.push(Line::from(""));
    }
    let mut warning_lines: Vec<Line<'static>> = Vec::new();
    for warning in &form.warnings {
        for line in sanitize_text_block(warning).lines() {
            warning_lines.push(Line::from(Span::styled(
                format!(" ! {line}"),
                colored(app, Color::Yellow),
            )));
        }
    }
    let label_width = form
        .fields
        .iter()
        .map(|field| field.label.chars().count())
        .max()
        .unwrap_or(0);
    let mut field_lines: Vec<Vec<Line<'static>>> = Vec::new();
    for (index, field) in form.fields.iter().enumerate() {
        field_lines.push(render_form_field(app, form, index, field, label_width));
    }
    let mut error_lines = Vec::new();
    if let Some(error) = &form.error {
        error_lines.push(Line::from(Span::styled(
            format!("✖ {error}"),
            colored(app, Color::Red),
        )));
    }
    let status_lines: Vec<Line<'static>> = crate::app::convert_key_status_lines(form)
        .into_iter()
        .flat_map(|(current, target)| [current, target])
        .map(|line| Line::from(Span::styled(line, colored(app, Color::DarkGray))))
        .collect();
    let can_browse = form
        .fields
        .get(form.focus)
        .is_some_and(|field| field.browse != Browse::None);
    let hint = if form.fields.len() > 1 {
        if can_browse {
            " ⇥/↑↓ field · ⏎ submit · F2 browse · Esc cancel"
        } else {
            " ⇥/↑↓ field · ⏎ submit · Esc cancel"
        }
    } else if can_browse {
        " ⏎ submit · F2 browse · Esc cancel"
    } else {
        " ⏎ submit · Esc cancel"
    };

    // Focus-driven window over the field lines. The note, status, error and
    // bottom hint stay pinned; only fields scroll.
    let inner_height = area.height.saturating_sub(2) as usize;
    let reserved =
        note_lines.len() + warning_lines.len() + status_lines.len() + error_lines.len() + 1;
    let visible = inner_height.saturating_sub(reserved).max(1);
    let total: usize = field_lines.iter().map(Vec::len).sum();
    let focus_start: usize = field_lines
        .iter()
        .take(form.focus.min(field_lines.len()))
        .map(Vec::len)
        .sum();
    let focus_end = focus_start + field_lines.get(form.focus).map_or(0, Vec::len);
    let mut scroll = 0usize;
    if total > visible {
        if focus_end > visible {
            scroll = focus_end - visible;
        }
        if focus_start < scroll {
            scroll = focus_start;
        }
        scroll = scroll.min(total - visible);
    }
    let mut lines = note_lines;
    lines.extend(warning_lines);
    lines.extend(status_lines);
    lines.extend(field_lines.into_iter().flatten().skip(scroll).take(visible));
    lines.extend(error_lines);
    lines.push(hint_line(app, hint));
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
    let mut spans = Vec::new();
    if field.group.is_some() {
        spans.push(Span::styled("│ ", colored(app, Color::DarkGray)));
    }
    spans.push(Span::styled(
        format!("{marker}{:<label_width$} ", sanitize_controls(&field.label)),
        if focused {
            colored(app, Color::Cyan)
        } else {
            colored(app, Color::DarkGray)
        },
    ));
    spans.push(value_span);
    let mut lines = vec![Line::from(spans)];
    let mut hint = render_form_hint(app, form, &field.label, focused);
    if field.group.is_some() {
        for line in &mut hint {
            line.spans
                .insert(0, Span::styled("│ ", colored(app, Color::DarkGray)));
        }
    }
    lines.extend(hint);
    let group_continues = field.group.is_some()
        && form
            .fields
            .get(index + 1)
            .is_some_and(|next| next.group == field.group);
    if group_continues {
        lines.push(Line::from(Span::styled("│", colored(app, Color::DarkGray))));
    } else {
        lines.push(Line::from(""));
    }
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
        let disabled = field.disabled_reason(&field.value).is_some();
        let value = if focused {
            if disabled {
                format!("◀ {} ▶  (unavailable)", field.value)
            } else {
                format!("◀ {} ▶  (space/←→ to change)", field.value)
            }
        } else if disabled {
            format!("  {}  (unavailable)", field.value)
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

fn render_form_hint(
    app: &App,
    form: &crate::app::Form,
    field_label: &str,
    focused: bool,
) -> Vec<Line<'static>> {
    let Some(hint) = rendered_field_hint(
        form,
        field_label,
        Some(app.settings.keyfile_dir.as_path()),
        focused,
    ) else {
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

fn disabled_choice_lines(field: &crate::app::FormField) -> Vec<String> {
    field
        .disabled_choices
        .iter()
        .filter(|(choice, _)| choice != &field.value)
        .map(|(choice, reason)| format!("{choice}: {reason}"))
        .collect()
}

fn rendered_field_hint(
    form: &crate::app::Form,
    field_label: &str,
    keyfile_dir: Option<&std::path::Path>,
    focused: bool,
) -> Option<String> {
    let base = match (&form.purpose, field_label) {
        (crate::app::FormPurpose::CrypttabEntry { .. }, "key file") => {
            Some("Key file '-' means *no* key file.".into())
        }
        (crate::app::FormPurpose::CrypttabEntry { .. }, "existing source") => {
            Some("Required to authorize adding the new key slot.".into())
        }
        (crate::app::FormPurpose::CrypttabEntry { .. }, "create keyfile") => Some(format!(
            "Create an additional key slot with a random keyfile in {} for use in crypttab",
            keyfile_dir
                .unwrap_or_else(|| std::path::Path::new(crate::app::VOLUME_KEYS_DIR))
                .display()
        )),
        (crate::app::FormPurpose::CrypttabEntry { .. }, "options") => {
            Some(crate::app::CRYPTTAB_COMMON_OPTIONS_NOTE.into())
        }
        (crate::app::FormPurpose::EditLabel { .. }, "label") => Some(
            "An empty field clears the label. Changing a label can break crypttab/fstab \
             LABEL= references, initramfs and /dev/disk/by-label symlinks."
                .into(),
        ),
        (crate::app::FormPurpose::FormatOptions { .. }, "label") => {
            Some("LUKS2 label (optional, max 48 bytes). Empty leaves it unset.".into())
        }
        (crate::app::FormPurpose::FormatOptions { .. }, "pbkdf")
            if form.value_by_label(crate::app::ADVANCED_OPTIONS_LABEL)
                == crate::app::ADVANCED_OPTIONS_YES =>
        {
            Some("Values entered here override the recommended defaults.".into())
        }
        (
            crate::app::FormPurpose::AddKey { .. }
            | crate::app::FormPurpose::ConvertKeyPbkdf { .. },
            "advanced options",
        ) if form.value_by_label(crate::app::ADVANCED_OPTIONS_LABEL)
            == crate::app::ADVANCED_OPTIONS_YES =>
        {
            Some("Collapsing drops the hidden values.".into())
        }
        _ => None,
    };
    let mut lines: Vec<String> = base.into_iter().collect();
    if let Some(field) = form.fields.iter().find(|field| field.label == field_label) {
        if field.is_choice() {
            if let Some(reason) = field.disabled_reason(&field.value) {
                lines.push(format!("{}: {reason}", field.value));
            }
            if focused {
                lines.extend(disabled_choice_lines(field));
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

pub(crate) fn render_picker(frame: &mut Frame, app: &App, picker: &crate::picker::Picker) {
    render_picker_with_title(frame, app, picker, None)
}

pub(crate) fn render_picker_with_title(
    frame: &mut Frame,
    app: &App,
    picker: &crate::picker::Picker,
    title_override: Option<&str>,
) {
    let area = centered_area(frame.area(), 80, 80);
    frame.render_widget(Clear, area);
    let title = match title_override {
        Some(title) => title.to_string(),
        None => match picker.mode {
            Browse::OpenFile => "Open file".to_string(),
            Browse::SaveFile => "Save file".to_string(),
            Browse::SelectDir => "Select directory".to_string(),
            Browse::ReadOnly => "Browse".to_string(),
            Browse::None => "Path".to_string(),
        },
    };
    let block = popup_block(&title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut constraints = vec![Constraint::Length(1), Constraint::Min(3)];
    if picker.mode == Browse::SaveFile || picker.creating_dir {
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
        .highlight_symbol("▶")
        .scroll_padding(super::scroll_padding(chunks[1].height as usize));
    let mut state = ratatui::widgets::ListState::default().with_selected(Some(picker.selected));
    frame.render_stateful_widget(list, chunks[1], &mut state);

    let mut index = 2;
    if picker.mode == Browse::SaveFile || picker.creating_dir {
        let mut chars: Vec<char> = picker.name.chars().collect();
        if picker.name_focus {
            chars.insert(picker.name_cursor.min(chars.len()), '█');
        }
        let style = if picker.name_focus {
            colored(app, Color::Yellow)
        } else {
            colored(app, Color::DarkGray)
        };
        let label = if picker.creating_dir {
            " dir: "
        } else {
            " file: "
        };
        frame.render_widget(
            Paragraph::new(format!(
                "{label}{}",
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
    frame.render_widget(Paragraph::new(hint_line(app, hint)), chunks[index]);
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
        " ⏎ apply · Esc cancel"
    } else if picker.name_focus {
        if picker.creating_dir {
            " ⏎ create dir · Esc back to list"
        } else {
            " ⏎ save · Esc back to list"
        }
    } else {
        match picker.mode {
            Browse::SaveFile => {
                " ↑↓ move · ⏎ open · ⇥ name · s save · . hidden · / filter · Esc cancel"
            }
            Browse::SelectDir => {
                " ↑↓ move · ⏎ open · x/Space select dir · O new dir · . hidden · / filter · Esc cancel"
            }
            Browse::ReadOnly => " ↑↓ move · ⏎ open · ⌫ parent · . hidden · / filter · Esc close",
            Browse::OpenFile | Browse::None => {
                " ↑↓ move · ⏎ select · ⌫ parent · . hidden · / filter · Esc cancel"
            }
        }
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
    lines.push(hint_line(
        app,
        if requires_token {
            " ⏎ confirm · Esc cancel"
        } else {
            " ⏎ to confirm · Esc cancel"
        },
    ));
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
    crate::render::render_tab_header(frame, app, chunks[0], Tab::Crypttab, None);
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
        Paragraph::new(hint_line(
            app,
            &format!(
                " c create · e/⏎ edit · d delete · s save (auto-backup) · Esc volumes{}",
                if dirty { "  [modified]" } else { "" }
            ),
        ))
        .block(Block::default().borders(Borders::TOP)),
        chunks[2],
    );
}

fn render_format(frame: &mut Frame, app: &App, state: &crate::app::FormatState) {
    let area = centered_area(frame.area(), 78, 80);
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Format: choose target ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let chunks = Layout::vertical([Constraint::Min(5), Constraint::Length(2)]).split(inner);

    // Build flat rows with group headers, then window around selection.
    struct R {
        text: Line<'static>,
        index: Option<usize>,
    }
    let mut rows: Vec<R> = Vec::new();
    let mut last_group: Option<&str> = None;
    for (idx, row) in state.targets.iter().enumerate() {
        let group = match &row.target {
            crate::app::format::FormatTarget::Block {
                kind: crate::app::format::BlockKind::Disk,
                ..
            } => "Disks & USB sticks",
            crate::app::format::FormatTarget::Block {
                kind: crate::app::format::BlockKind::Partition,
                ..
            } => "Partitions",
            crate::app::format::FormatTarget::File { .. } => "File containers",
        };
        if last_group != Some(group) {
            if last_group.is_some() {
                rows.push(R {
                    text: Line::from(""),
                    index: None,
                });
            }
            rows.push(R {
                text: Line::from(Span::styled(
                    format!(" {group}"),
                    colored(app, Color::DarkGray),
                )),
                index: None,
            });
            last_group = Some(group);
        }
        let selected = idx == state.selected;
        let marker = if selected { "▶" } else { " " };
        let probing = app.format_probe.as_ref().is_some_and(|probe| {
            probe
                .in_flight
                .as_ref()
                .is_some_and(|request| request.target == row.target)
                || probe
                    .queued
                    .as_ref()
                    .is_some_and(|request| request.target == row.target)
        });
        let label = if row.is_file_picker() {
            "＋ file container…".to_string()
        } else {
            let path = row.target.display_path();
            let size = row.size.clone().unwrap_or_else(|| "?".into());
            let ident = row.identity.clone().unwrap_or_default();
            if ident.is_empty() {
                format!("{path:<16} {size:>6}")
            } else {
                format!("{path:<16} {size:>6}  {ident}")
            }
        };
        let style = if selected {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let mut line = Line::from(vec![Span::styled(format!(" {marker} {label}"), style)]);
        if probing {
            line.spans
                .push(Span::styled(" ⟳", colored(app, Color::DarkGray)));
        }
        rows.push(R {
            text: line,
            index: Some(idx),
        });
        if selected && !row.is_file_picker() {
            for w in &row.warnings {
                rows.push(R {
                    text: Line::from(Span::styled(
                        format!("     ⚠ {}", sanitize_controls(w)),
                        colored(app, Color::Yellow),
                    )),
                    index: None,
                });
            }
        }
    }
    let max_lines = chunks[0].height as usize;
    let sel_row = rows
        .iter()
        .position(|r| r.index == Some(state.selected))
        .unwrap_or(0);
    let start = if rows.len() <= max_lines {
        0
    } else {
        sel_row
            .saturating_sub(max_lines / 2)
            .min(rows.len().saturating_sub(max_lines))
    };
    let mut lines: Vec<Line> = rows
        .into_iter()
        .skip(start)
        .take(max_lines)
        .map(|r| r.text)
        .collect();

    if let Some(err) = &state.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(" ✖ {}", sanitize_controls(err)),
            colored(app, Color::Red),
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
    frame.render_widget(
        Paragraph::new(hint_line(
            app,
            " j/k move · PgUp/PgDn · Home/End · ⏎ choose · f file picker · r rescan · Esc cancel · ? help",
        ))
        .wrap(Wrap { trim: false }),
        chunks[1],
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
        } else if lower.contains("ok") || lower.contains("restored") || lower.contains("passed") {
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
                    ("⏎", "inspect"),
                    ("⇥ / ⇧⇥", "switch tab"),
                    ("1 / 2", "volumes / crypttab tab"),
                    ("/", "filter"),
                    ("S / R", "sort / reverse"),
                    ("r / F5", "refresh"),
                    (",", "settings"),
                    ("M / m", "last result details"),
                    ("h / F1 / ?", "this help"),
                    ("q", "quit"),
                ],
            ),
            (
                "Volume actions",
                &[
                    ("o / u", "unlock"),
                    ("O / U", "unlock with options"),
                    ("l", "lock"),
                    ("K", "manage keys"),
                    ("p", "change passphrase (finds matching slot(s))"),
                    ("b", "backup header"),
                    ("L / F2", "edit label"),
                ],
            ),
            (
                "Add volumes",
                &[
                    ("f", "format volume (wizard)"),
                    ("a / Ctrl+O", "add file container"),
                ],
            ),
        ],
        HelpView::Crypttab => &[
            (
                "Navigation",
                &[
                    ("↑↓ / j k", "move"),
                    ("⇥ / ⇧⇥", "switch tab"),
                    ("1 / 2", "volumes / crypttab tab"),
                    ("Esc / q", "volumes tab (dirty asks first)"),
                    ("M / m", "last result details"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Crypttab editor",
                &[
                    ("c", "create entry"),
                    ("e / ⏎", "edit"),
                    ("d / Del", "delete"),
                    ("s", "save with backup"),
                ],
            ),
        ],
        HelpView::Format => &[
            (
                "Navigation",
                &[
                    ("↑↓ / j k", "select target"),
                    ("PgUp / PgDn", "jump 10 targets"),
                    ("Home / End", "first / last target"),
                    ("Esc / q", "back"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Format",
                &[
                    ("⏎", "choose target / open options"),
                    ("f", "pick file container"),
                    ("r", "rescan targets"),
                ],
            ),
        ],
        HelpView::Inspect => &[
            (
                "Navigation",
                &[
                    ("Esc / q / ⌫", "back"),
                    ("↑↓ / j k", "move between rows"),
                    ("Home / End", "first / last row"),
                    ("PgUp / PgDn", "move by 10 rows"),
                    ("⇥ / ⇧⇥", "next / previous section"),
                    ("Space / ⏎", "fold / unfold section"),
                    ("E / C", "expand all / collapse all"),
                    ("r", "refresh"),
                    ("M", "last result details"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Volume actions",
                &[
                    ("⏎", "row action (browse / mount / edit key slot)"),
                    ("u", "unlock, or unmount on a mount row"),
                    ("U", "unlock with options"),
                    ("l", "lock"),
                    ("K", "manage key slots"),
                    ("p", "change passphrase (finds matching slot(s))"),
                    ("b", "backup header"),
                    ("c", "edit crypttab / create key (key slots)"),
                    ("L", "edit LUKS label"),
                    ("R", "restore header"),
                    ("G", "repair header metadata"),
                    ("r", "remove key slot (key slots) / refresh"),
                ],
            ),
        ],
        HelpView::Keys => &[
            (
                "Navigation",
                &[
                    ("Esc / q / ⌫", "back"),
                    ("↑↓ / j k", "select slot"),
                    ("M / m", "last result details"),
                    ("h / F1 / ?", "this help"),
                ],
            ),
            (
                "Key slots",
                &[
                    ("⏎ / e", "edit keyslot"),
                    ("t", "test key slot"),
                    ("d", "re-derive PBKDF (LUKS2)"),
                    ("r / Del", "remove key (destructive)"),
                    ("c", "create key slot"),
                    ("b", "backup header"),
                    ("R", "restore header (destructive)"),
                    ("v", "verify header backup"),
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
                    ("⏎", "edit / toggle"),
                    crate::app::SETTINGS_PICKER_HELP,
                ],
            ),
        ],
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
                colored(app, Color::Red).add_modifier(Modifier::BOLD)
            } else {
                colored(app, Color::Yellow).add_modifier(Modifier::BOLD)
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
        Paragraph::new(hint_line(app, " Esc close · j/k scroll")),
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

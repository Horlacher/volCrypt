//! ratatui rendering for the TUI screens.

pub mod dialogs;
pub mod glyphs;
pub mod inspect;
pub mod list;
pub mod table;

use crossterm::event::KeyCode;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, ScrollbarState, Widget};
use ratatui::Frame;
use unicode_width::UnicodeWidthStr;

use crate::app::{is_modal, App, Screen, Status, StatusKind, Tab};
use table::{sanitize_controls, truncate_end};

/// Dim overlay drawn over the base screen behind modal dialogs.
struct Dim;

impl Widget for Dim {
    fn render(self, area: Rect, buf: &mut Buffer) {
        buf.set_style(area, Style::default().add_modifier(Modifier::DIM));
    }
}

pub fn render(frame: &mut Frame, app: &App) {
    // ratatui keeps the previous frame's cells; clear first so a widget that
    // does not paint its whole area cannot leave stale text behind.
    frame.render_widget(Clear, frame.area());
    if is_modal(&app.screen) {
        // Redraw the stack below the dialog (from the last full-screen view
        // up), dimming each layer that has something on top of it.
        let mut layers: Vec<&Screen> = Vec::new();
        let mut start = 0;
        for (index, screen) in app.back_stack.iter().enumerate() {
            if !is_modal(screen) {
                start = index;
            }
        }
        layers.extend(app.back_stack[start..].iter());
        layers.push(&app.screen);
        let last = layers.len() - 1;
        for (index, screen) in layers.iter().enumerate() {
            draw_screen(frame, app, screen);
            if index != last {
                frame.render_widget(Dim, frame.area());
            }
        }
    } else {
        draw_screen(frame, app, &app.screen);
    }
    if let Some(status) = &app.status {
        render_status(frame, app, status);
    }
    sanitize_buffer(frame.buffer_mut());
}

/// One-line result on the bottom row: visible on every screen and never
/// captures input.
fn render_status(frame: &mut Frame, app: &App, status: &Status) {
    let area = frame.area();
    if area.height == 0 {
        return;
    }
    let row = Rect {
        x: area.x,
        y: area.y + area.height - 1,
        width: area.width,
        height: 1,
    };
    let (icon, color) = match status.kind {
        StatusKind::Success => ("✔ ", Color::Green),
        StatusKind::Info => ("ℹ ", Color::Gray),
    };
    let hint = if status.details.is_some() {
        " · M details"
    } else {
        ""
    };
    let text = sanitize_controls(&format!(" {icon}{}{hint}", status.title));
    let text = truncate_end(&text, area.width as usize);
    frame.render_widget(Clear, row);
    frame.render_widget(Paragraph::new(text).style(colored(app, color)), row);
}

fn sanitize_buffer(buffer: &mut Buffer) {
    for cell in &mut buffer.content {
        let symbol = cell.symbol();
        let sanitized = sanitize_controls(symbol);
        if sanitized != symbol {
            cell.set_symbol(&sanitized);
        }
    }
}

fn draw_screen(frame: &mut Frame, app: &App, screen: &Screen) {
    match screen {
        Screen::Main => list::render_main(frame, app),
        Screen::Inspect { .. } | Screen::Keys { .. } | Screen::Settings { .. } => {
            inspect::render(frame, app, screen)
        }
        Screen::Browse { picker, title, .. } => {
            dialogs::render_picker_with_title(frame, app, picker, Some(title))
        }
        Screen::Crypttab { .. }
        | Screen::Format(_)
        | Screen::Form(_)
        | Screen::Confirm { .. }
        | Screen::Message { .. }
        | Screen::Help { .. } => dialogs::render(frame, app, screen),
        Screen::Back | Screen::Replace(_) => {}
    }
}

/// Shared one-line header for the tab screens (Volumes, Crypttab).
///
/// The active tab is reversed/bold (the same treatment as the active
/// sort column), the others are dimmed; a dirty crypttab editor adds a
/// `●` marker to its tab so unsaved changes are visible from anywhere.
/// Per-tab context (volume count/filter, crypttab path)
/// follows the tabs, and a switching hint sits at the right edge when
/// the width allows. Narrow terminals drop the hint, then the context;
/// the tabs themselves stay.
pub fn render_tab_header(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    active: Tab,
    content_width: Option<u16>,
) {
    use ratatui::layout::{Alignment, Constraint, Layout};

    let crypttab_dirty = app.crypttab_dirty();
    let mut spans: Vec<Span> = vec![Span::styled(
        " volCrypt ",
        Style::default().add_modifier(Modifier::BOLD),
    )];
    for tab in [Tab::Volumes, Tab::Crypttab] {
        let text = if tab == Tab::Crypttab && crypttab_dirty {
            format!(" {} {} ● ", tab.number(), tab.label())
        } else {
            format!(" {} {} ", tab.number(), tab.label())
        };
        let style = if tab == active {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            colored(app, Color::DarkGray)
        };
        spans.push(Span::styled(text, style));
        spans.push(Span::raw(" "));
    }
    let tabs_line = Line::from(spans.clone());
    let sort_fallback = if active == Tab::Volumes {
        hidden_sort_label(app, content_width.unwrap_or(area.width))
    } else {
        None
    };
    let mut context = tab_header_context(app, active);
    if let Some(extra) = &sort_fallback {
        context.push_str(extra);
    }
    let mut context_spans = spans.clone();
    if !context.is_empty() {
        context_spans.push(Span::styled(
            "  ".to_string(),
            colored(app, Color::DarkGray),
        ));
        context_spans.push(Span::raw(context.clone()));
    }
    let context_line = Line::from(context_spans);

    // If the full context doesn't fit but a sort fallback is present, keep the
    // fallback and drop the rest of the context.
    let fallback_line = sort_fallback.as_ref().map(|extra| {
        let mut s = spans;
        s.push(Span::raw(extra.clone()));
        Line::from(s)
    });

    let hint = hint_line(app, "⇥ switch tab ");
    let hint_width = hint.width() as u16;
    if area.width >= context_line.width() as u16 + hint_width {
        let chunks =
            Layout::horizontal([Constraint::Min(0), Constraint::Length(hint_width)]).split(area);
        frame.render_widget(Paragraph::new(context_line), chunks[0]);
        frame.render_widget(Paragraph::new(hint).alignment(Alignment::Right), chunks[1]);
    } else if area.width >= context_line.width() as u16 {
        frame.render_widget(Paragraph::new(context_line), area);
    } else if let Some(line) = fallback_line.filter(|line| line.width() as u16 <= area.width) {
        frame.render_widget(Paragraph::new(line), area);
    } else {
        frame.render_widget(Paragraph::new(tabs_line), area);
    }
}

/// Context text shown after the tabs in [`render_tab_header`].
fn tab_header_context(app: &App, active: Tab) -> String {
    match active {
        Tab::Volumes => {
            let filter = app
                .filter_input
                .as_deref()
                .map(|input| input.to_string())
                .or_else(|| (!app.filter.is_empty()).then(|| app.filter.clone()))
                .unwrap_or_default();
            let count = app.devices.len();
            let mut text = format!("{} volume{}", count, if count == 1 { "" } else { "s" });
            if !filter.is_empty() {
                text.push_str(&format!(" · /{}", sanitize_controls(&filter)));
            }
            text
        }
        Tab::Crypttab => sanitize_controls(&app.ctx.crypttab_path.display().to_string()),
    }
}

/// Sort label shown in the tab header when the active sort column is hidden
/// or when its header text (label + arrow) would be truncated.
fn hidden_sort_label(app: &App, table_width: u16) -> Option<String> {
    use crate::render::table::{main_layout, MainColumn};

    let visible: Vec<&crate::model::Device> = app
        .visible_indices()
        .iter()
        .map(|index| &app.devices[*index])
        .collect();
    let content = crate::render::list::content_widths(&visible, table_width < 80);
    let layout = main_layout(table_width as usize, &content);
    let (column, name) = match app.sort {
        crate::app::SortColumn::Mapping => (MainColumn::Name, "Name"),
        crate::app::SortColumn::Crypttab => (MainColumn::Ctab, "Ctab"),
        crate::app::SortColumn::Status => (MainColumn::State, "State"),
        crate::app::SortColumn::Warn => (MainColumn::Warn, "Warn"),
        crate::app::SortColumn::Device => (MainColumn::Device, "Device"),
        crate::app::SortColumn::Size => (MainColumn::Size, "Size"),
        crate::app::SortColumn::Label => (MainColumn::Label, "Label"),
        crate::app::SortColumn::Uid => (MainColumn::Uuid, "UUID"),
    };
    // The merged St column owns the State sort below 80 columns.
    let name = if column == MainColumn::State && layout.merged_state {
        "St"
    } else {
        name
    };
    let needed = UnicodeWidthStr::width(name) + 1; // arrow
    let visible = layout
        .sections
        .iter()
        .find(|section| section.column == column)
        .is_some_and(|section| section.width >= needed);
    if visible {
        return None;
    }
    let arrow = if app.sort_desc { '↓' } else { '↑' };
    Some(format!(" · sort {name}{arrow}"))
}

pub fn colored(app: &App, color: Color) -> Style {
    if app.settings.color {
        Style::default().fg(color)
    } else {
        Style::default()
    }
}

/// Spans for a footer hint: `key description · key description` with each
/// key (the first token of a segment) in bold and the descriptions dim, so
/// the key to press stands out from its action. Hint strings use the `⏎`
/// and `⇥` glyphs instead of the multi-letter names `Enter` and `Tab`.
pub fn hint_spans(app: &App, hint: &str) -> Vec<Span<'static>> {
    let description_style = colored(app, Color::DarkGray);
    let key_style = Style::default().add_modifier(Modifier::BOLD);
    let mut spans = Vec::new();
    let leading_len = hint.len() - hint.trim_start().len();
    if leading_len > 0 {
        spans.push(Span::raw(hint[..leading_len].to_string()));
    }
    for (index, segment) in hint[leading_len..].split(" · ").enumerate() {
        if index > 0 {
            spans.push(Span::styled(" · ", description_style));
        }
        match segment.split_once(' ') {
            Some((key, description)) => {
                spans.push(Span::styled(key.to_string(), key_style));
                spans.push(Span::styled(format!(" {description}"), description_style));
            }
            None => spans.push(Span::styled(segment.to_string(), key_style)),
        }
    }
    spans
}

/// A footer hint line built from [`hint_spans`].
pub fn hint_line(app: &App, hint: &str) -> Line<'static> {
    Line::from(hint_spans(app, hint))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chip {
    pub key: KeyCode,
    pub label: &'static str,
    pub destructive: bool,
}

pub fn key_label(code: KeyCode) -> String {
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

pub fn chip_spans(app: &App, chips: &[Chip], keys_only: bool) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, chip) in chips.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(" · ", colored(app, Color::DarkGray)));
        }
        let key_color = if chip.destructive {
            Color::Red
        } else {
            Color::Cyan
        };
        spans.push(Span::styled(
            key_label(chip.key),
            colored(app, key_color).add_modifier(Modifier::BOLD),
        ));
        if !keys_only {
            let label_color = if chip.destructive {
                Color::Red
            } else {
                Color::DarkGray
            };
            spans.push(Span::styled(
                format!(" {}", chip.label),
                colored(app, label_color),
            ));
        }
    }
    spans
}

pub fn chips_width(chips: &[Chip], keys_only: bool) -> usize {
    chips
        .iter()
        .map(|chip| {
            let key_w = UnicodeWidthStr::width(key_label(chip.key).as_str());
            if keys_only {
                key_w
            } else {
                key_w + 1 + UnicodeWidthStr::width(chip.label)
            }
        })
        .sum::<usize>()
        + chips.len().saturating_sub(1) * 3
}

/// Append action chips to the first line; returns false when full labels did
/// not fit (keys-only may still be shown inline, labels go to the footer).
pub fn append_chips(app: &App, lines: &mut [Line<'static>], chips: &[Chip], width: usize) -> bool {
    if chips.is_empty() || lines.is_empty() {
        return true;
    }
    let current = lines[0].width();
    let full_w = chips_width(chips, false);
    if current + 2 + full_w <= width {
        let pad = width - current - full_w;
        lines[0].spans.push(Span::raw(" ".repeat(pad)));
        lines[0].spans.extend(chip_spans(app, chips, false));
        return true;
    }
    let keys_w = chips_width(chips, true);
    if current + 2 + keys_w <= width {
        let pad = width - current - keys_w;
        lines[0].spans.push(Span::raw(" ".repeat(pad)));
        lines[0].spans.extend(chip_spans(app, chips, true));
    }
    false
}

/// How many extra rows to keep visible around the highlighted item in a
/// scrolling list: a tenth of the viewport, clamped to 1..=5.
///
/// Pass the result to `List::scroll_padding` (or any widget that supports
/// it) so the selection never sits flush against the viewport edge.
pub fn scroll_padding(viewport: usize) -> usize {
    (viewport / 10).clamp(1, 5)
}

/// First visible row for a list of `len` rows showing `viewport` rows with
/// `selected` highlighted, keeping [`scroll_padding`] rows visible below the
/// selection.
///
/// Widgets with native padding (`List`) do this themselves; use this for
/// widgets that only expose an offset (`TableState::with_offset`).
pub fn scroll_offset(selected: usize, len: usize, viewport: usize) -> usize {
    if viewport == 0 || len == 0 {
        return 0;
    }
    let selected = selected.min(len - 1);
    // Same reduction `List` applies when the viewport cannot fit the padding
    // rows around the selection.
    let padding = scroll_padding(viewport).min(viewport.saturating_sub(1) / 2);
    selected
        .saturating_add(padding)
        .saturating_add(1)
        .saturating_sub(viewport)
        .min(len.saturating_sub(viewport))
}

/// Scrollbar thumb position from a scroll offset, viewport height and total
/// item count.
///
/// The scrollable range is the content that can still scroll past the
/// viewport (`len - viewport + 1`), not the raw item count, so the thumb size
/// and position match what is actually on screen.
pub fn scrollbar_state(offset: usize, viewport: usize, len: usize) -> ScrollbarState {
    let content_length = if len == 0 {
        0
    } else {
        len - viewport.min(len) + 1
    };
    ScrollbarState::new(content_length)
        .position(offset.min(content_length.saturating_sub(1)))
        .viewport_content_length(viewport)
}

pub fn centered_area(
    area: ratatui::layout::Rect,
    percent_x: u16,
    percent_y: u16,
) -> ratatui::layout::Rect {
    use ratatui::layout::{Constraint, Direction, Layout};
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

const BUSY_DISK_FRAMES: &[&str] = &[
    r"   .---.
  /     \
  |  |  |
  \     /
   `---'",
    r"   .---.
  /     \
  |  /  |
  \     /
   `---'",
    r"   .---.
  /     \
  |  -  |
  \     /
   `---'",
    r"   .---.
  /     \
  |  \  |
  \     /
   `---'",
];

pub fn render_busy(frame: &mut Frame, color: bool, label: &str) {
    render_busy_frame(frame, color, label, 0);
}

pub fn render_busy_frame(frame: &mut Frame, color: bool, label: &str, tick: usize) {
    use ratatui::layout::Alignment;
    use ratatui::text::Line;
    use ratatui::widgets::{Block, BorderType, Borders, Paragraph};
    frame.render_widget(Clear, frame.area());
    let area = centered_area(frame.area(), 50, 30);
    let style = if color {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .title(" Working ")
        .border_style(style);
    let art = BUSY_DISK_FRAMES[tick % BUSY_DISK_FRAMES.len()];
    let mut lines = vec![Line::from("")];
    lines.extend(art.lines().map(|line| Line::from(line.to_string())));
    lines.push(Line::from(""));
    lines.push(Line::from(sanitize_controls(label)));
    lines.push(Line::from(""));
    let text = Paragraph::new(lines)
        .alignment(Alignment::Center)
        .block(block);
    frame.render_widget(text, area);
    sanitize_buffer(frame.buffer_mut());
}

#[cfg(test)]
mod tests {
    use super::{scroll_offset, scroll_padding, scrollbar_state};
    use ratatui::widgets::ScrollbarState;

    #[test]
    fn scroll_padding_grows_with_viewport() {
        assert_eq!(scroll_padding(5), 1);
        assert_eq!(scroll_padding(10), 1);
        assert_eq!(scroll_padding(20), 2);
        assert_eq!(scroll_padding(30), 3);
        assert_eq!(scroll_padding(50), 5);
        assert_eq!(scroll_padding(100), 5);
    }

    #[test]
    fn scroll_offset_keeps_padding_below_the_selection() {
        // Short list: no scrolling at all.
        assert_eq!(scroll_offset(3, 5, 10), 0);
        // Selection still inside the first viewport minus padding.
        assert_eq!(scroll_offset(8, 50, 10), 0);
        // One row past that, the window follows so one row stays below.
        assert_eq!(scroll_offset(9, 50, 10), 1);
        assert_eq!(scroll_offset(20, 50, 10), 12);
        // Larger viewports get more padding.
        assert_eq!(scroll_offset(30, 100, 30), 4);
        // Near the end the offset stops at the last full viewport.
        assert_eq!(scroll_offset(49, 50, 10), 40);
    }

    #[test]
    fn scroll_offset_handles_empty_and_tiny_viewports() {
        assert_eq!(scroll_offset(0, 0, 10), 0);
        assert_eq!(scroll_offset(5, 10, 0), 0);
        assert_eq!(scroll_offset(0, 10, 1), 0);
        assert_eq!(scroll_offset(9, 10, 1), 9);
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
}

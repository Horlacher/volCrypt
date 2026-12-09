//! ratatui rendering for the TUI screens.

pub mod dialogs;
pub mod inspect;
pub mod list;
pub mod table;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Clear, Widget};
use ratatui::Frame;

use crate::app::{is_modal, App, Screen};
use table::sanitize_controls;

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
    sanitize_buffer(frame.buffer_mut());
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
        Screen::Crypttab { .. }
        | Screen::Format(_)
        | Screen::Actions { .. }
        | Screen::Form(_)
        | Screen::Confirm { .. }
        | Screen::Message { .. }
        | Screen::Help { .. } => dialogs::render(frame, app, screen),
        Screen::Back => {}
    }
}

pub fn colored(app: &App, color: Color) -> Style {
    if app.settings.color {
        Style::default().fg(color)
    } else {
        Style::default()
    }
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

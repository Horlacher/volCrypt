//! ratatui rendering for the TUI screens.

pub mod dialogs;
pub mod inspect;
pub mod list;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Clear, Widget};
use ratatui::Frame;

use crate::app::{App, Screen};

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
    match &app.screen {
        Screen::Main => list::render_main(frame, app),
        Screen::Inspect { .. } | Screen::Keys { .. } | Screen::Settings => {
            inspect::render(frame, app)
        }
        Screen::Crypttab { .. } | Screen::Format(_) => dialogs::render(frame, app),
        Screen::Actions { .. }
        | Screen::Form(_)
        | Screen::Confirm { .. }
        | Screen::Message { .. }
        | Screen::Help { .. } => {
            // Transparent-around dialogs: keep the main list visible behind,
            // dimmed, then draw the popup on top (dialogs clear their own area).
            list::render_main(frame, app);
            frame.render_widget(Dim, frame.area());
            dialogs::render(frame, app);
        }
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

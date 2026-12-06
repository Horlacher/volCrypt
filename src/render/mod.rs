//! ratatui rendering for the TUI screens.

pub mod dialogs;
pub mod inspect;
pub mod list;

use ratatui::style::{Color, Style};
use ratatui::Frame;

use crate::app::{App, Screen};

pub fn render(frame: &mut Frame, app: &App) {
    match &app.screen {
        Screen::Main => list::render_main(frame, app),
        Screen::Inspect { .. } | Screen::Keys { .. } | Screen::Settings => {
            inspect::render(frame, app)
        }
        _ => dialogs::render(frame, app),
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

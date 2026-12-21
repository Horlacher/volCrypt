//! Shared table vocabulary, truncation and responsive-width helpers.

use std::cmp::Ordering;

/// Escape terminal control characters for display on one line.
pub fn sanitize_controls(text: &str) -> String {
    sanitize_controls_with(text, false)
}

/// Escape terminal control characters in a multiline text block.
pub fn sanitize_text_block(text: &str) -> String {
    sanitize_controls_with(text, true)
}

fn is_unsafe_terminal_char(ch: char) -> bool {
    if ch.is_control() {
        return true;
    }
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{070F}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn sanitize_controls_with(text: &str, preserve_tab_newline: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if preserve_tab_newline && (ch == '\t' || ch == '\n') {
            out.push(ch);
        } else if is_unsafe_terminal_char(ch) {
            let code = ch as u32;
            if code <= 0xff {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{{{code:x}}}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Main list columns, in display order (TUI + CLI).
pub const MAIN_COLUMNS: [&str; 8] = [
    "Name", "Ctab", "State", "Warn", "Size", "Device", "Label", "UUID",
];

/// Main-list columns in display order, as the typed layout enum.
pub const MAIN_COLUMN_ORDER: [MainColumn; 8] = [
    MainColumn::Name,
    MainColumn::Ctab,
    MainColumn::State,
    MainColumn::Warn,
    MainColumn::Size,
    MainColumn::Device,
    MainColumn::Label,
    MainColumn::Uuid,
];

/// Width of a canonical UUID (`8-4-4-4-12`).
pub const UUID_FULL_WIDTH: usize = 36;
pub const UUID_MIN_WIDTH: usize = 5;
pub const ELLIPSIS: char = '…';

/// Comfortable base widths for Name, Ctab, State, Warn, Size and Device.
const BASE_WIDTHS: [usize; 6] = [20, 5, 8, 5, 8, 20];

/// Label column: preferred, minimum and maximum width.
const LABEL_WIDTH: usize = 12;
const LABEL_MIN_WIDTH: usize = 8;
const LABEL_MAX_WIDTH: usize = 24;

/// Spare width past a full UUID is only used to make names readable; beyond
/// this the table stays compact instead of stretching a column into a large
/// empty gap before the next one.
const NAME_MAX_WIDTH: usize = 36;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLayout {
    pub widths: Vec<usize>,
    pub label_width: Option<usize>,
    pub uuid_width: Option<usize>,
}

impl TableLayout {
    pub fn all_widths(&self) -> Vec<usize> {
        let mut widths = self.widths.clone();
        if let Some(label_width) = self.label_width {
            widths.push(label_width);
        }
        if let Some(uuid_width) = self.uuid_width {
            widths.push(uuid_width);
        }
        widths
    }
}

/// Responsive layout; `Label` and `UUID` are the trailing optional columns.
///
/// The Label is allocated before the UUID: a readable label identifies the
/// volume better than a clipped UUID. Both optional columns shrink/hide before
/// the core columns lose their minimum width.
pub fn responsive_layout(total_width: usize) -> TableLayout {
    let mut widths = BASE_WIDTHS.to_vec();
    let core: usize = widths.iter().sum();
    let core_separators = widths.len() - 1;
    let mut available = total_width.saturating_sub(core + core_separators);

    let mut label_width = None;
    // One separator plus at least the minimum column width.
    if available > LABEL_MIN_WIDTH {
        let width = (available - 1).min(LABEL_WIDTH);
        label_width = Some(width);
        available -= 1 + width;
    }

    let mut uuid_width = None;
    if available > UUID_MIN_WIDTH {
        let width = (available - 1).min(UUID_FULL_WIDTH);
        uuid_width = Some(width);
        available -= 1 + width;
    }

    if available > 0 {
        let room = NAME_MAX_WIDTH.saturating_sub(widths[0]);
        let grown = room.min(available);
        widths[0] += grown;
        available -= grown;
        if let (Some(label_width), true) = (label_width.as_mut(), available > 0) {
            let room = LABEL_MAX_WIDTH.saturating_sub(*label_width);
            *label_width += room.min(available);
        }
    } else if total_width < core + core_separators {
        let mut deficit = core + core_separators - total_width;
        shrink(&mut widths, 5, 8, &mut deficit); // Device
        shrink(&mut widths, 0, 4, &mut deficit); // Name
        shrink(&mut widths, 4, 4, &mut deficit); // Size
        shrink(&mut widths, 2, 7, &mut deficit); // State
        shrink(&mut widths, 1, 4, &mut deficit); // Ctab
        shrink(&mut widths, 3, 4, &mut deficit); // Warn
    }

    TableLayout {
        widths,
        label_width,
        uuid_width,
    }
}

fn shrink(widths: &mut [usize], index: usize, minimum: usize, deficit: &mut usize) {
    let reduction = widths[index].saturating_sub(minimum).min(*deficit);
    widths[index] -= reduction;
    *deficit -= reduction;
}

/// Truncate from the end to `max_width` display cells, appending `…`.
pub fn truncate_end(text: &str, max_width: usize) -> String {
    let text = sanitize_controls(text);
    if display_width(&text) <= max_width {
        return text;
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return ELLIPSIS.to_string();
    }
    let mut out = take_start_cells(&text, max_width - 1);
    out.push(ELLIPSIS);
    out
}

/// Middle-clip to `max_width` display cells with `…`.
pub fn truncate_middle(text: &str, max_width: usize) -> String {
    let text = sanitize_controls(text);
    if display_width(&text) <= max_width {
        return text;
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return ELLIPSIS.to_string();
    }
    let keep = max_width - 1;
    let head = keep / 2;
    let tail = keep - head;
    let head_part = take_start_cells(&text, head);
    let tail_part = take_end_cells(&text, tail);
    format!("{head_part}{ELLIPSIS}{tail_part}")
}

pub fn pad_right(text: &str, width: usize) -> String {
    let text = sanitize_controls(text);
    let len = display_width(&text);
    let mut out = text;
    if len < width {
        out.push_str(&" ".repeat(width - len));
    }
    out
}

pub fn pad_left(text: &str, width: usize) -> String {
    let text = sanitize_controls(text);
    let len = display_width(&text);
    if len < width {
        format!("{}{}", " ".repeat(width - len), text)
    } else {
        text
    }
}

fn display_width(text: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(text)
}

fn char_width(ch: char) -> usize {
    unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0)
}

fn take_start_cells(text: &str, cells: usize) -> String {
    if cells == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut width = 0;
    for ch in text.chars() {
        let ch_width = char_width(ch);
        if width + ch_width > cells {
            break;
        }
        out.push(ch);
        width += ch_width;
    }
    out
}

pub(crate) fn take_end_cells(text: &str, cells: usize) -> String {
    if cells == 0 || text.is_empty() {
        return String::new();
    }
    for (index, _) in text.char_indices() {
        let suffix = &text[index..];
        if display_width(suffix) <= cells {
            return suffix.to_string();
        }
    }
    String::new()
}

/// UUID for a table cell: the full value when it fits, otherwise as much of
/// the prefix as `max_width` allows followed by `…`.
///
/// Returns `-` when no UUID is known. The caller omits the column entirely
/// when `max_width` is below [`UUID_MIN_WIDTH`].
pub fn uuid_display(uuid: Option<&str>, max_width: usize) -> String {
    let Some(uuid) = uuid.filter(|uuid| !uuid.is_empty()) else {
        return "-".to_string();
    };
    let uuid = sanitize_controls(uuid);
    if max_width == 0 {
        return String::new();
    }
    if display_width(&uuid) <= max_width {
        return uuid;
    }
    let mut out = take_start_cells(&uuid, max_width - 1);
    out.push(ELLIPSIS);
    out
}

/// UUID for a table cell, choosing a unique prefix when the value is clipped.
pub fn uuid_display_with_peers(uuid: Option<&str>, max_width: usize, peers: &[&str]) -> String {
    let Some(uuid) = uuid.filter(|uuid| !uuid.is_empty()) else {
        return "-".to_string();
    };
    let uuid = sanitize_controls(uuid);
    if max_width == 0 {
        return String::new();
    }
    if display_width(&uuid) <= max_width {
        return uuid;
    }
    let max_prefix = max_width - 1;
    let prefix_len = if max_prefix == 0 || prefix_is_unique(&uuid, max_prefix, peers) {
        max_prefix
    } else {
        shortest_unique_prefix_len(&uuid, max_prefix, peers)
    };
    let mut out = take_start_cells(&uuid, prefix_len);
    out.push(ELLIPSIS);
    out
}

/// Normalize a human-readable size to one decimal place (`1T` -> `1.0T`),
/// so the unit letters line up in a right-aligned column.
pub fn format_size(size: &str) -> String {
    let size = sanitize_controls(size.trim());
    let number_end = size
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(size.len());
    if number_end == 0 {
        return size.to_string();
    }
    let Ok(value) = size[..number_end].parse::<f64>() else {
        return size.to_string();
    };
    if !value.is_finite() {
        return size.to_string();
    }
    format!("{value:.1}{}", &size[number_end..])
}

fn prefix_is_unique(uuid: &str, len: usize, peers: &[&str]) -> bool {
    !peers
        .iter()
        .any(|peer| *peer != uuid && shares_prefix(peer, uuid, len))
}

fn shortest_unique_prefix_len(uuid: &str, max_prefix: usize, peers: &[&str]) -> usize {
    let mut wanted = 1;
    while wanted <= max_prefix {
        if !peers
            .iter()
            .any(|peer| *peer != uuid && shares_prefix(peer, uuid, wanted))
        {
            return wanted;
        }
        wanted += 1;
    }
    max_prefix
}

fn shares_prefix(left: &str, right: &str, len: usize) -> bool {
    let left_prefix = take_start_cells(left, len);
    let right_prefix = take_start_cells(right, len);
    left_prefix == right_prefix
}

/// Natural-numeric ordering for device paths (`sda2` before `sda10`).
pub fn natural_cmp(left: &str, right: &str) -> Ordering {
    let mut left_rest = left;
    let mut right_rest = right;
    let mut numeric_tie = Ordering::Equal;

    while !left_rest.is_empty() && !right_rest.is_empty() {
        let left_digit = left_rest.chars().next().is_some_and(|c| c.is_ascii_digit());
        let right_digit = right_rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit());
        if left_digit && right_digit {
            let left_digits = take_digits(left_rest);
            let right_digits = take_digits(right_rest);
            let order = compare_digit_runs(left_digits, right_digits);
            if order != Ordering::Equal {
                return order;
            }
            if numeric_tie == Ordering::Equal {
                numeric_tie = left_digits.len().cmp(&right_digits.len());
            }
            left_rest = &left_rest[left_digits.len()..];
            right_rest = &right_rest[right_digits.len()..];
            continue;
        }

        let left_char = left_rest.chars().next().unwrap();
        let right_char = right_rest.chars().next().unwrap();
        let order = left_char.cmp(&right_char);
        if order != Ordering::Equal {
            return order;
        }
        left_rest = &left_rest[left_char.len_utf8()..];
        right_rest = &right_rest[right_char.len_utf8()..];
    }

    if left_rest.is_empty() && right_rest.is_empty() {
        if numeric_tie != Ordering::Equal {
            numeric_tie
        } else {
            Ordering::Equal
        }
    } else if left_rest.is_empty() {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

fn take_digits(text: &str) -> &str {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    &text[..end]
}

fn compare_digit_runs(left: &str, right: &str) -> Ordering {
    let left_significant = left.trim_start_matches('0');
    let right_significant = right.trim_start_matches('0');
    let left_significant = if left_significant.is_empty() {
        "0"
    } else {
        left_significant
    };
    let right_significant = if right_significant.is_empty() {
        "0"
    } else {
        right_significant
    };
    left_significant
        .len()
        .cmp(&right_significant.len())
        .then_with(|| left_significant.cmp(right_significant))
}

/// Column in the Volumes (main) table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainColumn {
    Name,
    Ctab,
    State,
    Warn,
    Size,
    Device,
    Label,
    Uuid,
}

impl MainColumn {
    pub const fn label(self) -> &'static str {
        match self {
            MainColumn::Name => "Name",
            MainColumn::Ctab => "Ctab",
            MainColumn::State => "State",
            MainColumn::Warn => "Warn",
            MainColumn::Size => "Size",
            MainColumn::Device => "Device",
            MainColumn::Label => "Label",
            MainColumn::Uuid => "UUID",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainSection {
    pub column: MainColumn,
    pub width: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainLayout {
    pub sections: Vec<MainSection>,
    /// State and Warn share one `St` cell below 80 columns.
    pub merged_state: bool,
}

struct MainSpec {
    column: MainColumn,
    base: usize,
    min: usize,
    max: usize,
}

/// `area_width` is the full table area, including the 2-cell `▶ ` marker.
pub fn main_layout(area_width: usize) -> MainLayout {
    let usable = area_width.saturating_sub(2);
    let merged_state = area_width < 80;

    let mut specs: Vec<MainSpec> = Vec::new();
    // Display order is MAIN_COLUMNS. Gates:
    // Name always, Ctab >=70, State always, Warn >=80 (merged below),
    // Size >=50, Device >=55, Label >=80, UUID >=90.
    let include = |col: MainColumn| -> bool {
        match col {
            MainColumn::Name => true,
            MainColumn::Ctab => area_width >= 70,
            MainColumn::State => true,
            MainColumn::Warn => area_width >= 80,
            MainColumn::Size => area_width >= 50,
            MainColumn::Device => area_width >= 55,
            MainColumn::Label => area_width >= 80,
            MainColumn::Uuid => area_width >= 90,
        }
    };

    for column in MAIN_COLUMN_ORDER {
        if !include(column) {
            continue;
        }
        if merged_state && column == MainColumn::Warn {
            continue;
        }
        let (base, min, max) = match column {
            MainColumn::Name => (20usize, 4usize, 36usize),
            MainColumn::Ctab => (5, 4, 5),
            MainColumn::State => {
                if merged_state {
                    (3, 2, 4)
                } else {
                    (9, 9, 9)
                }
            }
            MainColumn::Warn => (4, 2, 4),
            MainColumn::Size => (8, 6, 8),
            MainColumn::Device => (20, 12, 20),
            MainColumn::Label => (12, 8, 24),
            MainColumn::Uuid => (5, 5, 36),
        };
        specs.push(MainSpec {
            column,
            base,
            min,
            max,
        });
    }

    // Hard floor: drop columns (reverse priority) until minimum fits, allowing
    // State to drop only at the very end.
    loop {
        let min_total: usize = specs.iter().map(|s| s.min).sum();
        let seps = specs.len().saturating_sub(1);
        if min_total + seps <= usable || specs.len() <= 1 {
            break;
        }
        // Drop in reverse priority: UUID, Label, Warn (if present), Ctab, Device, Size, State, Name(last)
        let drop_order = [
            MainColumn::Uuid,
            MainColumn::Label,
            MainColumn::Warn,
            MainColumn::Ctab,
            MainColumn::Device,
            MainColumn::Size,
            MainColumn::State,
            MainColumn::Name,
        ];
        let mut dropped = false;
        for col in drop_order {
            if let Some(pos) = specs.iter().rposition(|s| s.column == col) {
                // never drop Name if it's the only one
                if col == MainColumn::Name && specs.len() == 1 {
                    continue;
                }
                specs.remove(pos);
                dropped = true;
                break;
            }
        }
        if !dropped {
            break;
        }
    }

    let mut widths: Vec<usize> = specs.iter().map(|s| s.base).collect();
    // Clamp base to min/max.
    for (w, s) in widths.iter_mut().zip(specs.iter()) {
        *w = (*w).clamp(s.min, s.max);
    }

    let total_with_seps =
        |ws: &[usize]| -> usize { ws.iter().sum::<usize>() + ws.len().saturating_sub(1) };

    // Shrink in reverse priority if over budget.
    if total_with_seps(&widths) > usable {
        let mut deficit = total_with_seps(&widths) - usable;
        let shrink_order = [
            MainColumn::Uuid,
            MainColumn::Label,
            MainColumn::Warn,
            MainColumn::Ctab,
            MainColumn::Device,
            MainColumn::Size,
            MainColumn::State,
            MainColumn::Name,
        ];
        for col in shrink_order {
            if deficit == 0 {
                break;
            }
            if let Some(pos) = specs.iter().position(|s| s.column == col) {
                let room = widths[pos].saturating_sub(specs[pos].min);
                let take = room.min(deficit);
                widths[pos] -= take;
                deficit -= take;
                debug_assert!(
                    !(col == MainColumn::State && deficit > 0 && !merged_state),
                    "state shrinks below its word width only in the merged (<80) layout"
                );
            }
        }
        // If still over budget, drop columns.
        while total_with_seps(&widths) > usable && specs.len() > 1 {
            let drop_order = [
                MainColumn::Uuid,
                MainColumn::Label,
                MainColumn::Warn,
                MainColumn::Ctab,
                MainColumn::Device,
                MainColumn::Size,
                MainColumn::State,
                MainColumn::Name,
            ];
            let mut dropped = false;
            for col in drop_order {
                if let Some(pos) = specs.iter().rposition(|s| s.column == col) {
                    if col == MainColumn::Name && specs.len() == 1 {
                        continue;
                    }
                    specs.remove(pos);
                    widths.remove(pos);
                    dropped = true;
                    break;
                }
            }
            if !dropped {
                break;
            }
        }
    }

    // Grow in order: Name to 36, Label to 24, UUID to 36.
    if total_with_seps(&widths) < usable {
        let mut spare = usable - total_with_seps(&widths);
        for (col, max) in [
            (MainColumn::Name, 36usize),
            (MainColumn::Label, 24usize),
            (MainColumn::Uuid, 36usize),
        ] {
            if spare == 0 {
                break;
            }
            if let Some(pos) = specs.iter().position(|s| s.column == col) {
                let room = max
                    .saturating_sub(widths[pos])
                    .min(specs[pos].max.saturating_sub(widths[pos]));
                let give = room.min(spare);
                widths[pos] += give;
                spare -= give;
            }
        }
    }

    // Merged state is determined by the width gate only (<80 columns).
    let has_warn = specs.iter().any(|s| s.column == MainColumn::Warn);
    debug_assert_eq!(
        has_warn, !merged_state,
        "Warn is present iff the layout is not merged"
    );

    // Hard floor: single column may need to shrink below nominal min.
    if specs.len() == 1 && !widths.is_empty() {
        widths[0] = widths[0].min(usable.max(1));
    }

    let sections = specs
        .into_iter()
        .zip(widths)
        .map(|(s, width)| MainSection {
            column: s.column,
            width,
        })
        .collect();

    MainLayout {
        sections,
        merged_state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_is_character_safe_and_ellipsized() {
        assert_eq!(truncate_end("abcdef", 4), "abc…");
        assert_eq!(truncate_end("aéçx", 3), "aé…");
        assert_eq!(truncate_middle("abcdefghij", 5), "ab…ij");
        assert_eq!(truncate_middle("aéçx", 3), "a…x");
    }

    #[test]
    fn uuid_expands_to_full_length_and_is_prefix_plus_ellipsis_when_narrow() {
        let uuid = "3f2a9c1d-1234-5678-9abc-def012345678";
        assert_eq!(uuid_display(Some(uuid), 36), uuid);
        assert_eq!(uuid_display(Some(uuid), 20), "3f2a9c1d-1234-5678-…");
        assert_eq!(uuid_display(Some(uuid), 8), "3f2a9c1…");
        assert_eq!(uuid_display(Some(uuid), 5), "3f2a…");
        assert_eq!(uuid_display(None, 9), "-");
    }

    #[test]
    fn sizes_are_normalized_to_one_decimal() {
        assert_eq!(format_size("1T"), "1.0T");
        assert_eq!(format_size("512M"), "512.0M");
        assert_eq!(format_size("494.0G"), "494.0G");
        assert_eq!(format_size("931.51G"), "931.5G");
        assert_eq!(format_size("-"), "-");
        assert_eq!(format_size(""), "");
    }

    #[test]
    fn layout_expands_uuid_before_other_columns() {
        assert_eq!(responsive_layout(77).uuid_width, Some(5));
        assert_eq!(responsive_layout(76).uuid_width, None);
        assert_eq!(responsive_layout(100).uuid_width, Some(15));
        assert_eq!(responsive_layout(121).uuid_width, Some(36));
        let wide = responsive_layout(130);
        assert!(wide.widths[0] > responsive_layout(121).widths[0]);
        assert_eq!(wide.widths[5], responsive_layout(121).widths[5]);
    }

    #[test]
    fn layout_prefers_label_over_uuid() {
        assert_eq!(responsive_layout(79).label_width, None);
        assert_eq!(responsive_layout(80).label_width, Some(8));
        assert_eq!(responsive_layout(80).uuid_width, None);
        assert_eq!(responsive_layout(84).label_width, Some(12));
        let both = responsive_layout(90);
        assert_eq!(both.label_width, Some(12));
        assert_eq!(both.uuid_width, Some(5));
        assert_eq!(both.all_widths().len(), 8);
    }

    #[test]
    fn natural_device_order_compares_number_runs() {
        let mut paths = vec!["/dev/sda10", "/dev/sda2", "/dev/sda1", "/dev/sda10a"];
        paths.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(
            paths,
            ["/dev/sda1", "/dev/sda2", "/dev/sda10", "/dev/sda10a"]
        );
    }

    fn cols(layout: &MainLayout) -> Vec<MainColumn> {
        layout.sections.iter().map(|s| s.column).collect()
    }

    #[test]
    fn main_layout_column_sets_at_every_gate() {
        use MainColumn::*;
        let cases = [
            (
                140,
                vec![Name, Ctab, State, Warn, Size, Device, Label, Uuid],
            ),
            (
                121,
                vec![Name, Ctab, State, Warn, Size, Device, Label, Uuid],
            ),
            (
                100,
                vec![Name, Ctab, State, Warn, Size, Device, Label, Uuid],
            ),
            (90, vec![Name, Ctab, State, Warn, Size, Device, Label, Uuid]),
            (89, vec![Name, Ctab, State, Warn, Size, Device, Label]),
            (80, vec![Name, Ctab, State, Warn, Size, Device, Label]),
            (79, vec![Name, Ctab, State, Size, Device]),
            (70, vec![Name, Ctab, State, Size, Device]),
            (69, vec![Name, State, Size, Device]),
            (60, vec![Name, State, Size, Device]),
            (55, vec![Name, State, Size, Device]),
            (54, vec![Name, State, Size]),
            (50, vec![Name, State, Size]),
            (49, vec![Name, State]),
            (20, vec![Name, State]),
            (10, vec![Name, State]),
            (5, vec![Name]),
        ];
        for (width, expected) in cases {
            let l = main_layout(width);
            assert_eq!(cols(&l), expected, "width {width}");
        }
    }

    #[test]
    fn main_layout_never_exceeds_the_width() {
        for width in [3, 4, 5, 10, 20, 40, 50, 55, 70, 79, 80, 90, 100, 140, 200] {
            let l = main_layout(width);
            let total: usize = l.sections.iter().map(|s| s.width).sum::<usize>()
                + l.sections.len().saturating_sub(1);
            let usable = width.saturating_sub(2);
            assert!(
                total <= usable,
                "width {width} total {total} usable {usable}"
            );
        }
    }

    #[test]
    fn main_layout_keeps_name_and_state() {
        for width in [10, 20, 40, 80, 140] {
            let l = main_layout(width);
            assert_eq!(l.sections.first().unwrap().column, MainColumn::Name);
            assert!(l.sections.iter().any(|s| s.column == MainColumn::State));
        }
        let tiny = main_layout(5);
        assert_eq!(cols(&tiny), vec![MainColumn::Name]);
    }

    #[test]
    fn main_layout_merges_state_below_80() {
        assert!(main_layout(79).merged_state);
        assert!(!main_layout(80).merged_state);
        assert!(!main_layout(100).merged_state);
    }

    #[test]
    fn main_column_order_matches_main_columns() {
        let labels: Vec<&str> = MAIN_COLUMN_ORDER
            .iter()
            .map(|column| column.label())
            .collect();
        assert_eq!(labels, MAIN_COLUMNS.to_vec());
    }

    #[test]
    fn main_layout_grows_name_then_label_then_uuid() {
        let l = main_layout(140);
        let name = l
            .sections
            .iter()
            .find(|s| s.column == MainColumn::Name)
            .unwrap()
            .width;
        let label = l
            .sections
            .iter()
            .find(|s| s.column == MainColumn::Label)
            .unwrap()
            .width;
        let uuid = l
            .sections
            .iter()
            .find(|s| s.column == MainColumn::Uuid)
            .unwrap()
            .width;
        assert!(name >= 30, "name {name}");
        assert!(label >= 20, "label {label}");
        assert!(uuid >= 20, "uuid {uuid}");
    }
}

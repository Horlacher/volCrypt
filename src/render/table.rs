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

/// Minimum widths for the six core CLI columns, in `BASE_WIDTHS` order.
const CORE_MIN_WIDTHS: [usize; 6] = [4, 4, 7, 4, 4, 8];

/// Label column: preferred and minimum width.
///
/// The CLI table starts the Label at 12 because it is only allocated once
/// there is spare width. The TUI always shows it from 80 columns on and starts
/// it at 16 instead (see `main_layout`), since it competes with more columns.
const LABEL_WIDTH: usize = 12;
const LABEL_MIN_WIDTH: usize = 8;

/// Spare width goes to these columns in weighted rounds. The label gets two
/// cells per one for the name and UUID: a readable label identifies a volume
/// better than a clipped name or UUID, while the name is expected to be
/// shorter than the label anyway.
const GROW_WEIGHTS: [(MainColumn, usize); 3] = [
    (MainColumn::Label, 2),
    (MainColumn::Name, 1),
    (MainColumn::Uuid, 1),
];

/// Longest text each main-table column has to hold, headers included.
///
/// Layouts use it to stop growing a column once its content fits, instead of
/// padding every column to a fixed maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentWidths {
    widths: [usize; 8],
}

impl Default for ContentWidths {
    fn default() -> Self {
        let mut widths = Self { widths: [0; 8] };
        for (column, label) in MAIN_COLUMN_ORDER.into_iter().zip(MAIN_COLUMNS) {
            widths.observe(column, label);
        }
        widths
    }
}

impl ContentWidths {
    /// Record `text` as content of `column`.
    pub fn observe(&mut self, column: MainColumn, text: &str) {
        let width = display_width(&sanitize_controls(text));
        let slot = &mut self.widths[column.index()];
        *slot = (*slot).max(width);
    }

    /// Longest text observed for `column` (header included).
    pub fn width(&self, column: MainColumn) -> usize {
        self.widths[column.index()]
    }
}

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
/// the core columns lose their minimum width. Spare width is then shared with
/// [`grow_weighted`], bounded by the actual content of each column.
pub fn responsive_layout(total_width: usize, content: &ContentWidths) -> TableLayout {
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

    // Only reserve the UUID minimum here; the rest is shared below so a long
    // label or name is not starved by a UUID that grabbed every spare cell.
    let mut uuid_width = None;
    if available > UUID_MIN_WIDTH {
        uuid_width = Some(UUID_MIN_WIDTH);
        available -= 1 + UUID_MIN_WIDTH;
    }

    if available > 0 {
        let mut columns: Vec<MainColumn> = MAIN_COLUMN_ORDER[..6].to_vec();
        let mut all_widths = widths.clone();
        let mut limits: Vec<usize> = MAIN_COLUMN_ORDER[..6]
            .iter()
            .zip(CORE_MIN_WIDTHS)
            .map(|(column, min)| content.width(*column).max(min))
            .collect();
        let has_label = label_width.is_some();
        let has_uuid = uuid_width.is_some();
        if let Some(label) = label_width {
            columns.push(MainColumn::Label);
            all_widths.push(label);
            limits.push(content.width(MainColumn::Label).max(LABEL_MIN_WIDTH));
        }
        if let Some(uuid) = uuid_width {
            columns.push(MainColumn::Uuid);
            all_widths.push(uuid);
            limits.push(content.width(MainColumn::Uuid).max(UUID_MIN_WIDTH));
        }
        grow_weighted(&mut all_widths, &columns, &limits, available);
        widths.copy_from_slice(&all_widths[..6]);
        if has_label {
            label_width = Some(all_widths[6]);
        }
        if has_uuid {
            uuid_width = Some(all_widths[6 + usize::from(has_label)]);
        }
    }

    if total_width < core + core_separators {
        let mut deficit = core + core_separators - total_width;
        for index in [5, 0, 4, 2, 1, 3] {
            shrink(&mut widths, index, CORE_MIN_WIDTHS[index], &mut deficit);
        }
    }

    TableLayout {
        widths,
        label_width,
        uuid_width,
    }
}

/// Give `spare` cells to the columns in [`GROW_WEIGHTS`] in rounds, stopping at
/// each column's `limits`. Returns the cells nobody needed.
fn grow_weighted(
    widths: &mut [usize],
    columns: &[MainColumn],
    limits: &[usize],
    mut spare: usize,
) -> usize {
    debug_assert_eq!(widths.len(), columns.len());
    debug_assert_eq!(limits.len(), columns.len());
    while spare > 0 {
        let mut gave = 0;
        for (column, weight) in GROW_WEIGHTS {
            let Some(index) = columns.iter().position(|candidate| *candidate == column) else {
                continue;
            };
            let give = weight
                .min(limits[index].saturating_sub(widths[index]))
                .min(spare);
            widths[index] += give;
            spare -= give;
            gave += give;
        }
        if gave == 0 {
            break;
        }
    }
    spare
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

    /// Slot in [`MAIN_COLUMN_ORDER`], used by [`ContentWidths`].
    const fn index(self) -> usize {
        match self {
            MainColumn::Name => 0,
            MainColumn::Ctab => 1,
            MainColumn::State => 2,
            MainColumn::Warn => 3,
            MainColumn::Size => 4,
            MainColumn::Device => 5,
            MainColumn::Label => 6,
            MainColumn::Uuid => 7,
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
pub fn main_layout(area_width: usize, content: &ContentWidths) -> MainLayout {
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
            MainColumn::Name => (20usize, 4usize, 20usize),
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
            MainColumn::Label => (16, 8, 16),
            MainColumn::Uuid => (5, 5, UUID_FULL_WIDTH),
        };
        // Flexible columns may grow up to their actual content; there is no
        // fixed cap beyond what the data needs.
        let max = match column {
            MainColumn::Name | MainColumn::Label | MainColumn::Uuid => {
                content.width(column).max(base)
            }
            _ => max,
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

    // Share spare width between Label, Name and UUID, weighted towards the
    // label and bounded by each column's actual content.
    if total_with_seps(&widths) < usable {
        let spare = usable - total_with_seps(&widths);
        let columns: Vec<MainColumn> = specs.iter().map(|s| s.column).collect();
        let limits: Vec<usize> = specs.iter().map(|s| s.max).collect();
        grow_weighted(&mut widths, &columns, &limits, spare);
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

    fn content_with(widths: &[(MainColumn, usize)]) -> ContentWidths {
        let mut content = ContentWidths::default();
        for (column, width) in widths {
            content.observe(*column, &"x".repeat(*width));
        }
        content
    }

    #[test]
    fn layout_keeps_uuid_minimum_then_shares_spare() {
        let content = content_with(&[(MainColumn::Uuid, UUID_FULL_WIDTH)]);
        assert_eq!(
            responsive_layout(77, &content).uuid_width,
            Some(UUID_MIN_WIDTH)
        );
        assert_eq!(responsive_layout(76, &content).uuid_width, None);
        assert_eq!(responsive_layout(100, &content).uuid_width, Some(15));
        assert_eq!(
            responsive_layout(121, &content).uuid_width,
            Some(UUID_FULL_WIDTH)
        );
        assert_eq!(
            responsive_layout(130, &content).uuid_width,
            Some(UUID_FULL_WIDTH)
        );
    }

    #[test]
    fn layout_grows_label_before_name() {
        let content = content_with(&[(MainColumn::Label, 30)]);
        let l = responsive_layout(130, &content);
        assert_eq!(l.label_width, Some(30));
        assert_eq!(l.widths[0], BASE_WIDTHS[0], "short name keeps its base");
    }

    #[test]
    fn layout_grows_name_past_its_base_when_content_needs_it() {
        let content = content_with(&[(MainColumn::Name, 40)]);
        let l = responsive_layout(200, &content);
        assert_eq!(l.widths[0], 40, "no hard cap beyond the actual content");
    }

    #[test]
    fn layout_grows_label_faster_than_name() {
        let content = content_with(&[(MainColumn::Label, 40), (MainColumn::Name, 40)]);
        let l = responsive_layout(130, &content);
        let label_growth = l.label_width.unwrap() - LABEL_WIDTH;
        let name_growth = l.widths[0] - BASE_WIDTHS[0];
        assert!(
            label_growth > name_growth,
            "label {label_growth} should outgrow name {name_growth}"
        );
    }

    #[test]
    fn layout_prefers_label_over_uuid() {
        let content = ContentWidths::default();
        assert_eq!(responsive_layout(79, &content).label_width, None);
        assert_eq!(responsive_layout(80, &content).label_width, Some(8));
        assert_eq!(responsive_layout(80, &content).uuid_width, None);
        assert_eq!(responsive_layout(84, &content).label_width, Some(12));
        let both = responsive_layout(90, &content);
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
            let l = main_layout(width, &ContentWidths::default());
            assert_eq!(cols(&l), expected, "width {width}");
        }
    }

    #[test]
    fn main_layout_never_exceeds_the_width() {
        for width in [3, 4, 5, 10, 20, 40, 50, 55, 70, 79, 80, 90, 100, 140, 200] {
            let l = main_layout(width, &ContentWidths::default());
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
            let l = main_layout(width, &ContentWidths::default());
            assert_eq!(l.sections.first().unwrap().column, MainColumn::Name);
            assert!(l.sections.iter().any(|s| s.column == MainColumn::State));
        }
        let tiny = main_layout(5, &ContentWidths::default());
        assert_eq!(cols(&tiny), vec![MainColumn::Name]);
    }

    #[test]
    fn main_layout_merges_state_below_80() {
        assert!(main_layout(79, &ContentWidths::default()).merged_state);
        assert!(!main_layout(80, &ContentWidths::default()).merged_state);
        assert!(!main_layout(100, &ContentWidths::default()).merged_state);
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
    fn main_layout_grows_label_faster_and_name_without_a_cap() {
        let content = content_with(&[
            (MainColumn::Label, 40),
            (MainColumn::Name, 40),
            (MainColumn::Uuid, UUID_FULL_WIDTH),
        ]);
        let l = main_layout(140, &content);
        let width = |column| {
            l.sections
                .iter()
                .find(|s| s.column == column)
                .unwrap()
                .width
        };
        let label = width(MainColumn::Label);
        let name = width(MainColumn::Name);
        let uuid = width(MainColumn::Uuid);
        assert!(label > name, "label {label} should outgrow name {name}");
        assert!(name > 20, "name {name} should grow past its base");
        assert!(uuid > UUID_MIN_WIDTH, "uuid {uuid} should get spare width");

        let wide = main_layout(300, &content);
        let width = |column| {
            wide.sections
                .iter()
                .find(|s| s.column == column)
                .unwrap()
                .width
        };
        assert_eq!(width(MainColumn::Label), 40);
        assert_eq!(width(MainColumn::Name), 40, "no hard cap on Name");
        assert_eq!(width(MainColumn::Uuid), UUID_FULL_WIDTH);
    }
}

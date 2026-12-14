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

fn take_end_cells(text: &str, cells: usize) -> String {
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
}

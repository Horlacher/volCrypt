//! Shared table vocabulary, truncation and responsive-width helpers.

use std::cmp::Ordering;

/// Main list columns, in display order (TUI + CLI).
pub const MAIN_COLUMNS: [&str; 7] = ["Name", "Ctab", "State", "Warn", "Size", "Device", "UUID"];

pub const UUID_FULL_WIDTH: usize = 9;
pub const UUID_MIN_WIDTH: usize = 5;
pub const UUID_PREFIX_LEN: usize = 8;
pub const ELLIPSIS: char = '…';

/// Fixed leading columns; `Device` absorbs spare width.
const BASE_WIDTHS: [usize; 6] = [14, 5, 8, 5, 8, 20];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLayout {
    pub widths: Vec<usize>,
    pub uuid_width: Option<usize>,
}

impl TableLayout {
    pub fn all_widths(&self) -> Vec<usize> {
        let mut widths = self.widths.clone();
        if let Some(uuid_width) = self.uuid_width {
            widths.push(uuid_width);
        }
        widths
    }
}

/// Responsive layout; `UUID` is last and shrinks/hides before other columns.
pub fn responsive_layout(total_width: usize) -> TableLayout {
    let mut widths = BASE_WIDTHS.to_vec();
    let sum_other: usize = widths.iter().sum();
    let base_total = sum_other + widths.len() + UUID_FULL_WIDTH;

    if total_width >= base_total {
        let extra = total_width - base_total;
        let device_index = 5;
        widths[device_index] += extra;
        return TableLayout {
            widths,
            uuid_width: Some(UUID_FULL_WIDTH),
        };
    }

    // Find a shorter UUID only if all other preferred columns still fit.
    let uuid_space = total_width.saturating_sub(sum_other + widths.len());
    if (UUID_MIN_WIDTH..UUID_FULL_WIDTH).contains(&uuid_space) {
        return TableLayout {
            widths,
            uuid_width: Some(uuid_space),
        };
    }
    if uuid_space >= UUID_FULL_WIDTH {
        // Unreachable for total_width < base_total, kept for clarity.
        return TableLayout {
            widths,
            uuid_width: Some(UUID_FULL_WIDTH),
        };
    }

    // UUID hidden: shrink other columns only as needed, starting with Device.
    let mut deficit = (sum_other + (widths.len() - 1)).saturating_sub(total_width);
    shrink(&mut widths, 5, 8, &mut deficit); // Device
    shrink(&mut widths, 0, 4, &mut deficit); // Name
    shrink(&mut widths, 4, 4, &mut deficit); // Size
    shrink(&mut widths, 2, 7, &mut deficit); // State
    shrink(&mut widths, 1, 4, &mut deficit); // Ctab
    shrink(&mut widths, 3, 4, &mut deficit); // Warn

    TableLayout {
        widths,
        uuid_width: None,
    }
}

fn shrink(widths: &mut [usize], index: usize, minimum: usize, deficit: &mut usize) {
    let reduction = widths[index].saturating_sub(minimum).min(*deficit);
    widths[index] -= reduction;
    *deficit -= reduction;
}

/// Truncate from the end to `max_width` display cells, appending `…`.
pub fn truncate_end(text: &str, max_width: usize) -> String {
    if text.chars().count() <= max_width {
        return text.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return ELLIPSIS.to_string();
    }
    let mut out: String = text.chars().take(max_width - 1).collect();
    out.push(ELLIPSIS);
    out
}

/// Middle-clip to `max_width` display cells with `…`.
pub fn truncate_middle(text: &str, max_width: usize) -> String {
    let len = text.chars().count();
    if len <= max_width {
        return text.to_string();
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
    let tail_start = len - tail;
    let head_part: String = text.chars().take(head).collect();
    let tail_part: String = text.chars().skip(tail_start).collect();
    format!("{head_part}{ELLIPSIS}{tail_part}")
}

pub fn pad_right(text: &str, width: usize) -> String {
    let len = text.chars().count();
    let mut out = text.to_string();
    if len < width {
        out.push_str(&" ".repeat(width - len));
    }
    out
}

pub fn pad_left(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len < width {
        format!("{}{}", " ".repeat(width - len), text)
    } else {
        text.to_string()
    }
}

/// Shortened UUID: `8-char prefix + …`, or `(width-1)-char prefix + …`.
///
/// Returns `-` when no UUID is known. The caller omits the column entirely
/// when `max_width` is below [`UUID_MIN_WIDTH`].
pub fn uuid_display(uuid: Option<&str>, max_width: usize) -> String {
    let Some(uuid) = uuid.filter(|uuid| !uuid.is_empty()) else {
        return "-".to_string();
    };
    if max_width == 0 {
        return String::new();
    }
    let prefix_len = if max_width >= UUID_FULL_WIDTH {
        UUID_PREFIX_LEN
    } else {
        max_width.saturating_sub(1)
    };
    let mut out: String = uuid.chars().take(prefix_len).collect();
    out.push(ELLIPSIS);
    out
}

/// Shortened UUID, choosing a unique prefix when it fits in narrowed output.
pub fn uuid_display_with_peers(uuid: Option<&str>, max_width: usize, peers: &[&str]) -> String {
    let Some(uuid) = uuid.filter(|uuid| !uuid.is_empty()) else {
        return "-".to_string();
    };
    if max_width == 0 {
        return String::new();
    }
    let max_prefix = if max_width >= UUID_FULL_WIDTH {
        UUID_PREFIX_LEN
    } else {
        max_width.saturating_sub(1)
    };
    let prefix_len = if max_width >= UUID_FULL_WIDTH
        || max_prefix == 0
        || prefix_is_unique(uuid, max_prefix, peers)
    {
        max_prefix
    } else {
        shortest_unique_prefix_len(uuid, max_prefix, peers)
    };
    let mut out: String = uuid.chars().take(prefix_len).collect();
    out.push(ELLIPSIS);
    out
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
    let left_prefix: String = left.chars().take(len).collect();
    let right_prefix: String = right.chars().take(len).collect();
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
    fn uuid_is_prefix_plus_ellipsis_and_responsive() {
        let uuid = "3f2a9c1d-1234-5678-9abc-def012345678";
        assert_eq!(uuid_display(Some(uuid), 9), "3f2a9c1d…");
        assert_eq!(uuid_display(Some(uuid), 8), "3f2a9c1…");
        assert_eq!(uuid_display(Some(uuid), 5), "3f2a…");
        assert_eq!(uuid_display(None, 9), "-");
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

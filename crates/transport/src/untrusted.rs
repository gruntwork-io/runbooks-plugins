use std::path::Path;
use std::{fmt, iter};

/// The most characters a message shows of a value it quotes.
pub const MAX_QUOTED_CHARS: usize = 256;

/// The most characters of a path a message takes, before they are escaped.
/// More than [`MAX_QUOTED_CHARS`]: a path's end names its file, and a
/// temporary directory alone can take up much of a quoted value's limit.
const MAX_PATH_CHARS: usize = 1024;

/// `text` as `{:?}` shows it. Past `max_chars` characters between the
/// quotes, the rest is cut and `…` added. For a value from outside the
/// plugin inside a message.
#[must_use]
pub fn quoted(text: &str, max_chars: usize) -> String {
    let mut shown = text.chars().flat_map(escaped);
    let mut quoted: String = iter::once('"')
        .chain(shown.by_ref().take(max_chars))
        .collect();
    if shown.next().is_some() {
        quoted.push('…');
    }
    quoted.push('"');
    quoted
}

/// The first `max` of `items` joined by `separator`, then how many more
/// there are. For a list from outside the plugin inside a message.
#[must_use]
pub fn listed(items: &[impl AsRef<str>], separator: &str, max: usize) -> String {
    let shown: Vec<&str> = items.iter().take(max).map(AsRef::as_ref).collect();
    let shown = shown.join(separator);
    match items.len().saturating_sub(max) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// `path` for a message, cut to its first 1024 characters.
///
/// Each character a terminal would act on is escaped. Its separators and
/// quotes stay as they are, so a Windows path reads as one.
#[must_use]
pub fn shown_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    let mut shown = String::new();
    for c in path.chars().take(MAX_PATH_CHARS) {
        if matches!(c, '\\' | '"' | '\'') {
            shown.push(c);
        } else {
            shown.extend(c.escape_debug());
        }
    }
    if path.chars().nth(MAX_PATH_CHARS).is_some() {
        shown.push('…');
    }
    shown
}

/// `c` as `{:?}` shows it in a string: as [`char::escape_debug`] does, but
/// `'` without its backslash.
fn escaped(c: char) -> impl Iterator<Item = char> {
    c.escape_debug().skip(usize::from(c == '\''))
}

/// Most characters in a [`DisplayName`].
const MAX_NAME_CHARS: usize = 256;

/// A name from outside the plugin, fit to show as itself.
///
/// Control characters (Cc) are dropped, and it has at most 256 characters,
/// ending in `…` when cut. Format characters (Cf) such as U+202E stay, for
/// whoever shows the name to mark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayName(String);

impl DisplayName {
    /// `raw` fit to show, or `None` when it holds nothing but control
    /// characters.
    #[must_use]
    pub fn new(raw: &str) -> Option<Self> {
        let mut shown = raw.chars().filter(|c| !c.is_control());
        let mut name: String = shown.by_ref().take(MAX_NAME_CHARS).collect();
        if shown.next().is_some() {
            name.pop();
            name.push('…');
        }
        (!name.is_empty()).then_some(Self(name))
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{DisplayName, listed, quoted, shown_path};

    #[test]
    fn a_path_is_shown_whole_up_to_1024_characters_with_controls_escaped() {
        let whole = format!("/abs/{}", "é".repeat(1019));
        assert_eq!(shown_path(Path::new(&whole)), whole);
        assert_eq!(
            shown_path(Path::new(&format!("{whole}é"))),
            format!("{whole}…")
        );
        assert_eq!(
            shown_path(Path::new("C:\\a \"b\" 'c'\u{1b}[2J\n\u{202e}")),
            "C:\\a \"b\" 'c'\\u{1b}[2J\\n\\u{202e}"
        );
    }

    #[test]
    fn a_list_names_its_first_items_and_counts_the_rest() {
        let none: [&str; 0] = [];
        assert_eq!(listed(&none, ", ", 2), "");
        assert_eq!(listed(&["a", "b"], ", ", 2), "a, b");
        assert_eq!(listed(&["a", "b", "c", "d"], "; ", 2), "a; b and 2 more");
    }

    #[test]
    fn a_quoted_value_escapes_what_a_terminal_acts_on_and_is_cut_to_fit() {
        assert_eq!(quoted("", 8), "\"\"");
        assert_eq!(quoted("run 'az login'", 64), "\"run 'az login'\"");
        assert_eq!(quoted("o'brien", 64), "\"o'brien\"");
        assert_eq!(
            quoted("a\u{1b}[31m\n\u{202e}\"\\", 64),
            r#""a\u{1b}[31m\n\u{202e}\"\\""#
        );
        assert_eq!(quoted("résumé", 6), "\"résumé\"");
        assert_eq!(quoted("résumés", 6), "\"résumé…\"");
        assert_eq!(quoted("\n", 1), "\"\\…\"");
        for text in [
            "\u{301}e\u{301}",
            "\r\t\0\u{7f}\u{85}\u{200b}\u{feff}\u{e000}\u{378}\u{10ffff}",
            "\u{ff9e}日本語🙂",
        ] {
            assert_eq!(quoted(text, usize::MAX), format!("{text:?}"));
        }
    }

    #[test]
    fn a_display_name_drops_control_characters_and_is_cut_to_fit() {
        let shown = |raw: &str| DisplayName::new(raw).map(|name| name.to_string());
        let fits = "é".repeat(256);
        let cut = format!("{}…", "é".repeat(255));
        assert_eq!(
            shown("Con\u{1b}[31mto\u{85}so\n").as_deref(),
            Some("Con[31mtoso")
        );
        assert_eq!(shown("a\u{202e}b").as_deref(), Some("a\u{202e}b"));
        assert_eq!(shown(&fits), Some(fits.clone()));
        assert_eq!(shown(&format!("{fits}é")), Some(cut));
        assert_eq!(shown("\u{1b}\n"), None);
        assert_eq!(shown(""), None);
    }
}

use std::fmt;

/// The most characters a message shows of a value it quotes.
pub const MAX_QUOTED_CHARS: usize = 256;

/// `text` quoted and escaped as [`str::escape_debug`] escapes it, cut to
/// `max_chars` escaped characters, ending in `…` when cut. For a value
/// from outside the plugin inside a message.
#[must_use]
pub fn quoted(text: &str, max_chars: usize) -> String {
    let mut chars = text.escape_debug();
    let head: String = chars.by_ref().take(max_chars).collect();
    let cut = if chars.next().is_some() { "…" } else { "" };
    format!("\"{head}{cut}\"")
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
    use super::{DisplayName, quoted};

    #[test]
    fn a_quoted_value_escapes_what_a_terminal_acts_on_and_is_cut_to_fit() {
        assert_eq!(quoted("", 8), "\"\"");
        assert_eq!(
            quoted("a\u{1b}[31m\n\u{202e}\"\\", 64),
            r#""a\u{1b}[31m\n\u{202e}\"\\""#
        );
        assert_eq!(quoted("résumé", 6), "\"résumé\"");
        assert_eq!(quoted("résumés", 6), "\"résumé…\"");
        assert_eq!(quoted("\n", 1), "\"\\…\"");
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

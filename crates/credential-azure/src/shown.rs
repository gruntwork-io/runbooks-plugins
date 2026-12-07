//! What an error shows of a value the app, a block's author or a template
//! may have put anything in.

use std::path::Path;

/// The most characters of a value an error quotes.
pub(crate) const QUOTED_CHARS: usize = 64;

/// The most characters of a path an error shows: a path's end names its
/// file, and a temporary directory alone can run past [`QUOTED_CHARS`].
const PATH_CHARS: usize = 1024;

/// The most items an error lists.
pub(crate) const LISTED_ITEMS: usize = 10;

/// `path` cut to its first [`PATH_CHARS`] characters, with each character
/// a terminal would act on escaped. Its separators stay as they are, so a
/// Windows path reads as one.
pub(crate) fn shown_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    let mut shown = String::new();
    for c in path.chars().take(PATH_CHARS) {
        if matches!(c, '\\' | '"' | '\'') {
            shown.push(c);
        } else {
            shown.extend(c.escape_debug());
        }
    }
    if path.chars().nth(PATH_CHARS).is_some() {
        shown.push('…');
    }
    shown
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use runbooks_plugin_transport::{listed, quoted};

    use super::{LISTED_ITEMS, QUOTED_CHARS, shown_path};

    #[test]
    fn a_value_is_quoted_whole_up_to_64_characters() {
        let whole = "é".repeat(64);
        assert_eq!(quoted(&whole, QUOTED_CHARS), format!("\"{whole}\""));
        assert_eq!(
            quoted(&format!("{whole}é"), QUOTED_CHARS),
            format!("\"{whole}…\"")
        );
    }

    #[test]
    fn a_path_is_shown_whole_up_to_1024_characters_with_controls_escaped() {
        let whole = format!("/abs/{}", "é".repeat(1019));
        assert_eq!(shown_path(Path::new(&whole)), whole);
        assert_eq!(
            shown_path(Path::new(&format!("{whole}é"))),
            format!("{whole}…")
        );
        assert_eq!(
            shown_path(Path::new("C:\\a \"b\"\u{1b}[2J\n\u{202e}")),
            "C:\\a \"b\"\\u{1b}[2J\\n\\u{202e}"
        );
    }

    #[test]
    fn a_list_shows_its_first_10_items_and_counts_the_rest() {
        let items = |count: usize| -> Vec<String> { (1..=count).map(|n| n.to_string()).collect() };
        let ten = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10";
        assert_eq!(listed(&items(10), ", ", LISTED_ITEMS), ten);
        assert_eq!(
            listed(&items(11), ", ", LISTED_ITEMS),
            format!("{ten} and 1 more")
        );
    }
}

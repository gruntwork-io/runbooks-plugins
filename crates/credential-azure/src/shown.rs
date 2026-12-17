//! What an error shows of a value the app, a block's author or a template
//! may have put anything in.

/// The most characters of a value an error quotes.
pub(crate) const QUOTED_CHARS: usize = 64;

/// The most items an error lists.
pub(crate) const LISTED_ITEMS: usize = 10;

#[cfg(test)]
mod tests {
    use runbooks_plugin_transport::{listed, quoted};

    use super::{LISTED_ITEMS, QUOTED_CHARS};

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

//! What an error shows of a value the app, a block's author or a template
//! may have put anything in.

/// The most characters of a value an error quotes.
pub(crate) const QUOTED_CHARS: usize = 64;

#[cfg(test)]
mod tests {
    use runbooks_plugin_transport::quoted;

    use super::QUOTED_CHARS;

    #[test]
    fn a_value_is_quoted_whole_up_to_64_characters() {
        let whole = "é".repeat(64);
        assert_eq!(quoted(&whole, QUOTED_CHARS), format!("\"{whole}\""));
        assert_eq!(
            quoted(&format!("{whole}é"), QUOTED_CHARS),
            format!("\"{whole}…\"")
        );
    }
}

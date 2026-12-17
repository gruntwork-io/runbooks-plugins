use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

/// A string of at most `N` characters: a schema string whose `maxLength` is
/// `N`, such as a `reachParams` id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MaxChars<const N: usize>(String);

impl<const N: usize> MaxChars<N> {
    /// The string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const N: usize> TryFrom<String> for MaxChars<N> {
    type Error = TooLong;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.chars().count() > N {
            return Err(TooLong { max: N });
        }
        Ok(Self(value))
    }
}

impl<const N: usize> From<MaxChars<N>> for String {
    fn from(value: MaxChars<N>) -> Self {
        value.0
    }
}

/// A string longer than its [`MaxChars`] allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong {
    max: usize,
}

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "longer than {} characters", self.max)
    }
}

impl Error for TooLong {}

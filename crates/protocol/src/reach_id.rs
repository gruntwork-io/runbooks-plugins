use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The schema's `maxLength`.
const MAX_CHARS: usize = 256;

/// An id `reach` is asked about, as `reachParams.ids` holds it: at most 256
/// characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReachId(String);

impl ReachId {
    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReachId {
    type Error = ReachIdTooLong;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.chars().count() > MAX_CHARS {
            return Err(ReachIdTooLong);
        }
        Ok(Self(value))
    }
}

impl From<ReachId> for String {
    fn from(value: ReachId) -> Self {
        value.0
    }
}

/// A reach id longer than 256 characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReachIdTooLong;

impl fmt::Display for ReachIdTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "longer than {MAX_CHARS} characters")
    }
}

impl Error for ReachIdTooLong {}

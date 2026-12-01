use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The schema's `maxLength`.
const MAX_CHARS: usize = 1024;

/// What the person typed at a level that takes a typed target, as
/// `targetsParams.typed`: at most 1024 characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TypedTarget(String);

impl TryFrom<String> for TypedTarget {
    type Error = TypedTargetTooLong;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.chars().count() > MAX_CHARS {
            return Err(TypedTargetTooLong);
        }
        Ok(Self(value))
    }
}

impl From<TypedTarget> for String {
    fn from(value: TypedTarget) -> Self {
        value.0
    }
}

/// A typed target longer than 1024 characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypedTargetTooLong;

impl fmt::Display for TypedTargetTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "longer than {MAX_CHARS} characters")
    }
}

impl Error for TypedTargetTooLong {}

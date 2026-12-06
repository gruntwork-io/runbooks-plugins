//! The Runbooks plugin protocol: its version, and Rust types generated from
//! the JSON Schemas in `schema/`. [`base`] is the transport every plugin
//! kind shares; [`credential`] is the credential kind.

mod reach_id;
mod timestamp;
mod typed_target;

pub use reach_id::{ReachId, ReachIdTooLong};
pub use timestamp::Timestamp;
pub use typed_target::{TypedTarget, TypedTargetTooLong};

/// The generated types' public fields hold `serde_json::Map` and `Value`.
/// Re-exported so callers name them at the version these types use.
pub use serde_json;

/// The protocol version these types describe. A plugin answers `configure`
/// with any other version with error kind `unsupportedProtocolVersion`.
pub const PROTOCOL_VERSION: &str = "1";

/// The value of every message's `jsonrpc` member.
pub const JSONRPC_VERSION: &str = "2.0";

#[expect(
    missing_docs,
    unused_qualifications,
    clippy::if_not_else,
    clippy::needless_raw_strings,
    reason = "typify's output, generated from schema/base.schema.json, can't be edited"
)]
pub mod base {
    //! The transport every plugin kind shares, from `schema/base.schema.json`.

    include!(concat!(env!("OUT_DIR"), "/base.rs"));

    impl RpcErrorCode {
        /// Every error kind except `invalidParams`.
        pub const SERVER_ERROR: Self = Self(-32000);
        /// Kind `invalidParams`.
        pub const INVALID_PARAMS: Self = Self(-32602);
        /// A line that is not a request. Kind `invalidParams`.
        pub const INVALID_REQUEST: Self = Self(-32600);
        /// A method the plugin does not have. Kind `invalidParams`.
        pub const METHOD_NOT_FOUND: Self = Self(-32601);
        /// A line that is not JSON. Kind `invalidParams`.
        pub const PARSE_ERROR: Self = Self(-32700);
    }
}

#[expect(
    missing_docs,
    unused_qualifications,
    clippy::implicit_hasher,
    clippy::needless_raw_strings,
    reason = "typify's output, generated from schema/credential.schema.json, can't be edited"
)]
pub mod credential {
    //! The credential kind, from `schema/credential.schema.json`.

    include!(concat!(env!("OUT_DIR"), "/credential.rs"));

    impl DetectResult {
        /// A credential found in `source` that matches the pins and meets the
        /// requirements.
        pub fn found(identity: Identity, source: impl Into<String>) -> Self {
            Self::Variant0 {
                found: true.into(),
                identity,
                source: source.into(),
            }
        }

        /// No source held a credential that matches.
        #[must_use]
        pub fn not_found() -> Self {
            Self::Variant1 {
                found: false.into(),
            }
        }
    }

    /// What an [`EnvValue`] holds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EnvValueKind {
        /// Neither a secret nor a file.
        Plain,
        /// A secret.
        Sensitive,
        /// The absolute path of a file or folder under `stateDir` that only
        /// its owner can read.
        File,
    }

    impl EnvValue {
        /// The value `name` takes in what `to` names.
        pub fn new(
            name: impl Into<String>,
            value: impl Into<String>,
            kind: EnvValueKind,
            to: Vec<EnvValueToItem>,
        ) -> Self {
            Self {
                file: kind == EnvValueKind::File,
                name: name.into(),
                sensitive: kind == EnvValueKind::Sensitive,
                to,
                value: value.into(),
            }
        }
    }
}

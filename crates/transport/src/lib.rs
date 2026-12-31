//! The plugin's side of the Runbooks plugin transport: the JSON-RPC 2.0 loop
//! every credential binary runs, so none writes its own. A binary implements
//! [`CredentialPlugin`] and calls [`serve_stdio`].
//!
//! - One JSON object per line. Requests arrive on standard input; responses
//!   and notifications leave on standard output, and nothing else does. Logs
//!   go to standard error.
//! - `configure` comes first: any other call before one has succeeded gets
//!   error kind `notConfigured`. A `configure` for a protocol version other
//!   than [`PROTOCOL_VERSION`](runbooks_plugin_protocol::PROTOCOL_VERSION)
//!   gets `unsupportedProtocolVersion`. One whose `stateDir` is not absolute,
//!   or whose `proxy` is not an http or https URL with a host, gets
//!   `invalidParams` before the plugin sees it. One the plugin answers with
//!   a choice list named twice, named "" or named as a level, or with a field
//!   of over 1000 choices, gets `internal` and configures nothing.
//! - Configures run one at a time. Once one has succeeded, a later one with
//!   other params gets `invalidParams`; one with the same params is answered
//!   by the plugin again.
//! - A call that names a level, sign-in method, field or choice list the
//!   first successful `configure` did not declare gets `invalidParams` before
//!   the plugin sees it. So does `typed` at a level without it, null in
//!   `select` at a level that is not optional, a `select` that names no
//!   level, and `reach` or `signInTo` at a level without `reach`.
//! - A `choices` answer of over 1000 choices is replaced by error kind
//!   `internal`.
//! - A call still running a second before the app's limit on its method,
//!   from `configure`'s `callTimeoutsMillis`, is cancelled and gets error
//!   kind `timedOut`. A `configure` is held to the limit it brings.
//! - Errors carry their kind in `data.kind`. A line that is not a request
//!   gets its JSON-RPC error code with kind `invalidParams`, and the next line
//!   is read. Unknown fields are ignored.
//! - Closing standard input stops the loop and cancels every call in flight.
//!   That is how a sign-in is cancelled.
//! - Only `env` returns secret values. The transport's own error messages
//!   repeat nothing from a request but a number, or a name that is an
//!   identifier of at most 64 bytes.
//!
//! The `conformance` feature adds `conformance::check`: the rules every
//! credential plugin keeps alike, which each plugin runs against its binary.

mod configure;
#[cfg(feature = "conformance")]
pub mod conformance;
mod declared;
mod error;
mod line;
mod owner_only;
mod plugin;
mod serve;
mod untrusted;
mod wire;

pub use configure::{read_ca_bundle, refused_proxy, unusable_ca_bundle};
pub use error::{PluginError, ServeError, shown_name};
pub use owner_only::{OwnerOnly, OwnerOnlyError, PathKind};
pub use plugin::{CredentialPlugin, Prompts};
pub use serve::{ANSWER_BEFORE_LIMIT, MAX_LINE_BYTES, serve, serve_stdio};
pub use untrusted::{DisplayName, MAX_QUOTED_CHARS, listed, quoted, shown_path};

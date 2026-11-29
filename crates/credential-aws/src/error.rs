//! The protocol errors the plugin answers with. Each message says what to do
//! and never repeats a secret: the values it shows are regions, account ids,
//! ARNs, names, and AWS's own error codes and messages.

use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;

use crate::aws::{AwsError, AwsErrorKind};
use crate::credential::WebIdentity;

/// Kind `invalidParams`: the call named something the plugin does not have.
pub(crate) fn invalid_params(error: &impl ToString) -> PluginError {
    PluginError::new(ErrorKind::InvalidParams, error.to_string())
}

/// An AWS call that failed while the plugin was `doing` something, such as
/// "checking the credentials in us-east-1".
pub(crate) fn aws(error: &AwsError, doing: &str) -> PluginError {
    let AwsError {
        service,
        kind,
        detail,
    } = error;
    let (kind, message) = match kind {
        AwsErrorKind::Refused => (
            ErrorKind::AccessDenied,
            format!(
                "AWS {service} refused the credentials while {doing} ({detail}): check them, or sign in again"
            ),
        ),
        AwsErrorKind::Expired => (
            ErrorKind::Expired,
            format!("the credentials have expired ({detail}): sign in again"),
        ),
        AwsErrorKind::NotFound => (
            ErrorKind::AccessDenied,
            format!(
                "AWS {service} has no such account or role for you while {doing} ({detail}): check that you are assigned it"
            ),
        ),
        AwsErrorKind::Unavailable => (
            ErrorKind::Network,
            format!(
                "AWS {service} could not answer while {doing} ({detail}): try again in a moment"
            ),
        ),
        AwsErrorKind::Network => (
            ErrorKind::Network,
            format!(
                "could not reach AWS {service} while {doing} ({detail}): check the network connection and proxy"
            ),
        ),
        AwsErrorKind::TimedOut => (
            ErrorKind::TimedOut,
            format!(
                "AWS {service} did not answer in time while {doing} ({detail}): check the network connection and try again"
            ),
        ),
        AwsErrorKind::Tls => (
            ErrorKind::TlsError,
            format!(
                "the TLS connection to AWS {service} failed while {doing} ({detail}): if a proxy inspects TLS, give Runbooks its CA certificate"
            ),
        ),
        AwsErrorKind::Unexpected => (
            ErrorKind::Internal,
            format!("AWS {service} answered unexpectedly while {doing}: {detail}"),
        ),
    };
    PluginError::new(kind, message)
}

/// STS failing `web`'s `AssumeRoleWithWebIdentity`. Signing in again reads
/// the same file, so an expired or refused token's error names it.
pub(crate) fn web_identity(error: &AwsError, web: &WebIdentity, doing: &str) -> PluginError {
    let detail = &error.detail;
    let file = format!("{} {}", web.setting(), web.token_file().display());
    match error.kind {
        AwsErrorKind::Expired => PluginError::new(
            ErrorKind::Expired,
            format!(
                "{file}: the token has expired ({detail}): write a new token there, then sign in again"
            ),
        ),
        AwsErrorKind::Refused => PluginError::new(
            ErrorKind::AccessDenied,
            format!(
                "{file}: AWS STS refused the token while {doing} ({detail}): write a new token there, or check that the role's trust policy accepts its claims"
            ),
        ),
        AwsErrorKind::NotFound
        | AwsErrorKind::Unavailable
        | AwsErrorKind::Network
        | AwsErrorKind::TimedOut
        | AwsErrorKind::Tls
        | AwsErrorKind::Unexpected => aws(error, doing),
    }
}

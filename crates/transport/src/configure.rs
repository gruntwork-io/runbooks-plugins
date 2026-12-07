//! The `configure` params every plugin reads alike.

use std::path::Path;

use runbooks_plugin_protocol::credential::{ConfigureParams, ErrorKind};

use crate::PluginError;

/// Refuses a `stateDir` that is not absolute, and a `proxy` that is not an
/// http or https URL with a host.
pub(crate) fn check(params: &ConfigureParams) -> Result<(), PluginError> {
    if !Path::new(&params.state_dir).is_absolute() {
        return Err(PluginError::new(
            ErrorKind::InvalidParams,
            format!(
                "stateDir must be an absolute path, not {:?}",
                params.state_dir
            ),
        ));
    }
    match params.proxy.as_deref() {
        Some(proxy) if proxy_host(proxy).is_none() => Err(refused_proxy()),
        Some(_) | None => Ok(()),
    }
}

/// The error for a `proxy` that is not an http or https URL with a host,
/// or that an HTTP client refused. It never shows the proxy, which may hold
/// a password.
#[must_use]
pub fn refused_proxy() -> PluginError {
    PluginError::new(
        ErrorKind::InvalidParams,
        "proxy is not an http or https proxy URL",
    )
}

/// The host of `url`, if it is an http or https URL with one.
fn proxy_host(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_user, host)| host);
    let host = match host_and_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once(']')?.0,
        None => host_and_port.split(':').next()?,
    };
    (!host.is_empty()).then_some(host)
}

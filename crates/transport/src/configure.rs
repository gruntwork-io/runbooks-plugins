//! The `configure` params every plugin reads alike.

use std::io;
use std::path::Path;

use runbooks_plugin_protocol::credential::{ConfigureParams, ErrorKind};
use tokio::fs;
use tokio::io::AsyncReadExt as _;

use crate::PluginError;

/// The most bytes a `caBundleFile` may hold.
const MAX_CA_BUNDLE_BYTES: usize = 1024 * 1024;

/// The line that begins a PEM certificate (RFC 7468).
const PEM_CERTIFICATE: &[u8] = b"-----BEGIN CERTIFICATE-----";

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

/// The bytes of the `caBundleFile` at `path`, for the plugin's HTTP client
/// to parse.
///
/// # Errors
///
/// `invalidParams` naming `path` when it is not a regular file, cannot be
/// read, holds more than 1 MiB, or has no line that begins a PEM
/// certificate.
pub async fn read_ca_bundle(path: &Path) -> Result<Vec<u8>, PluginError> {
    let limit = MAX_CA_BUNDLE_BYTES;
    let refused = |why: &str| ca_bundle_refused(path, why);
    let unreadable = |error: io::Error| refused(&format!("could not be read: {}", error.kind()));
    let unopened = |error: io::Error| {
        if error.kind() == io::ErrorKind::NotFound {
            refused("does not exist")
        } else {
            unreadable(error)
        }
    };
    // Opening a FIFO would wait for a writer.
    if !fs::metadata(path).await.map_err(unopened)?.is_file() {
        return Err(refused(
            "is a directory, FIFO, socket or device, not a regular file",
        ));
    }
    let mut pem = Vec::new();
    fs::File::open(path)
        .await
        .map_err(unopened)?
        .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut pem)
        .await
        .map_err(unreadable)?;
    if pem.len() > limit {
        return Err(refused(&format!("is larger than {limit} bytes")));
    }
    if !pem
        .split(|byte| *byte == b'\n')
        .any(|line| line.trim_ascii_end() == PEM_CERTIFICATE)
    {
        return Err(refused("holds no PEM certificate"));
    }
    Ok(pem)
}

/// The error for the `caBundleFile` at `path` when the plugin's HTTP client
/// cannot parse a certificate in it.
#[must_use]
pub fn unusable_ca_bundle(path: &Path) -> PluginError {
    ca_bundle_refused(path, "holds a certificate that does not parse")
}

fn ca_bundle_refused(path: &Path, why: &str) -> PluginError {
    PluginError::new(
        ErrorKind::InvalidParams,
        format!("caBundleFile {} {why}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;

    use runbooks_plugin_protocol::credential::ErrorKind;

    use super::read_ca_bundle;

    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";

    #[tokio::test]
    async fn a_ca_bundle_is_its_bytes_up_to_1_mib() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ca.pem");
        let mut pem = [b"# Autorit\xe9\r\n".as_slice(), BEGIN, b"\r\n"].concat();
        pem.resize(1024 * 1024, b'A');
        fs::write(&path, &pem)?;
        assert_eq!(read_ca_bundle(&path).await?, pem);

        pem.push(b'A');
        fs::write(&path, &pem)?;
        let refused = read_ca_bundle(&path).await.err();
        assert_eq!(
            refused.map(|error| (error.kind(), error.message().to_owned())),
            Some((
                ErrorKind::InvalidParams,
                format!(
                    "caBundleFile {} is larger than 1048576 bytes",
                    path.display()
                )
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_ca_bundle_that_is_no_file_or_begins_no_certificate_is_refused()
    -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let indented = dir.path().join("indented.pem");
        fs::write(&indented, [b"x".as_slice(), BEGIN, b"\n"].concat())?;
        let empty = dir.path().join("empty.pem");
        fs::write(&empty, "")?;
        let missing = dir.path().join("missing.pem");
        for (path, why) in [
            (missing.as_path(), "does not exist"),
            (
                dir.path(),
                "is a directory, FIFO, socket or device, not a regular file",
            ),
            (indented.as_path(), "holds no PEM certificate"),
            (empty.as_path(), "holds no PEM certificate"),
        ] {
            let refused = read_ca_bundle(path).await.err();
            assert_eq!(
                refused.map(|error| (error.kind(), error.message().to_owned())),
                Some((
                    ErrorKind::InvalidParams,
                    format!("caBundleFile {} {why}", path.display())
                ))
            );
        }
        Ok(())
    }
}

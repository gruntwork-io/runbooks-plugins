//! `configure`'s CA bundle.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Certificate;
use runbooks_plugin_transport::{PluginError, read_ca_bundle, unusable_ca_bundle};

/// The base64 characters on each line of a PEM certificate (RFC 7468).
const PEM_LINE: usize = 64;

/// A CA bundle that holds at least one certificate.
pub(crate) struct CaBundle {
    /// The file's bytes.
    pub(crate) pem: Vec<u8>,
    pub(crate) certificates: Vec<Certificate>,
}

impl CaBundle {
    /// The bundle in `path`.
    ///
    /// # Errors
    ///
    /// `invalidParams` naming `path` when the transport refuses it, or a
    /// certificate in it does not parse.
    pub(crate) async fn read(path: &Path) -> Result<Self, PluginError> {
        let pem = read_ca_bundle(path).await?;
        let certificates =
            Certificate::from_pem_bundle(&pem).map_err(|_unparsed| unusable_ca_bundle(path))?;
        Ok(Self { pem, certificates })
    }
}

/// `roots` as PEM certificates, followed by `pem`.
pub(crate) fn after_roots(roots: &[impl AsRef<[u8]>], pem: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for root in roots {
        out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in STANDARD.encode(root).as_bytes().chunks(PEM_LINE) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        out.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    out.extend_from_slice(pem);
    out
}

#[cfg(all(test, unix))]
mod tests {
    use std::error::Error;

    use runbooks_plugin_protocol::credential::ErrorKind;

    use super::CaBundle;

    #[tokio::test]
    async fn a_ca_bundle_must_be_or_link_to_a_regular_file() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("ca.pem");
        crate::fifo::make(&fifo)?;
        let within = std::time::Duration::from_secs(5);
        let read = crate::fifo::answer(&fifo, within, CaBundle::read(&fifo)).await?;
        assert!(
            matches!(&read, Some(Err(e)) if e.kind() == ErrorKind::InvalidParams && e.message().contains("FIFO"))
        );

        // Read through the link, the file holds no certificate.
        let file = dir.path().join("bundle");
        std::fs::write(&file, "pem")?;
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&file, &link)?;
        let read = CaBundle::read(&link).await;
        assert!(matches!(&read, Err(e) if e.message().ends_with("holds no PEM certificate")));
        Ok(())
    }
}

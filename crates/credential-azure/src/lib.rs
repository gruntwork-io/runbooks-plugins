//! `runbooks-credential-azure`: the credential plugin for Runbooks'
//! `AzureAuth` block. It signs in through the Azure CLI (a person, or a
//! service principal with a secret or a certificate), lets the person
//! choose a tenant and subscription, checks required roles, and hands a run
//! the variables that `az`, `azurerm`, `azuread` and `azapi` read.
//!
//! Its `location` choice list holds the chosen subscription's physical
//! regions, ordered by display name. A tenant-level choice gets
//! `invalidParams`. A sign-out, or a sign-in that replaces the login, stops a
//! running list, which answers `cancelled`.
//!
//! `main` reads the process environment once into a [`host::Host`], finds
//! `az`, and serves [`AzurePlugin`] on standard input and output. Every
//! `az` call goes through [`az::Az`], so tests run the plugin without it.

pub mod az;
mod ca_bundle;
mod choose;
pub mod claims;
pub mod cloud;
mod describe;
#[cfg(all(test, unix))]
mod fifo;
pub mod host;
pub mod id_token;
pub mod ids;
mod params;
mod plugin;
pub mod process_tree;
mod roles;
pub mod service_principal;
mod session;
mod shown;
mod state_dir;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ca_bundle::CaBundle;
use id_token::IdTokens;
pub use params::MAX_REACH_IDS;
pub use plugin::{AzurePlugin, Connect, Network, REACH_AT_ONCE, REACH_WITHIN};
use process_tree::Killer;
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use rustls_native_certs::CertificateResult;

/// Why a path the plugin reads is refused before it is opened: opening a
/// FIFO would wait for a writer.
const NOT_A_FILE: &str = "is a directory, FIFO, socket or device, not a regular file";

/// Writes `message` to standard error, the protocol's log.
fn log(message: fmt::Arguments<'_>) {
    match writeln!(io::stderr().lock(), "runbooks-credential-azure: {message}") {
        // A log line standard error cannot take has nowhere else to go.
        Ok(()) | Err(_) => {}
    }
}

/// The `az` `main` found on `PATH`, if any, run with the host's environment.
#[derive(Clone)]
pub struct InstalledAz {
    program: Option<PathBuf>,
    env: Vec<(OsString, OsString)>,
    killer: Killer,
    roots: fn() -> CertificateResult,
}

/// The environment's names only: its values may hold the person's secrets.
impl fmt::Debug for InstalledAz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstalledAz")
            .field("program", &self.program)
            .field(
                "env",
                &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .field("killer", &self.killer)
            .finish_non_exhaustive()
    }
}

impl InstalledAz {
    /// `program`, if `main` found one, run with `env`, and ended with
    /// what it started by `killer`. `roots` reads the OS's trusted roots.
    #[must_use]
    pub const fn new(
        program: Option<PathBuf>,
        env: Vec<(OsString, OsString)>,
        killer: Killer,
        roots: fn() -> CertificateResult,
    ) -> Self {
        Self {
            program,
            env,
            killer,
            roots,
        }
    }

    /// The OS's roots, then `file`'s certificates.
    async fn trusted(&self, file: &Path) -> Result<Arc<[u8]>, PluginError> {
        let bundle = CaBundle::read(file).await?;
        let roots = tokio::task::spawn_blocking(self.roots)
            .await
            .map_err(|_panicked| {
                PluginError::new(ErrorKind::Internal, "reading the OS's trusted roots failed")
            })?;
        for error in &roots.errors {
            log(format_args!(
                "az trusts only the OS roots that could be read: {}",
                error.to_string().escape_debug()
            ));
        }
        Ok(ca_bundle::after_roots(&roots.certs, &bundle.pem).into())
    }
}

impl Connect for InstalledAz {
    type Az = az::AzCli;

    /// `az` reads its proxy and CA bundle from the variables Python's
    /// `requests` reads. `REQUESTS_CA_BUNDLE` overrides `requests`' own
    /// roots ([requests](https://requests.readthedocs.io/en/latest/user/advanced/#proxies)),
    /// so it holds the OS's roots as well as `caBundleFile`'s.
    async fn connect(&self, network: &Network) -> Result<az::AzCli, PluginError> {
        let mut env = self.env.clone();
        if let Some(proxy) = &network.proxy {
            env.push(("HTTPS_PROXY".into(), proxy.into()));
            env.push(("HTTP_PROXY".into(), proxy.into()));
        }
        let ca_bundle = match &network.ca_bundle_file {
            Some(file) => Some(self.trusted(file).await?),
            None => None,
        };
        Ok(az::AzCli::new(
            self.program.clone(),
            env,
            self.killer.clone(),
            IdTokens::new(network.ca_bundle_file.clone(), network.proxy.clone()),
            ca_bundle,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rustls_native_certs::CertificateResult;

    use super::InstalledAz;
    use crate::az::AzCli;
    use crate::id_token::IdTokens;
    use crate::process_tree::Killer;

    /// Both name the environment's variables and never show their values,
    /// nor the proxy.
    #[test]
    fn debug_shows_the_environments_names_but_not_its_values() {
        let program = Some(PathBuf::from("/usr/bin/az"));
        let env = vec![("ARM_CLIENT_SECRET".into(), "hunter2".into())];
        let proxy = Some("http://user:hunter2@proxy.example:3128".to_owned());
        let shown = [
            format!(
                "{:?}",
                InstalledAz::new(
                    program.clone(),
                    env.clone(),
                    Killer::ProcessGroup,
                    CertificateResult::default
                )
            ),
            format!(
                "{:?}",
                AzCli::new(
                    program,
                    env,
                    Killer::ProcessGroup,
                    IdTokens::new(None, proxy),
                    None
                )
            ),
        ];
        let fields =
            r#"program: Some("/usr/bin/az"), env: ["ARM_CLIENT_SECRET"], killer: ProcessGroup"#;
        assert_eq!(shown[0], format!("InstalledAz {{ {fields}, .. }}"));
        assert_eq!(
            shown[1],
            format!(
                r#"AzCli {{ {fields}, id_tokens: IdTokens {{ ca_bundle_file: None, proxy: Some("<set>"), timeout: 30s }}, .. }}"#
            )
        );
    }
}

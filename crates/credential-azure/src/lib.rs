//! `runbooks-credential-azure`: the credential plugin for Runbooks'
//! `AzureAuth` block. It signs in through the Azure CLI (a person, or a
//! service principal with a secret or a certificate), lets the person
//! choose a tenant and subscription, checks required roles, and hands a run
//! the variables that `az`, `azurerm`, `azuread` and `azapi` read.
//!
//! `main` reads the process environment once into a [`host::Host`], finds
//! `az`, and serves [`AzurePlugin`] on standard input and output. Every
//! `az` call goes through [`az::Az`], so tests run the plugin without it.

pub mod az;
mod choose;
pub mod claims;
mod describe;
pub mod host;
pub mod id_token;
pub mod ids;
mod params;
mod plugin;
pub mod process_tree;
mod roles;
pub mod service_principal;
mod session;
mod state_dir;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;

use id_token::IdTokens;
pub use plugin::{AzurePlugin, Connect, Network};
use process_tree::Killer;
use runbooks_plugin_transport::PluginError;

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
            .finish()
    }
}

impl InstalledAz {
    /// `program`, if `main` found one, run with `env`, and ended with
    /// what it started by `killer`.
    #[must_use]
    pub const fn new(
        program: Option<PathBuf>,
        env: Vec<(OsString, OsString)>,
        killer: Killer,
    ) -> Self {
        Self {
            program,
            env,
            killer,
        }
    }
}

impl Connect for InstalledAz {
    type Az = az::AzCli;

    /// `az` reads its CA bundle and proxy from the variables Python's
    /// `requests` reads.
    fn connect(&self, network: &Network) -> Result<az::AzCli, PluginError> {
        let mut env = self.env.clone();
        if let Some(bundle) = &network.ca_bundle_file {
            env.push(("REQUESTS_CA_BUNDLE".into(), bundle.into()));
        }
        if let Some(proxy) = &network.proxy {
            env.push(("HTTPS_PROXY".into(), proxy.into()));
            env.push(("HTTP_PROXY".into(), proxy.into()));
        }
        Ok(az::AzCli::new(
            self.program.clone(),
            env,
            self.killer.clone(),
            IdTokens::new(network.ca_bundle_file.clone(), network.proxy.clone()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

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
                InstalledAz::new(program.clone(), env.clone(), Killer::ProcessGroup)
            ),
            format!(
                "{:?}",
                AzCli::new(
                    program,
                    env,
                    Killer::ProcessGroup,
                    IdTokens::new(None, proxy)
                )
            ),
        ];
        let fields =
            r#"program: Some("/usr/bin/az"), env: ["ARM_CLIENT_SECRET"], killer: ProcessGroup"#;
        assert_eq!(shown[0], format!("InstalledAz {{ {fields} }}"));
        assert_eq!(
            shown[1],
            format!(
                r#"AzCli {{ {fields}, id_tokens: IdTokens {{ ca_bundle_file: None, proxy: Some("<set>"), timeout: 30s }} }}"#
            )
        );
    }
}

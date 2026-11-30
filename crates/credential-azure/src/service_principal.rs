//! A service principal: an app's client id in its tenant, with a client
//! secret, a PEM certificate or a federated token. It comes from `signIn`'s
//! fields, the environment, or an earlier block's outputs.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::ids::{ClientId, TenantRef};

/// A client secret or a federated token. It goes to `az` on standard input,
/// a client secret also to a run through `env`, and nowhere else: `Debug`
/// hides it and it has no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// `value`, kept out of `Debug`.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// The secret itself, for `az`'s standard input and `env`'s result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// `text` with every copy of the secret replaced, for a message made
    /// from what another program printed.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        if self.0.is_empty() {
            text.to_owned()
        } else {
            text.replace(&self.0, "<redacted>")
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// What a service principal signs in with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credential {
    /// A client secret.
    Secret(Secret),
    /// A PEM file holding the certificate and its private key.
    Certificate(PathBuf),
    /// A token from an identity provider that the app trusts through a
    /// federated credential.
    FederatedToken(FederatedToken),
}

/// Where a federated token comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FederatedToken {
    /// The token itself.
    Given(Secret),
    /// A file holding it, read at each sign-in.
    File(PathBuf),
}

/// An app that signs in as itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePrincipal {
    /// The app's client id.
    pub client_id: ClientId,
    /// The tenant it signs in to.
    pub tenant: TenantRef,
    /// Its secret, certificate or federated token.
    pub credential: Credential,
}

/// A service principal read from variables, and the subscription they name.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    /// The service principal.
    pub principal: ServicePrincipal,
    /// The subscription the variables name, trimmed: an id or a name.
    pub subscription: Option<String>,
    /// The family it was read from, with its prefix, as `CI_ARM_*`.
    pub variables: String,
}

/// A variable family.
#[derive(Clone, Copy)]
enum Family {
    /// `azurerm`'s.
    Arm,
    /// The Azure SDKs'.
    Azure,
}

impl Family {
    /// In the order they are read.
    const ALL: [Self; 2] = [Self::Arm, Self::Azure];

    const fn prefix(self) -> &'static str {
        match self {
            Self::Arm => "ARM_",
            Self::Azure => "AZURE_",
        }
    }

    /// azurerm's OIDC token, or azure-identity's `AZURE_FEDERATED_TOKEN_FILE`.
    fn federated_token(self, var: impl Fn(&str) -> Option<String>) -> Option<FederatedToken> {
        match self {
            Self::Arm => azurerm_oidc(var),
            Self::Azure => token_file(&var("FEDERATED_TOKEN_FILE")?),
        }
    }
}

/// `ARM_OIDC_TOKEN_FILE_PATH`, else `ARM_OIDC_TOKEN`, when `ARM_USE_OIDC` is
/// true to Go's `strconv.ParseBool`, as azurerm reads them.
fn azurerm_oidc(var: impl Fn(&str) -> Option<String>) -> Option<FederatedToken> {
    let enabled = var("USE_OIDC")
        .is_some_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"));
    if !enabled {
        return None;
    }
    let given = |token: String| FederatedToken::Given(Secret::new(token.trim().to_owned()));
    var("OIDC_TOKEN_FILE_PATH")
        .map_or_else(|| var("OIDC_TOKEN").map(given), |path| token_file(&path))
}

fn token_file(path: &str) -> Option<FederatedToken> {
    Some(PathBuf::from(path))
        .filter(|path| path.is_absolute())
        .map(FederatedToken::File)
}

/// The Azure CLI reads only PEM certificates, not PKCS#12 files.
#[must_use]
pub fn is_pkcs12(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pfx") || ext.eq_ignore_ascii_case("p12"))
}

/// What a PKCS#12 certificate's message says to do.
#[must_use]
pub fn pkcs12_message(path: &Path) -> String {
    format!(
        "The Azure CLI takes a PEM certificate, not {}. Convert it with openssl pkcs12 -in <file> -out <file>.pem -nodes.",
        path.display()
    )
}

/// A detection prefix: `CI_` reads `CI_ARM_CLIENT_ID` and so on.
#[must_use]
pub fn is_prefix(prefix: &str) -> bool {
    let mut bytes = prefix.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_uppercase())
        && prefix.ends_with('_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Each whole service principal: `ARM_`'s, then `AZURE_`'s unless it
/// repeats `ARM_`'s.
///
/// A whole one has a client id, a tenant, and a secret, a PEM certificate,
/// or a federated token. Each file is at an absolute path. `get` reads one
/// variable; `prefix` goes before every name.
pub fn from_vars(prefix: &str, get: impl Fn(&str) -> Option<String>) -> Vec<Found> {
    let mut found: Vec<Found> = Family::ALL
        .into_iter()
        .filter_map(|family| {
            let family_prefix = family.prefix();
            let var = |name: &str| {
                get(&format!("{prefix}{family_prefix}{name}"))
                    .filter(|value| !value.trim().is_empty())
            };
            let client_id = ClientId::parse(var("CLIENT_ID")?.trim())?;
            let tenant = TenantRef::parse(&var("TENANT_ID")?)?;
            let certificate = var("CLIENT_CERTIFICATE_PATH").map(PathBuf::from);
            let credential = match (var("CLIENT_SECRET"), certificate) {
                (Some(secret), _) => Credential::Secret(Secret::new(secret)),
                (None, Some(path)) if path.is_absolute() && !is_pkcs12(&path) => {
                    Credential::Certificate(path)
                }
                (None, Some(_)) => return None,
                (None, None) => Credential::FederatedToken(family.federated_token(var)?),
            };
            Some(Found {
                principal: ServicePrincipal {
                    client_id,
                    tenant,
                    credential,
                },
                subscription: var("SUBSCRIPTION_ID").map(|id| id.trim().to_owned()),
                variables: format!("{prefix}{family_prefix}*"),
            })
        })
        .collect();
    found.dedup_by(|later, first| {
        later.principal == first.principal && later.subscription == first.subscription
    });
    found
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use super::{Credential, FederatedToken, Secret, from_vars, is_pkcs12, is_prefix};

    const CLIENT: &str = "33333333-3333-4333-8333-333333333333";
    const TENANT: &str = "11111111-1111-4111-8111-111111111111";

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn reads_arm_first_then_azure_with_the_prefix() -> Result<(), Box<dyn std::error::Error>> {
        let env = vars(&[
            ("CI_AZURE_CLIENT_ID", CLIENT),
            ("CI_AZURE_TENANT_ID", TENANT),
            ("CI_AZURE_CLIENT_SECRET", "azure-secret"),
            ("CI_ARM_CLIENT_ID", CLIENT),
            ("CI_ARM_TENANT_ID", "contoso.onmicrosoft.com"),
            ("CI_ARM_CLIENT_SECRET", "arm-secret"),
            ("CI_ARM_SUBSCRIPTION_ID", " Prod "),
            ("ARM_CLIENT_SECRET", "unprefixed"),
        ]);
        let found = from_vars("CI_", |name| env.get(name).cloned());
        let [arm, azure] = found.as_slice() else {
            return Err(format!("both CI_ families are complete, yet found {found:?}").into());
        };
        assert_eq!(
            arm.principal.credential,
            Credential::Secret(Secret::new("arm-secret".to_owned()))
        );
        assert_eq!(arm.principal.tenant.as_str(), "contoso.onmicrosoft.com");
        assert_eq!(arm.subscription.as_deref(), Some("Prod"));
        assert_eq!(
            azure.principal.credential,
            Credential::Secret(Secret::new("azure-secret".to_owned()))
        );
        Ok(())
    }

    #[test]
    fn a_family_that_repeats_the_one_before_is_left_out() {
        let env = vars(&[
            ("ARM_CLIENT_ID", CLIENT),
            ("ARM_TENANT_ID", TENANT),
            ("ARM_CLIENT_SECRET", "s"),
            ("AZURE_CLIENT_ID", CLIENT),
            ("AZURE_TENANT_ID", TENANT),
            ("AZURE_CLIENT_SECRET", "s"),
        ]);
        assert_eq!(from_vars("", |name| env.get(name).cloned()).len(), 1);
    }

    #[test]
    fn an_incomplete_family_is_skipped() {
        let pem = if cfg!(windows) {
            r"C:\sp.pem"
        } else {
            "/sp.pem"
        };
        let env = vars(&[
            ("ARM_CLIENT_ID", CLIENT),
            ("ARM_TENANT_ID", TENANT),
            ("ARM_CLIENT_CERTIFICATE_PATH", "/sp.pfx"),
            ("AZURE_CLIENT_ID", CLIENT),
            ("AZURE_TENANT_ID", TENANT),
            ("AZURE_CLIENT_CERTIFICATE_PATH", pem),
        ]);
        let found = from_vars("", |name| env.get(name).cloned());
        let credentials: Vec<_> = found
            .into_iter()
            .map(|found| found.principal.credential)
            .collect();
        assert_eq!(credentials, [Credential::Certificate(pem.into())]);
        for missing in [
            vars(&[("ARM_CLIENT_ID", CLIENT), ("ARM_TENANT_ID", TENANT)]),
            vars(&[
                ("ARM_CLIENT_ID", "app"),
                ("ARM_TENANT_ID", TENANT),
                ("ARM_CLIENT_SECRET", "s"),
            ]),
            vars(&[
                ("ARM_CLIENT_ID", CLIENT),
                ("ARM_TENANT_ID", " "),
                ("ARM_CLIENT_SECRET", "s"),
            ]),
            vars(&[
                ("ARM_CLIENT_ID", CLIENT),
                ("ARM_TENANT_ID", TENANT),
                ("ARM_CLIENT_CERTIFICATE_PATH", "sp.pem"),
            ]),
        ] {
            assert!(
                from_vars("", |name| missing.get(name).cloned()).is_empty(),
                "{:?}",
                missing.keys()
            );
        }
    }

    #[test]
    fn a_federated_token_comes_from_arm_oidc_or_azure_federated_token_file() {
        fn arm<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
            [
                &[("ARM_CLIENT_ID", CLIENT), ("ARM_TENANT_ID", TENANT)][..],
                extra,
            ]
            .concat()
        }
        let file = if cfg!(windows) { r"C:\token" } else { "/token" };
        let given = |token: &str| {
            Credential::FederatedToken(FederatedToken::Given(Secret::new(token.to_owned())))
        };
        let in_file = Credential::FederatedToken(FederatedToken::File(file.into()));
        for (pairs, expected) in [
            (
                arm(&[("ARM_USE_OIDC", "true"), ("ARM_OIDC_TOKEN", " eyJ.t ")]),
                vec![given("eyJ.t")],
            ),
            (
                arm(&[
                    ("ARM_USE_OIDC", "1"),
                    ("ARM_OIDC_TOKEN", "eyJ.t"),
                    ("ARM_OIDC_TOKEN_FILE_PATH", file),
                ]),
                vec![in_file.clone()],
            ),
            (
                arm(&[
                    ("ARM_USE_OIDC", "True"),
                    ("ARM_CLIENT_SECRET", "s"),
                    ("ARM_OIDC_TOKEN", "eyJ.t"),
                ]),
                vec![Credential::Secret(Secret::new("s".to_owned()))],
            ),
            (arm(&[("ARM_OIDC_TOKEN", "eyJ.t")]), vec![]),
            (
                arm(&[("ARM_USE_OIDC", "yes"), ("ARM_OIDC_TOKEN", "eyJ.t")]),
                vec![],
            ),
            (
                arm(&[("ARM_USE_OIDC", "false"), ("ARM_OIDC_TOKEN", "eyJ.t")]),
                vec![],
            ),
            (
                arm(&[
                    ("ARM_USE_OIDC", "true"),
                    ("ARM_OIDC_TOKEN_FILE_PATH", "token"),
                ]),
                vec![],
            ),
            (
                vec![
                    ("AZURE_CLIENT_ID", CLIENT),
                    ("AZURE_TENANT_ID", TENANT),
                    ("AZURE_FEDERATED_TOKEN_FILE", file),
                ],
                vec![in_file],
            ),
        ] {
            let env = vars(&pairs);
            let found: Vec<Credential> = from_vars("", |name| env.get(name).cloned())
                .into_iter()
                .map(|found| found.principal.credential)
                .collect();
            assert_eq!(found, expected, "{pairs:?}");
        }
    }

    #[test]
    fn a_secret_never_shows_in_debug_and_is_redacted_from_text() {
        let secret = Secret::new("s3cr3t".to_owned());
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(
            secret.redact("bad s3cr3t, s3cr3t"),
            "bad <redacted>, <redacted>"
        );
        assert_eq!(Secret::new(String::new()).redact("text"), "text");
    }

    #[test]
    fn prefixes_and_pkcs12() {
        for prefix in ["CI_", "A_", "PROD2_X_"] {
            assert!(is_prefix(prefix), "{prefix}");
        }
        for prefix in ["", "_", "ci_", "CI", "1CI_", "C-I_"] {
            assert!(!is_prefix(prefix), "{prefix}");
        }
        assert!(is_pkcs12(Path::new("/a/sp.PFX")) && is_pkcs12(Path::new("sp.p12")));
        assert!(!is_pkcs12(Path::new("/a/sp.pem")));
    }
}

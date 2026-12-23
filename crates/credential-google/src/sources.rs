//! Detection from variables: the `env` source, with or without a prefix, and
//! the `values` an earlier block published. Both read the same names.

use std::collections::HashMap;

use crate::Secret;
use crate::api::ProjectId;
use crate::gcloud::{CONFIGURATION_VAR, ConfigurationName};
use crate::session::PROJECT_ID;

/// Credential variables, in precedence order.
const CREDENTIAL_VARS: [(&str, Shape); 4] = [
    ("GOOGLE_APPLICATION_CREDENTIALS", Shape::Path),
    ("GOOGLE_CREDENTIALS", Shape::Json),
    ("GOOGLE_OAUTH_ACCESS_TOKEN", Shape::Token),
    ("CLOUDSDK_AUTH_ACCESS_TOKEN", Shape::Token),
];
/// Project variables, in precedence order: gcloud's own wins.
const PROJECT_VARS: [&str; 4] = [
    "CLOUDSDK_CORE_PROJECT",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_PROJECT",
    "GCLOUD_PROJECT",
];
const REGION_VARS: [&str; 2] = ["CLOUDSDK_COMPUTE_REGION", "GOOGLE_CLOUD_REGION"];
const ZONE_VARS: [&str; 1] = ["CLOUDSDK_COMPUTE_ZONE"];

#[derive(Clone, Copy)]
enum Shape {
    Path,
    Json,
    Token,
}

/// A credential found in variables, with the settings found beside it.
#[derive(Debug)]
pub(crate) struct FoundVars {
    pub(crate) credential: VarCredential,
    /// The variable it was read from, prefix included.
    pub(crate) var: String,
    pub(crate) project: Option<ProjectId>,
    pub(crate) region: Option<String>,
    pub(crate) zone: Option<String>,
    /// The gcloud configuration a run's gcloud uses.
    pub(crate) configuration: Option<ConfigurationName>,
}

#[derive(Debug)]
pub(crate) enum VarCredential {
    /// The path of a credentials document.
    Path(String),
    Json(Secret),
    Token(Secret),
}

/// An `env` source's prefix, checked against the pattern every auth block
/// shares: upper case, digits and underscores, ending in an underscore.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Prefix(String);

impl Prefix {
    /// # Errors
    ///
    /// The prefix back, if it doesn't match `^[A-Z][A-Z0-9_]*_$`.
    pub(crate) fn parse(prefix: Option<String>) -> Result<Self, String> {
        let Some(prefix) = prefix.filter(|prefix| !prefix.is_empty()) else {
            return Ok(Self::default());
        };
        let bytes = prefix.as_bytes();
        let valid = bytes.first().is_some_and(u8::is_ascii_uppercase)
            && bytes.last() == Some(&b'_')
            && bytes
                .iter()
                .all(|&byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
        if valid { Ok(Self(prefix)) } else { Err(prefix) }
    }
}

/// A variable, named with its prefix, whose value can't be used. Its value
/// is never shown.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UnusableVar {
    #[error("{0} must be {rule}.", rule = ConfigurationName::rule())]
    Configuration(String),
    #[error("{0} must be {PROJECT_ID}.")]
    Project(String),
}

/// Each credential variable set in `vars`, read with `prefix`, in precedence
/// order. A project with no credential beside it authenticates nothing, so it
/// finds nothing.
///
/// # Errors
///
/// [`UnusableVar`] if gcloud wouldn't accept the configuration variable's
/// value, or the first project variable set isn't a [`ProjectId`].
pub(crate) fn find(
    vars: &HashMap<String, String>,
    prefix: &Prefix,
) -> Result<Vec<FoundVars>, UnusableVar> {
    let get = |name: &str| {
        vars.get(&format!("{}{name}", prefix.0))
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    };
    let first = |names: &[&str]| names.iter().find_map(|name| get(name)).map(str::to_owned);
    let set: Vec<_> = CREDENTIAL_VARS
        .iter()
        .filter_map(|&(name, shape)| get(name).map(|value| (name, value, shape)))
        .collect();
    if set.is_empty() {
        return Ok(Vec::new());
    }
    let configuration = get(CONFIGURATION_VAR)
        .map(|name| ConfigurationName::parse(name.to_owned()))
        .transpose()
        .map_err(|_name| UnusableVar::Configuration(format!("{}{CONFIGURATION_VAR}", prefix.0)))?;
    let project = PROJECT_VARS
        .iter()
        .find_map(|name| get(name).map(|value| (name, value)))
        .map(|(name, value)| {
            ProjectId::new(value.to_owned())
                .ok_or_else(|| UnusableVar::Project(format!("{}{name}", prefix.0)))
        })
        .transpose()?;
    Ok(set
        .into_iter()
        .map(|(name, value, shape)| FoundVars {
            credential: match shape {
                Shape::Path => VarCredential::Path(value.to_owned()),
                Shape::Json => VarCredential::Json(Secret::new(value)),
                Shape::Token => VarCredential::Token(Secret::new(value)),
            },
            var: format!("{}{name}", prefix.0),
            project: project.clone(),
            region: first(&REGION_VARS),
            zone: first(&ZONE_VARS),
            configuration: configuration.clone(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::error::Error;

    use super::{Prefix, VarCredential, find};
    use crate::api::ProjectId;

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_path_comes_before_inline_json_and_a_token() -> Result<(), Box<dyn Error>> {
        let found = find(
            &vars(&[
                ("GOOGLE_OAUTH_ACCESS_TOKEN", "ya29.token"),
                ("GOOGLE_CREDENTIALS", "{}"),
                ("GOOGLE_APPLICATION_CREDENTIALS", "/keys/sa.json"),
                ("GCLOUD_PROJECT", "last"),
                ("GOOGLE_CLOUD_PROJECT", "second"),
            ]),
            &Prefix::default(),
        )?;
        let order: Vec<&str> = found.iter().map(|found| found.var.as_str()).collect();
        assert_eq!(
            order,
            [
                "GOOGLE_APPLICATION_CREDENTIALS",
                "GOOGLE_CREDENTIALS",
                "GOOGLE_OAUTH_ACCESS_TOKEN"
            ]
        );
        let first = found.first().ok_or("expected a credential")?;
        assert!(
            matches!(first.credential, VarCredential::Path(ref path) if path == "/keys/sa.json")
        );
        assert!(
            found
                .iter()
                .all(|found| found.project.as_ref().map(ProjectId::as_str) == Some("second"))
        );
        Ok(())
    }

    #[test]
    fn a_project_alone_is_not_a_credential() {
        assert!(matches!(
            find(&vars(&[("GOOGLE_CLOUD_PROJECT", "p")]), &Prefix::default()),
            Ok(found) if found.is_empty()
        ));
    }

    #[test]
    fn a_prefix_reads_only_prefixed_names() -> Result<(), Box<dyn Error>> {
        let prefix = Prefix::parse(Some("CI_".to_owned()))?;
        let env = vars(&[
            ("GOOGLE_OAUTH_ACCESS_TOKEN", "unprefixed"),
            ("CI_CLOUDSDK_AUTH_ACCESS_TOKEN", "prefixed"),
        ]);
        let found = find(&env, &prefix)?;
        let [found] = found.as_slice() else {
            return Err(format!("expected one credential, found {found:?}").into());
        };
        assert_eq!(found.var, "CI_CLOUDSDK_AUTH_ACCESS_TOKEN");
        assert!(
            matches!(found.credential, VarCredential::Token(ref token) if token.expose() == "prefixed")
        );
        assert!(matches!(
            find(&vars(&[("GOOGLE_CREDENTIALS", "{}")]), &prefix),
            Ok(found) if found.is_empty()
        ));
        Ok(())
    }

    #[test]
    fn a_prefix_must_match_the_shared_pattern() -> Result<(), String> {
        for bad in ["ci_", "CI", "_CI_", "C-I_", "CI_$(x)_"] {
            assert_eq!(Prefix::parse(Some(bad.to_owned())), Err(bad.to_owned()));
        }
        assert_eq!(Prefix::parse(None), Ok(Prefix::default()));
        Prefix::parse(Some("MY_APP2_".to_owned()))?;
        Ok(())
    }
}

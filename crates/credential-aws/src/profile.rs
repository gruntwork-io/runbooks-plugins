//! The `profile` method: a named profile from the shared AWS files, with
//! static keys, or a role it assumes with another profile's keys, the
//! environment's, the instance's or container's, or an OIDC token, as the
//! AWS CLI resolves `role_arn` with `source_profile`, `credential_source` and
//! `web_identity_token_file`.

use std::collections::HashMap;
use std::num::ParseIntError;
use std::path::Path;
use std::time::Duration;

use runbooks_plugin_protocol::credential::FieldChoicesItem;
use runbooks_plugin_transport::{listed, quoted, shown_path};
use time::OffsetDateTime;

use crate::aws::{
    AssumeRole, AwsCredentials, CredentialSource, PROFILE_FILE_VARIABLES, ProfileSettings, Profiles,
};
use crate::credential::{Credential, WebIdentity, default_session_name};
use crate::detect::{AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, Environment};
use crate::secret::Secret;

/// The method a profile's identity names.
pub(crate) const METHOD: &str = "profile";

/// How a profile's keys are got.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    /// Where the chain's first keys come from.
    pub base: Base,
    /// The roles to assume, each with the keys the one before it gave,
    /// starting from `base`'s.
    pub roles: Vec<AssumeRole>,
    /// The named profile's own region.
    pub region: Option<String>,
}

/// Where a profile chain's first keys come from.
#[derive(Clone, Debug)]
pub(crate) enum Base {
    Credential(Credential),
    /// AWS gives them to the instance or container, for `profile`'s
    /// `credential_source`.
    Source {
        profile: String,
        source: CredentialSource,
    },
}

/// Where a role's profile says its keys come from.
enum RoleSource<'a> {
    Profile(&'a str),
    CredentialSource(&'a str),
    WebIdentity(&'a str),
}

/// A profile the block cannot sign in with. Names profiles and settings,
/// never a value from the files.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ProfileError {
    #[error(
        "there is no AWS profile {} in {files}: {}",
        quoted(name, PROFILE_NAME_CHARS),
        shown_profiles(profiles)
    )]
    Missing {
        name: String,
        files: String,
        profiles: Vec<String>,
    },
    #[error(
        "profile {name:?} signs in with IAM Identity Center (sso_start_url or sso_session): use the AWS SSO method"
    )]
    Sso { name: String },
    #[error(
        "profile {name:?} takes its keys from profile {from:?}, which signs in with IAM Identity Center: use the AWS SSO method"
    )]
    SsoSource { name: String, from: String },
    #[error(
        "profile {name:?} gets its keys with {setting}, which this block does not support: use a profile with aws_access_key_id, or with role_arn and source_profile"
    )]
    Unsupported { name: String, setting: &'static str },
    #[error(
        "profile {name:?} has no keys: give it aws_access_key_id and aws_secret_access_key, or role_arn with source_profile, credential_source or web_identity_token_file"
    )]
    NoKeys { name: String },
    #[error("profile {name:?} has aws_access_key_id but no aws_secret_access_key: add it")]
    MissingSecret { name: String },
    #[error(
        "profile {name:?} has role_arn but no source_profile, credential_source or web_identity_token_file: add one"
    )]
    NoSource { name: String },
    #[error(
        "profile {name:?} has more than one of source_profile, credential_source and web_identity_token_file: keep one"
    )]
    ManySources { name: String },
    #[error(
        "profile {name:?} has web_identity_token_file but no role_arn: add the role the token assumes"
    )]
    NoRole { name: String },
    #[error(
        "profile {name:?} takes its keys from credential_source {from:?}, which the AWS CLI does not know: use Environment, Ec2InstanceMetadata or EcsContainer"
    )]
    CredentialSource { name: String, from: String },
    #[error(
        "profile {name:?} takes its keys from the environment, which has no {AWS_ACCESS_KEY_ID} and {AWS_SECRET_ACCESS_KEY}"
    )]
    NoEnvironmentKeys { name: String },
    #[error(
        "profile {name:?} needs an MFA code (mfa_serial), which this block cannot ask for: use a profile without mfa_serial"
    )]
    Mfa { name: String },
    #[error("profile {name:?}'s source_profile chain comes back to itself: break the loop")]
    Cycle { name: String },
    #[error("profile {name:?}'s duration_seconds is not a whole number of seconds")]
    Duration {
        name: String,
        #[source]
        source: ParseIntError,
    },
}

/// The most characters of a profile name an error shows.
const PROFILE_NAME_CHARS: usize = 64;

/// The most profiles an error lists.
const LISTED_PROFILES: usize = 10;

fn shown_profiles(profiles: &[String]) -> String {
    if profiles.is_empty() {
        "there are no profiles".to_owned()
    } else {
        let names: Vec<String> = profiles
            .iter()
            .map(|name| quoted(name, PROFILE_NAME_CHARS))
            .collect();
        format!("the profiles are {}", listed(&names, ", ", LISTED_PROFILES))
    }
}

/// The most profiles the `profile` field lists: the schema's `field.choices`
/// limit.
const MAX_CHOICES: usize = 1000;

/// The `profile` field's choices: the profiles the block's Local Profile tab
/// lists, by name. With more than [`MAX_CHOICES`] it lists none, so the
/// field takes any name instead of hiding some.
pub(crate) fn choices(profiles: &Profiles) -> Vec<FieldChoicesItem> {
    let listed: Vec<FieldChoicesItem> = profiles
        .names()
        .filter(|name| profiles.get(name).is_some_and(usable))
        .take(MAX_CHOICES + 1)
        .map(|name| FieldChoicesItem {
            detail: None,
            label: name.to_owned(),
            unavailable: None,
            value: name.to_owned(),
        })
        .collect();
    if listed.len() > MAX_CHOICES {
        Vec::new()
    } else {
        listed
    }
}

/// Static keys, or a role with a source for its keys. Never a profile IAM
/// Identity Center signs in: the AWS SSO method does.
const fn usable(settings: &ProfileSettings) -> bool {
    !settings.sso
        && (settings.access_key_id.is_some()
            || (settings.role_arn.is_some()
                && (settings.source_profile.is_some()
                    || settings.credential_source.is_some()
                    || settings.web_identity_token_file.is_some())))
}

/// The variables of `env` that say where the files are.
pub(crate) fn file_env(env: &Environment) -> HashMap<String, String> {
    PROFILE_FILE_VARIABLES
        .into_iter()
        .filter_map(|name| Some((name.to_owned(), env.get(name)?.to_owned())))
        .collect()
}

/// The two files, for messages.
fn files(env: &Environment) -> String {
    let [config, credentials] = [
        ("AWS_CONFIG_FILE", "~/.aws/config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ]
    .map(|(variable, default)| shown_path(Path::new(env.get(variable).unwrap_or(default))));
    format!("{config} or {credentials}")
}

/// How to get `name`'s keys: its own, or the keys at the end of its
/// `source_profile` chain and the roles to assume from there.
///
/// # Errors
///
/// [`ProfileError`] for a profile that is missing or that the block cannot
/// sign in with.
pub(crate) fn plan<'a>(
    profiles: &'a Profiles,
    name: &'a str,
    env: &Environment,
    now: OffsetDateTime,
) -> Result<Plan, ProfileError> {
    let missing = |missing: &str| ProfileError::Missing {
        name: missing.to_owned(),
        files: files(env),
        profiles: profiles.names().map(str::to_owned).collect(),
    };
    let start = profiles.get(name).ok_or_else(|| missing(name))?;
    let mut roles = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    let (mut current, mut settings) = (name, start);
    let base = loop {
        seen.push(current);
        let at = || current.to_owned();
        // The AWS CLI's order: a role first, then static keys.
        let Some(role_arn) = &settings.role_arn else {
            if let Some(keys) = static_keys(current, settings)? {
                break Base::Credential(Credential::Keys(keys));
            }
            if settings.web_identity_token_file.is_some() {
                return Err(ProfileError::NoRole { name: at() });
            }
            return Err(match (settings.sso, settings.unsupported) {
                (true, _) if current == name => ProfileError::Sso { name: at() },
                (true, _) => ProfileError::SsoSource {
                    name: name.to_owned(),
                    from: at(),
                },
                (false, Some(setting)) => ProfileError::Unsupported {
                    name: at(),
                    setting,
                },
                (false, None) => ProfileError::NoKeys { name: at() },
            });
        };
        if settings.mfa_serial.is_some() {
            return Err(ProfileError::Mfa { name: at() });
        }
        let duration = settings
            .duration_seconds
            .as_deref()
            .map(|seconds| seconds.parse().map(Duration::from_secs))
            .transpose()
            .map_err(|source| ProfileError::Duration { name: at(), source })?;
        let role = AssumeRole {
            role_arn: role_arn.clone(),
            session_name: settings
                .role_session_name
                .clone()
                .unwrap_or_else(|| default_session_name(now)),
            external_id: settings.external_id.clone(),
            duration,
        };
        match role_source(current, settings)? {
            // AssumeRoleWithWebIdentity takes no external ID.
            RoleSource::WebIdentity(file) => {
                break Base::Credential(Credential::WebIdentity(WebIdentity::new(
                    format!("profile {current:?}'s web_identity_token_file"),
                    file,
                    role.role_arn,
                    role.session_name,
                    role.duration,
                )));
            }
            RoleSource::CredentialSource(setting) => {
                roles.push(role);
                break credential_source(current, setting, env)?;
            }
            // A profile may name itself to assume its role with its own keys.
            RoleSource::Profile(source) if source == current => {
                roles.push(role);
                break Base::Credential(Credential::Keys(
                    static_keys(current, settings)?
                        .ok_or_else(|| ProfileError::NoKeys { name: at() })?,
                ));
            }
            RoleSource::Profile(source) => {
                roles.push(role);
                // Each step is to a profile not yet seen, so the walk ends.
                if seen.contains(&source) {
                    return Err(ProfileError::Cycle {
                        name: name.to_owned(),
                    });
                }
                settings = profiles.get(source).ok_or_else(|| missing(source))?;
                current = source;
            }
        }
    };
    roles.reverse();
    Ok(Plan {
        base,
        roles,
        region: start.region.clone(),
    })
}

/// Where profile `name`'s `credential_source` gets its keys.
fn credential_source(name: &str, setting: &str, env: &Environment) -> Result<Base, ProfileError> {
    if setting == "Environment" {
        return Ok(Base::Credential(Credential::Keys(environment_keys(
            name, env,
        )?)));
    }
    let source =
        CredentialSource::parse(setting).ok_or_else(|| ProfileError::CredentialSource {
            name: name.to_owned(),
            from: setting.chars().take(64).collect(),
        })?;
    Ok(Base::Source {
        profile: name.to_owned(),
        source,
    })
}

/// The one source a role's profile names for its keys.
fn role_source<'a>(
    name: &str,
    settings: &'a ProfileSettings,
) -> Result<RoleSource<'a>, ProfileError> {
    match (
        settings.source_profile.as_deref(),
        settings.credential_source.as_deref(),
        settings.web_identity_token_file.as_deref(),
    ) {
        (Some(profile), None, None) => Ok(RoleSource::Profile(profile)),
        (None, Some(source), None) => Ok(RoleSource::CredentialSource(source)),
        (None, None, Some(file)) => Ok(RoleSource::WebIdentity(file)),
        (None, None, None) => Err(ProfileError::NoSource {
            name: name.to_owned(),
        }),
        _ => Err(ProfileError::ManySources {
            name: name.to_owned(),
        }),
    }
}

fn static_keys(
    name: &str,
    settings: &ProfileSettings,
) -> Result<Option<AwsCredentials>, ProfileError> {
    match (&settings.access_key_id, &settings.secret_access_key) {
        (Some(access_key_id), Some(secret_access_key)) => Ok(Some(AwsCredentials {
            access_key_id: access_key_id.clone(),
            secret_access_key: secret_access_key.clone(),
            session_token: settings.session_token.clone(),
            expires_at: None,
        })),
        (Some(_), None) => Err(ProfileError::MissingSecret {
            name: name.to_owned(),
        }),
        (None, _) => Ok(None),
    }
}

fn environment_keys(name: &str, env: &Environment) -> Result<AwsCredentials, ProfileError> {
    match (env.get(AWS_ACCESS_KEY_ID), env.get(AWS_SECRET_ACCESS_KEY)) {
        (Some(access_key_id), Some(secret_access_key)) => Ok(AwsCredentials {
            access_key_id: access_key_id.to_owned(),
            secret_access_key: Secret::new(secret_access_key),
            session_token: env.get(AWS_SESSION_TOKEN).map(Secret::new),
            expires_at: None,
        }),
        _ => Err(ProfileError::NoEnvironmentKeys {
            name: name.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::file_env;
    use crate::detect::Environment;

    #[test]
    fn the_files_see_the_overrides_and_every_home_variable_and_nothing_else() {
        let wanted = [
            ("AWS_CONFIG_FILE", "/abs/config"),
            ("AWS_SHARED_CREDENTIALS_FILE", "/abs/credentials"),
            ("HOME", "/abs/home"),
            ("USERPROFILE", r"C:\abs\profile"),
            ("HOMEDRIVE", "D:"),
            ("HOMEPATH", r"\abs\path"),
        ];
        let env = Environment::new(
            wanted
                .iter()
                .chain(&[("AWS_PROFILE", "prod"), ("PATH", "/abs/bin")])
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        );
        let seen: BTreeMap<String, String> = file_env(&env).into_iter().collect();
        let wanted: BTreeMap<String, String> = wanted
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        assert_eq!(seen, wanted);
    }
}

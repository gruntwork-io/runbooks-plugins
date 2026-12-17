//! A signed-in credential: proving a candidate works against the block's pins
//! and requirements, the identity it shows, and the environment a run gets.

use std::collections::HashMap;

use runbooks_plugin_protocol::Timestamp;
use runbooks_plugin_protocol::credential::EnvValueKind::{self, File, Plain, Sensitive};
use runbooks_plugin_protocol::credential::{
    EnvValue, EnvValueToItem, ErrorKind, Identity, IdentityKind, IdentityWarningsItem, Pins,
    Requirement, Target,
};
use runbooks_plugin_transport::{DisplayName, MAX_QUOTED_CHARS, PluginError, listed, quoted};
use time::OffsetDateTime;

use crate::api::{GoogleApi, ProjectId, TokenInfo};
use crate::credential::{
    Credential, CredentialType, Origin, access_token, api_error, denies_project,
};
use crate::gcloud::{CONFIGURATION_VAR, ConfigurationName};

/// The one target level: the project commands operate on.
pub(crate) const PROJECT: &str = "project";
/// What a [`ProjectId`] must be, for a person.
pub(crate) const PROJECT_ID: &str = "a Google Cloud project ID, such as my-project-123456";

const CREDENTIAL_FILE_VARS: [&str; 2] = [
    "GOOGLE_APPLICATION_CREDENTIALS",
    // gcloud keeps its own login and ignores GOOGLE_APPLICATION_CREDENTIALS;
    // this property makes it use the block's file instead.
    "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
];
const ACCESS_TOKEN_VARS: [&str; 2] = ["GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"];
const PROJECT_VARS: [&str; 3] = [
    "GOOGLE_CLOUD_PROJECT",
    "CLOUDSDK_CORE_PROJECT",
    "GOOGLE_PROJECT",
];
const PROJECT_NAME_OUTPUT: &str = "GOOGLE_CLOUD_PROJECT_NAME";
const ACCOUNT_VAR: &str = "CLOUDSDK_CORE_ACCOUNT";
const REGION_VARS: [&str; 3] = [
    "GOOGLE_CLOUD_REGION",
    "CLOUDSDK_COMPUTE_REGION",
    "GOOGLE_REGION",
];
const ZONE_VARS: [&str; 2] = ["CLOUDSDK_COMPUTE_ZONE", "GOOGLE_ZONE"];
const AUTH_TYPE_OUTPUT: &str = "GOOGLE_AUTH_TYPE";
/// Variables the plugin reads in detection but never sets, declared so the
/// person's own values of them stay out of a run with this sign-in.
const KEPT_OUT_NAMES: [&str; 2] = ["GOOGLE_CREDENTIALS", "GCLOUD_PROJECT"];

/// Every name `configure` declares.
pub(crate) fn names() -> Vec<String> {
    CREDENTIAL_FILE_VARS
        .iter()
        .chain(&ACCESS_TOKEN_VARS)
        .chain(&PROJECT_VARS)
        .chain(&[PROJECT_NAME_OUTPUT, ACCOUNT_VAR])
        .chain(&REGION_VARS)
        .chain(&ZONE_VARS)
        .chain(&[CONFIGURATION_VAR, AUTH_TYPE_OUTPUT])
        .chain(&KEPT_OUT_NAMES)
        .map(|&name| name.to_owned())
        .collect()
}

/// What a credential must satisfy: the block's pin and required scopes.
#[derive(Clone, Debug, Default)]
pub(crate) struct Constraints {
    pub(crate) pinned_project: Option<ProjectId>,
    pub(crate) scopes: Vec<String>,
}

impl Constraints {
    /// # Errors
    ///
    /// Kind `invalidParams` for a requirement other than `scopes`, or a
    /// pinned project that isn't a [`ProjectId`]. It never shows the pin.
    pub(crate) fn parse(pins: &Pins, requirements: &[Requirement]) -> Result<Self, PluginError> {
        let mut problems = Vec::new();
        let pinned = pins
            .get(PROJECT)
            .map(|project| project.trim())
            .filter(|project| !project.is_empty());
        let pinned_project = pinned.and_then(|project| ProjectId::new(project.to_owned()));
        if pinned.is_some() && pinned_project.is_none() {
            problems.push(format!("pins.{PROJECT} must be {PROJECT_ID}"));
        }
        let mut scopes = Vec::new();
        for requirement in requirements {
            match requirement {
                Requirement::Scopes { scopes: required } => scopes.extend(
                    required
                        .iter()
                        .flat_map(|entry| entry.split_whitespace())
                        .map(str::to_owned),
                ),
                Requirement::Roles { .. } => problems.push(
                    "requirements has kind \"roles\"; this plugin checks only \"scopes\""
                        .to_owned(),
                ),
            }
        }
        if !problems.is_empty() {
            return Err(invalid_params(problems.join("; ")));
        }
        Ok(Self {
            pinned_project,
            scopes,
        })
    }
}

pub(crate) fn invalid_params(message: impl Into<String>) -> PluginError {
    PluginError::new(ErrorKind::InvalidParams, message)
}

/// A credential to prove, with what came with it.
#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    pub(crate) credential: Credential,
    /// The sign-in method, or the detection source it was found in.
    pub(crate) method: String,
    /// A project named by a field, a variable or a gcloud configuration. The
    /// pin wins over it, and it wins over the credential's own.
    pub(crate) project: Option<ProjectId>,
    pub(crate) region: Option<String>,
    pub(crate) zone: Option<String>,
    pub(crate) configuration: Option<ChosenConfiguration>,
    /// Shown with the identity it proves.
    pub(crate) warning: Option<String>,
}

/// The gcloud configuration a candidate came with.
#[derive(Clone, Debug)]
pub(crate) struct ChosenConfiguration {
    pub(crate) name: ConfigurationName,
    /// Its `core/account`, when its file was read.
    pub(crate) account: Option<String>,
}

/// A proven credential: what `env` hands a run and what `identity` shows.
#[derive(Clone, Debug)]
pub(crate) struct Session {
    pub(crate) credential: Credential,
    pub(crate) method: String,
    pub(crate) principal: String,
    pub(crate) kind: IdentityKind,
    pub(crate) project: ProjectChoice,
    pub(crate) pinned_project: Option<ProjectId>,
    /// Only a bare access token expires: every document refreshes itself.
    pub(crate) expires_at: Option<OffsetDateTime>,
    pub(crate) region: Option<String>,
    pub(crate) zone: Option<String>,
    pub(crate) configuration: Option<ConfigurationName>,
    pub(crate) warning: Option<String>,
}

/// What the optional project level holds.
#[derive(Clone, Debug)]
pub(crate) enum ProjectChoice {
    /// Not chosen yet.
    Open,
    /// Runs use no project.
    NoProject,
    Chosen(ChosenProject),
}

/// The project runs use.
#[derive(Clone, Debug)]
pub(crate) struct ChosenProject {
    pub(crate) id: ProjectId,
    /// Absent when Google gave none.
    pub(crate) display_name: Option<String>,
    /// Set when Google refused the principal the project.
    pub(crate) warning: Option<String>,
}

/// A project as a target, named by its ID when it has no display name to show.
pub(crate) fn target(id: &ProjectId, display_name: Option<&str>) -> Target {
    Target {
        name: display_name
            .and_then(DisplayName::new)
            .map_or_else(|| id.as_str().to_owned(), |name| name.to_string()),
        id: id.as_str().to_owned(),
    }
}

/// What proving a credential needs from the plugin.
pub(crate) struct Prover<'a, A> {
    pub(crate) api: &'a A,
    pub(crate) now: OffsetDateTime,
}

impl<A: GoogleApi> Prover<'_, A> {
    /// Mints a token for `candidate` and asks Google who it is, then checks
    /// its gcloud configuration's account, the required scopes and that a
    /// pinned project is readable.
    ///
    /// # Errors
    ///
    /// The credential's failure as an error kind; `notSignedIn` for a user
    /// whose configuration was set up for another account;
    /// `requirementNotMet` with the missing scopes; `pinMismatch` if Google
    /// says the identity can't see the pinned project.
    pub(crate) async fn prove(
        &self,
        candidate: Candidate,
        constraints: &Constraints,
    ) -> Result<Session, PluginError> {
        let credential = candidate.credential;
        let token = self.token(&credential).await?;
        let info = self.token_info(&credential, &token).await?;
        let credential_type = credential.credential_type();
        same_account(candidate.configuration.as_ref(), credential_type, &info)?;
        let principal = info
            .email
            .or_else(|| credential.own_email())
            .or(info.subject)
            .unwrap_or_default();
        let kind = credential_type.identity_kind(&principal);
        if kind == IdentityKind::User {
            let missing: Vec<String> = constraints
                .scopes
                .iter()
                .filter(|scope| !info.scopes.contains(scope))
                .cloned()
                .collect();
            if !missing.is_empty() {
                return Err(scopes_not_met(&missing));
            }
        }

        let project_id = constraints
            .pinned_project
            .clone()
            .or(candidate.project)
            .or_else(|| credential.own_project());
        let project = match project_id {
            None => ProjectChoice::Open,
            Some(id) => {
                ProjectChoice::Chosen(self.project(&token, id, constraints, &principal).await?)
            }
        };
        let expires_at = match credential_type {
            CredentialType::AccessToken => info
                .expires_at
                .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok()),
            CredentialType::ServiceAccount
            | CredentialType::AuthorizedUser
            | CredentialType::ExternalAccount
            | CredentialType::ImpersonatedServiceAccount
            | CredentialType::WorkforceUser => None,
        };
        Ok(Session {
            credential,
            method: candidate.method,
            principal,
            kind,
            project,
            pinned_project: constraints.pinned_project.clone(),
            expires_at,
            region: candidate.region,
            zone: candidate.zone,
            configuration: candidate.configuration.map(|chosen| chosen.name),
            warning: candidate.warning,
        })
    }

    pub(crate) async fn token(
        &self,
        credential: &Credential,
    ) -> Result<crate::Secret, PluginError> {
        access_token(self.api, self.now.unix_timestamp(), credential).await
    }

    /// Who `credential` signs in as, when it is a user's login.
    ///
    /// # Errors
    ///
    /// Minting its token or asking Google about it failed.
    pub(crate) async fn user(
        &self,
        credential: &Credential,
    ) -> Result<Option<String>, PluginError> {
        let Some(claim) = UserClaim::of(credential.credential_type()) else {
            return Ok(None);
        };
        let token = self.token(credential).await?;
        let info = self.token_info(credential, &token).await?;
        Ok(claim.read(&info).map(str::to_owned))
    }

    async fn token_info(
        &self,
        credential: &Credential,
        token: &crate::Secret,
    ) -> Result<TokenInfo, PluginError> {
        match credential.workforce_login() {
            Some(login) => {
                self.api
                    .introspect(&login.sts, token, &login.client_id, &login.client_secret)
                    .await
            }
            None => self.api.token_info(token).await,
        }
        .map_err(|error| api_error(&error, Origin::of(credential)))
    }

    /// The project, named by its display name when Google says it. One
    /// Google won't show is still used, with a warning if Google refused it:
    /// a credential without resourcemanager.projects.get still works.
    async fn project(
        &self,
        token: &crate::Secret,
        id: ProjectId,
        constraints: &Constraints,
        principal: &str,
    ) -> Result<ChosenProject, PluginError> {
        match self.api.get_project(token, &id).await {
            Ok(project) => Ok(ChosenProject {
                id,
                display_name: project.display_name,
                warning: None,
            }),
            Err(error)
                if constraints.pinned_project.as_ref() == Some(&id) && denies_project(&error) =>
            {
                Err(PluginError::new(
                    ErrorKind::PinMismatch,
                    format!(
                        "The block uses project {}, which {} can't read. Sign in as an identity with access to it.",
                        quoted(id.as_str(), MAX_QUOTED_CHARS),
                        quoted(principal, MAX_QUOTED_CHARS)
                    ),
                ))
            }
            Err(error) => {
                let warning = denies_project(&error).then(|| {
                    format!(
                        "{} can't read project {}: commands that use it may be refused.",
                        quoted(principal, MAX_QUOTED_CHARS),
                        quoted(id.as_str(), MAX_QUOTED_CHARS)
                    )
                });
                Ok(ChosenProject {
                    id,
                    display_name: None,
                    warning,
                })
            }
        }
    }
}

/// A user login and its gcloud configuration must be one account. Unknown
/// on either side, they aren't compared.
fn same_account(
    configuration: Option<&ChosenConfiguration>,
    credential_type: CredentialType,
    info: &TokenInfo,
) -> Result<(), PluginError> {
    let user = UserClaim::of(credential_type).and_then(|claim| claim.read(info));
    let (Some(configuration), Some(user)) = (configuration, user) else {
        return Ok(());
    };
    match &configuration.account {
        Some(account) if another_account(account, user) => {
            let (account, user) = (
                quoted(account, MAX_QUOTED_CHARS),
                quoted(user, MAX_QUOTED_CHARS),
            );
            Err(PluginError::new(
                ErrorKind::NotSignedIn,
                format!(
                    "gcloud configuration {} is set up for {account}, but the Application Default Credentials sign in as {user}. Choose a configuration set up for {user}, or sign in without one.",
                    configuration.name.as_str()
                ),
            ))
        }
        Some(_) | None => Ok(()),
    }
}

/// Whether a gcloud configuration set up for `account` is for another
/// account than `user`'s login.
pub(crate) fn another_account(account: &str, user: &str) -> bool {
    account.to_lowercase() != user.to_lowercase()
}

/// What tokeninfo names a user's login by.
#[derive(Clone, Copy)]
enum UserClaim {
    Email,
    Subject,
}

impl UserClaim {
    /// `None` for a credential that isn't a user's login.
    const fn of(credential_type: CredentialType) -> Option<Self> {
        match credential_type {
            CredentialType::AuthorizedUser => Some(Self::Email),
            CredentialType::WorkforceUser => Some(Self::Subject),
            CredentialType::ServiceAccount
            | CredentialType::ExternalAccount
            | CredentialType::ImpersonatedServiceAccount
            | CredentialType::AccessToken => None,
        }
    }

    fn read(self, info: &TokenInfo) -> Option<&str> {
        match self {
            Self::Email => info.email.as_deref(),
            Self::Subject => info.subject.as_deref(),
        }
    }
}

/// The most scopes a message names.
const MAX_LISTED_SCOPES: usize = 20;

fn scopes_not_met(missing: &[String]) -> PluginError {
    let shown: Vec<String> = missing
        .iter()
        .map(|scope| quoted(scope, MAX_QUOTED_CHARS))
        .collect();
    PluginError::requirement_not_met(
        vec![Requirement::Scopes {
            scopes: missing.to_vec(),
        }],
        format!(
            "These credentials are missing required OAuth scopes: {}.",
            listed(&shown, ", ", MAX_LISTED_SCOPES)
        ),
    )
}

impl Session {
    pub(crate) fn identity(&self) -> Identity {
        let mut targets = HashMap::new();
        let mut project_warning = None;
        match &self.project {
            ProjectChoice::Open => {}
            ProjectChoice::NoProject => {
                targets.insert(PROJECT.to_owned(), None);
            }
            ProjectChoice::Chosen(project) => {
                targets.insert(
                    PROJECT.to_owned(),
                    Some(target(&project.id, project.display_name.as_deref())),
                );
                project_warning = project.warning.as_ref();
            }
        }
        Identity {
            expires_at: self.expires_at.map(Timestamp::from),
            kind: self.kind,
            method: self.method.clone(),
            principal: self.principal.clone(),
            targets,
            warnings: self
                .warning
                .iter()
                .chain(project_warning)
                .map(|message| IdentityWarningsItem {
                    message: message.clone(),
                })
                .collect(),
        }
    }

    /// The values a run gets. `credentials_file` is where the document was
    /// written, for a credential that is one.
    pub(crate) fn env_values(&self, credentials_file: Option<&str>) -> Vec<EnvValue> {
        const BOTH: &[EnvValueToItem] = &[EnvValueToItem::Env, EnvValueToItem::Output];
        const ENV: &[EnvValueToItem] = &[EnvValueToItem::Env];
        let mut values = Vec::new();
        let mut set = |names: &[&str], value: &str, kind: EnvValueKind, to: &[EnvValueToItem]| {
            for name in names {
                values.push(EnvValue::new(*name, value, kind, to.to_vec()));
            }
        };
        match (&self.credential, credentials_file) {
            (Credential::AccessToken(token), _) => {
                set(&ACCESS_TOKEN_VARS, token.expose(), Sensitive, ENV);
            }
            (Credential::Document(_), Some(path)) => set(&CREDENTIAL_FILE_VARS, path, File, BOTH),
            (Credential::Document(_), None) => {}
        }
        let project_name = if let ProjectChoice::Chosen(project) = &self.project {
            set(&PROJECT_VARS, project.id.as_str(), Plain, BOTH);
            project.display_name.as_deref().unwrap_or_default()
        } else {
            ""
        };
        set(
            &[PROJECT_NAME_OUTPUT],
            project_name,
            Plain,
            &[EnvValueToItem::Output],
        );
        if !self.principal.is_empty() {
            set(&[ACCOUNT_VAR], &self.principal, Plain, BOTH);
        }
        if let Some(region) = &self.region {
            set(&REGION_VARS, region, Plain, BOTH);
        }
        if let Some(zone) = &self.zone {
            set(&ZONE_VARS, zone, Plain, BOTH);
        }
        if let Some(configuration) = &self.configuration {
            set(&[CONFIGURATION_VAR], configuration.as_str(), Plain, ENV);
        }
        set(
            &[AUTH_TYPE_OUTPUT],
            self.credential.credential_type().name(),
            Plain,
            &[EnvValueToItem::Output],
        );
        values
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{ChosenConfiguration, same_account};
    use crate::api::TokenInfo;
    use crate::credential::CredentialType;
    use crate::gcloud::ConfigurationName;

    #[test]
    fn only_a_login_is_held_to_its_configurations_account() -> Result<(), Box<dyn Error>> {
        let configuration = ChosenConfiguration {
            name: ConfigurationName::parse("other".to_owned())?,
            account: Some("someone@example.com".to_owned()),
        };
        let info = TokenInfo {
            email: Some("ana@example.com".to_owned()),
            subject: Some("ana@example.com".to_owned()),
            ..TokenInfo::default()
        };
        for (credential, held) in [
            (CredentialType::AuthorizedUser, true),
            (CredentialType::WorkforceUser, true),
            (CredentialType::ServiceAccount, false),
            (CredentialType::ExternalAccount, false),
            (CredentialType::ImpersonatedServiceAccount, false),
            (CredentialType::AccessToken, false),
        ] {
            let refused = same_account(Some(&configuration), credential, &info).is_err();
            assert_eq!(refused, held, "{credential:?}");
        }
        Ok(())
    }
}

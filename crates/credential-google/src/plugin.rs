use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fmt;
use std::future::{self, Future};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use runbooks_plugin_protocol::credential::{
    Choice, ChoicesParams, ChoicesResult, ConfigureParams, ConfigureResult, ConfigureResultCloud,
    DetectParams, DetectResult, EnvResult, ErrorKind, Field, Level, LevelChosen, LevelTyped,
    Method, MethodUnavailable, RequirementKind, SelectParams, SelectResult, SignInParams,
    SignInResult, SignOutResult, Source, TargetsParams, TargetsResult,
};
use runbooks_plugin_protocol::{MaxChars, PROTOCOL_VERSION};
use runbooks_plugin_transport::{
    CredentialPlugin, MAX_QUOTED_CHARS, OwnerOnly, PluginError, Prompts, listed, quoted,
    read_ca_bundle, refused_proxy, shown_name, shown_path, unusable_ca_bundle,
};
use serde_json::Map;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::time::timeout;

use crate::Secret;
use crate::api::{ApiError, GoogleApi, Network, NetworkError, Project, ProjectId, Zone};
use crate::credential::{
    Credential, Document, DocumentError, MAX_DOCUMENT_BYTES, Origin, api_error, denies_project,
    parse_document, parse_service_account_key, zones_error,
};
use crate::files::{self, AbsolutePath, CREDENTIALS_FILE, REGION_FILE, ReadError};
use crate::gcloud::{ADC_LOGIN, Configuration, ConfigurationError, ConfigurationName, Root};
use crate::oauth::{self, ClientFields, DEFAULT_SCOPES, given_file};
use crate::session::{
    self, Candidate, ChosenConfiguration, ChosenProject, Constraints, PROJECT, PROJECT_ID,
    ProjectChoice, Prover, Session, invalid_params,
};
use crate::settings::{
    DEFAULT_REGION, MAX_LISTED_ITEMS, MAX_NAME_BYTES, NotARegion, RegionChoice, Settings,
    region_field,
};
use crate::sources::{self, FoundVars, Prefix, VarCredential};

/// The most projects `targets` lists, as the app did.
pub const MAX_PROJECTS: usize = 500;
/// A project ID, shown as an example of what to type.
const EXAMPLE_PROJECT: &str = "my-project-123456";
/// The page size asked for: gcloud's own.
const PAGE_SIZE: u32 = 500;
/// The most pages `targets` reads: a guard against a listing that never
/// ends, since a page can hold no live project and still name another.
pub const MAX_PAGES: usize = 1000;
/// The most zones.list pages `choices` reads.
pub const MAX_ZONE_PAGES: usize = 10;

const REGION_LIST: &str = "region";
const ZONE_LIST: &str = "zone";

const SERVICE_ACCOUNT: &str = "service_account";
const GCLOUD: &str = "gcloud";
const OAUTH: &str = "oauth";
const ADC: &str = "adc";
/// The `configuration` field's value for signing in with the Application
/// Default Credentials alone.
const NO_CONFIGURATION: &str = "";

/// What `main` found in the process: its environment, read once, and the
/// clock. The plugin reads no other global state.
#[derive(Clone)]
pub struct Host {
    /// The process environment.
    pub env: HashMap<String, String>,
    /// The clock.
    pub now: fn() -> OffsetDateTime,
    /// How the credentials file is kept to the user.
    pub owner_only: OwnerOnly,
}

impl Host {
    /// Windows' way to keep the credentials file to the user: icacls from
    /// `SystemRoot`, a name `env` may spell in any case.
    #[must_use]
    pub fn windows_owner_only(env: &HashMap<String, String>) -> OwnerOnly {
        let system_root = env
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("SystemRoot"))
            .map(|(_, value)| OsStr::new(value));
        OwnerOnly::icacls(system_root)
    }
}

/// The variables' names only: their values may hold the person's secrets.
impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("env", &self.env.keys().collect::<BTreeSet<_>>())
            .field("now", &self.now)
            .field("owner_only", &self.owner_only)
            .finish()
    }
}

/// Builds the API client once `configure` says how to reach Google.
pub type Connect<A> = Box<dyn Fn(&Network) -> Result<A, NetworkError> + Send + Sync>;

/// The Google credential plugin, for one block.
pub struct GooglePlugin<A> {
    host: Host,
    connect: Connect<A>,
    state: Mutex<State<A>>,
}

struct State<A> {
    configured: Option<Configured<A>>,
    session: Option<Session>,
    /// The region choice of the block's sign-in, as saved under `stateDir`.
    region: RegionChoice,
    /// Display names from the last `targets`, so `select` can name a project.
    project_names: HashMap<ProjectId, String>,
}

impl<A> State<A> {
    fn select(&mut self, params: SelectParams) -> Result<SelectResult, PluginError> {
        let mut targets = params.targets;
        let chosen = match targets.remove(PROJECT).map(|id| id.map(ProjectId::new)) {
            Some(Some(Some(id))) => Some(ChosenProject {
                display_name: self.project_names.get(&id).cloned(),
                id,
                warning: None,
            }),
            Some(None) => None,
            Some(Some(None)) | None => {
                return Err(invalid_params(
                    "select needs targets.project: a project ID, or null for none",
                ));
            }
        };
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| PluginError::new(ErrorKind::NotSignedIn, "Sign in first."))?;
        let shown = |id: &ProjectId| quoted(id.as_str(), MAX_QUOTED_CHARS);
        let refused = match (&session.pinned_project, &chosen) {
            (Some(pinned), Some(project)) if project.id != *pinned => Some(format!(
                "The block pins project {}, so {} can't be selected.",
                shown(pinned),
                shown(&project.id)
            )),
            (Some(pinned), None) => Some(format!(
                "The block pins project {}: choose it.",
                shown(pinned)
            )),
            (Some(_), Some(_)) | (None, _) => None,
        };
        if let Some(message) = refused {
            return Err(PluginError::new(ErrorKind::PinMismatch, message));
        }
        session.project = chosen.map_or(ProjectChoice::NoProject, ProjectChoice::Chosen);
        Ok(SelectResult(session.identity()))
    }
}

struct Configured<A> {
    api: Arc<A>,
    state_dir: PathBuf,
    settings: Settings,
}

// A derive would need `A: Clone`.
impl<A> Clone for Configured<A> {
    fn clone(&self) -> Self {
        Self {
            api: Arc::clone(&self.api),
            state_dir: self.state_dir.clone(),
            settings: self.settings.clone(),
        }
    }
}

// The host's environment and the session hold secrets.
impl<A> fmt::Debug for GooglePlugin<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GooglePlugin").finish_non_exhaustive()
    }
}

impl<A: GoogleApi> GooglePlugin<A> {
    /// A plugin that reads `host` and reaches Google through what `connect`
    /// builds.
    #[must_use]
    pub fn new(host: Host, connect: Connect<A>) -> Self {
        Self {
            host,
            connect,
            state: Mutex::new(State {
                configured: None,
                session: None,
                region: RegionChoice::Unset,
                project_names: HashMap::new(),
            }),
        }
    }

    /// No section holding the lock panics or awaits, so a poisoned lock
    /// still holds a whole state.
    fn state(&self) -> MutexGuard<'_, State<A>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn configured(&self) -> Result<Configured<A>, PluginError> {
        self.state().configured.clone().ok_or_else(|| {
            PluginError::new(ErrorKind::NotConfigured, "configure has not succeeded")
        })
    }

    fn session(&self) -> Result<Session, PluginError> {
        self.state()
            .session
            .clone()
            .ok_or_else(|| PluginError::new(ErrorKind::NotSignedIn, "Sign in first."))
    }

    fn prover<'a>(&'a self, api: &'a A) -> Prover<'a, A> {
        Prover {
            api,
            now: (self.host.now)(),
        }
    }

    /// Proves `candidate` and makes it the block's credential, with the
    /// sign-in's region `choice`, which it saves so a resumed session keeps it.
    async fn sign_in_with(
        &self,
        candidate: Candidate,
        choice: RegionChoice,
        constraints: &Constraints,
    ) -> Result<Session, PluginError> {
        let Configured {
            api,
            settings,
            state_dir,
        } = self.configured()?;
        let choice = settings.kept(choice);
        let session = self
            .prover(&api)
            .prove(settings.apply(candidate, &choice), constraints)
            .await?;
        save_choice(&state_dir, &choice, &self.host.owner_only).await?;
        {
            let mut state = self.state();
            state.session = Some(session.clone());
            state.region = choice;
        }
        Ok(session)
    }

    async fn sign_in_service_account(
        &self,
        fields: HashMap<String, String>,
        constraints: &Constraints,
    ) -> Result<Session, PluginError> {
        let mut fields = MethodFields(fields);
        let choice = region_field(fields.take_given(DEFAULT_REGION))?;
        let key = fields.take("key").map(Secret::new);
        let key_file = fields.take("keyFile");
        let project = fields
            .take("project")
            .map(|id| {
                ProjectId::new(id).ok_or_else(|| {
                    invalid_params(format!("The project field must be {PROJECT_ID}."))
                })
            })
            .transpose()?;
        let document = match (key, key_file) {
            (Some(key), None) => parse_service_account_key(key.expose().to_owned())
                .map_err(|error| invalid_params(format!("The key field {error}")))?,
            (None, Some(path)) => {
                let path = given_file(&path, "keyFile", &self.host.env)?;
                read_document(&path, "keyFile", parse_service_account_key).await?
            }
            (Some(_), Some(_)) => {
                return Err(invalid_params("Give key or keyFile, not both."));
            }
            (None, None) => {
                return Err(invalid_params(
                    "service_account needs key (the key's JSON) or keyFile (the key file's path).",
                ));
            }
        };
        let candidate = Candidate {
            credential: Credential::Document(document),
            method: SERVICE_ACCOUNT.to_owned(),
            project,
            region: None,
            zone: None,
            configuration: None,
            warning: None,
        };
        self.sign_in_with(candidate, choice, constraints).await
    }

    /// Google sign-in in the browser, asking for the block's required scopes,
    /// or the app's default ones if it requires none.
    async fn sign_in_oauth(
        &self,
        fields: HashMap<String, String>,
        constraints: &Constraints,
        prompts: &Prompts,
    ) -> Result<Session, PluginError> {
        let mut fields = MethodFields(fields);
        let choice = region_field(fields.take_given(DEFAULT_REGION))?;
        let client = ClientFields {
            id: fields.take("clientId"),
            secret: fields.take("clientSecret").map(Secret::new),
            file: fields.take("clientFile"),
        };
        let client = oauth::resolve_client(client, &self.host.env).await?;
        let api = self.configured()?.api;
        let scopes = if constraints.scopes.is_empty() {
            DEFAULT_SCOPES.map(str::to_owned).to_vec()
        } else {
            constraints.scopes.clone()
        };
        let document = oauth::sign_in(&*api, &client, &scopes, prompts).await?;
        let candidate = Candidate {
            credential: Credential::Document(document),
            method: OAUTH.to_owned(),
            project: None,
            region: None,
            zone: None,
            configuration: None,
            warning: None,
        };
        self.sign_in_with(candidate, choice, constraints).await
    }

    /// gcloud's configuration, the active one unless the field names one, with
    /// the Application Default Credentials every configuration shares. With
    /// [`NO_CONFIGURATION`], or none to use, the Application Default
    /// Credentials alone.
    async fn sign_in_gcloud(
        &self,
        fields: HashMap<String, String>,
        constraints: &Constraints,
    ) -> Result<Session, PluginError> {
        let mut fields = MethodFields(fields);
        let choice = region_field(fields.take_given(DEFAULT_REGION))?;
        let requested = fields.take_given("configuration");
        let root = Root::resolve(&self.host.env)?.ok_or_else(|| {
            PluginError::new(
                ErrorKind::NotSignedIn,
                "There is no gcloud configuration directory: CLOUDSDK_CONFIG is set to nothing, or no home directory is set. Run: gcloud init",
            )
        })?;
        let untouched = untouched_configuration(&root, &self.host.env).await;
        let configuration = match (requested.as_deref(), &untouched) {
            (Some(NO_CONFIGURATION), _)
            | (None, Untouched::Missing(_) | Untouched::Invalid | Untouched::Unset) => None,
            (Some(name), _) => {
                let name = ConfigurationName::parse(name.to_owned()).map_err(|_name| {
                    invalid_params(format!(
                        "The configuration field must be {}.",
                        ConfigurationName::rule()
                    ))
                })?;
                Some(named_configuration(&root, &name).await?)
            }
            (None, Untouched::Held(name)) => read_configuration(&root, name).await?,
        };
        let fallback =
            "so this sign-in uses the Application Default Credentials with no configuration";
        let warning = match (&configuration, untouched) {
            (None, Untouched::Missing(name)) => Some(format!(
                "gcloud's active configuration {} doesn't exist, {fallback}.",
                quoted(name.as_str(), MAX_QUOTED_CHARS)
            )),
            (None, Untouched::Invalid) => Some(format!(
                "gcloud's active configuration, from CLOUDSDK_ACTIVE_CONFIG_NAME or {}, isn't {}, {fallback}.",
                shown_path(&root.path().join("active_config")),
                ConfigurationName::rule()
            )),
            (Some(_), _) | (None, Untouched::Held(_) | Untouched::Unset) => None,
        };
        let document = root.adc().await?.ok_or_else(|| {
            PluginError::new(
                ErrorKind::NotSignedIn,
                format!(
                    "There are no Application Default Credentials in {}. Run: {ADC_LOGIN}",
                    shown_path(root.path())
                ),
            )
        })?;
        let candidate = Candidate {
            warning,
            ..gcloud_candidate(document, configuration)
        };
        self.sign_in_with(candidate, choice, constraints).await
    }

    /// Each credential a detection source holds, in the order to try them,
    /// with the variable it was read from, or why one can't be read.
    async fn find(&self, lookup: Lookup) -> Vec<Result<(Option<String>, Candidate), PluginError>> {
        match lookup {
            Lookup::Vars {
                vars, prefix, name, ..
            } => match sources::find(&vars, &prefix) {
                Ok(found) => {
                    let mut candidates = Vec::with_capacity(found.len());
                    for found in found {
                        let var = found.var.clone();
                        let candidate = candidate_from_vars(found, name).await;
                        candidates.push(candidate.map(|candidate| (Some(var), candidate)));
                    }
                    candidates
                }
                Err(unusable) => vec![Err(invalid_params(unusable.to_string()))],
            },
            Lookup::Adc => unnamed(self.find_adc().await),
            Lookup::Gcloud => unnamed(self.find_gcloud().await),
        }
    }

    async fn find_adc(&self) -> Result<Option<Candidate>, PluginError> {
        let Some(root) = Root::resolve(&self.host.env)? else {
            return Ok(None);
        };
        Ok(root.adc().await?.map(|document| Candidate {
            credential: Credential::Document(document),
            method: ADC.to_owned(),
            project: None,
            region: None,
            zone: None,
            configuration: None,
            warning: None,
        }))
    }

    /// A configuration without Application Default Credentials has nothing
    /// to sign in with, however complete it looks.
    async fn find_gcloud(&self) -> Result<Option<Candidate>, PluginError> {
        let Some(root) = Root::resolve(&self.host.env)? else {
            return Ok(None);
        };
        let name = active_configuration_name(&root, &self.host.env)
            .await?
            .unwrap_or_else(ConfigurationName::gcloud_default);
        let configuration = match implicit_configuration(&root, &name).await {
            Ok(Some(configuration)) => configuration,
            Ok(None) => return Ok(None),
            Err(error) => return Err(unusable_configuration(&root, &name, &error)),
        };
        Ok(root
            .adc()
            .await?
            .map(|document| gcloud_candidate(document, Some(configuration))))
    }
}

/// The configuration an absent `configuration` field uses, and so its
/// first choice.
enum Untouched {
    /// The active one, else `default`, which a file holds.
    Held(ConfigurationName),
    /// None: gcloud's active one names none a file holds.
    Missing(ConfigurationName),
    /// None: gcloud's active one isn't a name gcloud accepts.
    Invalid,
    /// None: no configuration is active, and `default` doesn't exist.
    Unset,
}

async fn untouched_configuration(root: &Root, env: &HashMap<String, String>) -> Untouched {
    let Ok(active) = root
        .active_name(env)
        .await
        .map(ConfigurationName::parse)
        .transpose()
    else {
        return Untouched::Invalid;
    };
    let name = active
        .clone()
        .unwrap_or_else(ConfigurationName::gcloud_default);
    match (implicit_configuration(root, &name).await, active) {
        (Ok(None), Some(active)) => Untouched::Missing(active),
        (Ok(None), None) => Untouched::Unset,
        (Ok(Some(_)) | Err(_), _) => Untouched::Held(name),
    }
}

/// Configuration `name`, gcloud's active one or `default`: a link to nothing
/// counts as absent.
async fn implicit_configuration(
    root: &Root,
    name: &ConfigurationName,
) -> Result<Option<Configuration>, ConfigurationError> {
    match root.configuration(name).await {
        Err(ConfigurationError::Dangling) => Ok(None),
        read => read,
    }
}

async fn active_configuration_name(
    root: &Root,
    env: &HashMap<String, String>,
) -> Result<Option<ConfigurationName>, PluginError> {
    root.active_name(env)
        .await
        .map(ConfigurationName::parse)
        .transpose()
        .map_err(|_name| {
            invalid_params(format!(
                "gcloud's active configuration, from CLOUDSDK_ACTIVE_CONFIG_NAME or {}, must be {}.",
                shown_path(&root.path().join("active_config")),
                ConfigurationName::rule()
            ))
        })
}

/// Configuration `name`, which must exist.
async fn named_configuration(
    root: &Root,
    name: &ConfigurationName,
) -> Result<Configuration, PluginError> {
    match read_configuration(root, name).await? {
        Some(configuration) => Ok(configuration),
        None => Err(missing_configuration(root, name).await),
    }
}

/// Why configuration `name` can't be used: it doesn't exist.
async fn missing_configuration(root: &Root, name: &ConfigurationName) -> PluginError {
    let names = root.configuration_names().await;
    let listed = if names.is_empty() {
        format!(
            "there are none in {}. Run: gcloud init",
            shown_path(root.path())
        )
    } else {
        format!("its configurations are {}", names.join(", "))
    };
    invalid_params(format!(
        "gcloud has no configuration {}; {listed}",
        name.as_str()
    ))
}

async fn read_configuration(
    root: &Root,
    name: &ConfigurationName,
) -> Result<Option<Configuration>, PluginError> {
    root.configuration(name)
        .await
        .map_err(|error| unusable_configuration(root, name, &error))
}

fn unusable_configuration(
    root: &Root,
    name: &ConfigurationName,
    error: &ConfigurationError,
) -> PluginError {
    invalid_params(format!(
        "gcloud's configuration {} in {}: the file {error}",
        name.as_str(),
        shown_path(root.path())
    ))
}

fn gcloud_candidate(document: Document, configuration: Option<Configuration>) -> Candidate {
    let mut candidate = Candidate {
        credential: Credential::Document(document),
        method: GCLOUD.to_owned(),
        project: None,
        region: None,
        zone: None,
        configuration: None,
        warning: None,
    };
    if let Some(configuration) = configuration {
        candidate.project = configuration.project;
        candidate.region = configuration.region;
        candidate.zone = configuration.zone;
        candidate.configuration = Some(ChosenConfiguration {
            name: configuration.name,
            account: configuration.account,
        });
    }
    candidate
}

/// The candidate in variables an `env` or `values` source found.
async fn candidate_from_vars(found: FoundVars, source: &str) -> Result<Candidate, PluginError> {
    let credential = match found.credential {
        VarCredential::Token(token) => Credential::AccessToken(token),
        VarCredential::Json(text) => Credential::Document(
            parse_document(text.expose().to_owned())
                .map_err(|error| invalid_params(format!("{} {error}", found.var)))?,
        ),
        VarCredential::Path(path) => {
            let path = AbsolutePath::parse(PathBuf::from(path))
                .map_err(|error| invalid_params(format!("{} {error}", found.var)))?;
            Credential::Document(read_document(&path, &found.var, parse_document).await?)
        }
    };
    Ok(Candidate {
        credential,
        method: source.to_owned(),
        project: found.project,
        region: found.region,
        zone: found.zone,
        configuration: found.configuration.map(|name| ChosenConfiguration {
            name,
            account: None,
        }),
        warning: None,
    })
}

/// `session`, found in the block `from` names, or else in its own method.
fn found(session: Session, from: Option<String>) -> DetectResult {
    let identity = session.identity();
    DetectResult::found(identity, from.unwrap_or(session.method))
}

/// A credential that needs no variable to find it.
fn unnamed(
    found: Result<Option<Candidate>, PluginError>,
) -> Vec<Result<(Option<String>, Candidate), PluginError>> {
    found
        .transpose()
        .into_iter()
        .map(|found| found.map(|candidate| (None, candidate)))
        .collect()
}

/// Why detection found nothing: the first credential that lacked a
/// required scope, since it names what's missing, else every failure.
#[derive(Default)]
struct Refusals {
    unmet: Option<PluginError>,
    /// Each failure's kind and message.
    failures: Vec<(ErrorKind, String)>,
}

impl Refusals {
    /// Keeps `error`, naming `var` if the credential that failed was read
    /// from it.
    fn add(&mut self, error: PluginError, var: Option<&str>) {
        if error.kind() == ErrorKind::RequirementNotMet {
            self.unmet.get_or_insert_with(|| match var {
                Some(var) => error.context(var),
                None => error,
            });
            return;
        }
        let message = var.map_or_else(
            || error.message().to_owned(),
            |var| format!("{var}: {}", error.message()),
        );
        self.failures.push((error.kind(), message));
    }

    fn answer(self) -> Result<DetectResult, PluginError> {
        if let Some(unmet) = self.unmet {
            return Err(unmet);
        }
        let Some(&(kind, _)) = self.failures.first() else {
            return Ok(DetectResult::not_found());
        };
        let messages: Vec<&str> = self
            .failures
            .iter()
            .map(|(_, message)| message.as_str())
            .collect();
        Err(PluginError::new(
            kind,
            format!(
                "Credentials were found but can't be used: {}",
                messages.join("; ")
            ),
        ))
    }
}

/// A method's fields. An empty field is absent, except to
/// [`MethodFields::take_given`].
struct MethodFields(HashMap<String, String>);

impl MethodFields {
    fn take(&mut self, name: &str) -> Option<String> {
        self.take_given(name).filter(|value| !value.is_empty())
    }

    /// The field's trimmed value, even when empty.
    fn take_given(&mut self, name: &str) -> Option<String> {
        self.0.remove(name).map(|value| value.trim().to_owned())
    }
}

/// Reads the credentials document at `path`, which `what` names, and parses it with `parse`.
async fn read_document(
    path: &AbsolutePath,
    what: &str,
    parse: fn(String) -> Result<Document, DocumentError>,
) -> Result<Document, PluginError> {
    let text = files::read_text(path, MAX_DOCUMENT_BYTES)
        .await
        .map_err(|error| {
            let kind = match error {
                ReadError::NotFound => ErrorKind::NotSignedIn,
                ReadError::TooLarge(_)
                | ReadError::NotText
                | ReadError::NotAFile
                | ReadError::Io(_) => ErrorKind::InvalidParams,
            };
            PluginError::new(
                kind,
                format!("{what} {}: the file {error}", shown_path(path)),
            )
        })?;
    parse(text).map_err(|error| invalid_params(format!("{what} {} {error}", shown_path(path))))
}

/// The region choice a sign-in saved under `state_dir`, or none.
async fn saved_choice(state_dir: &Path) -> Result<RegionChoice, PluginError> {
    let path = state_dir.join(REGION_FILE);
    let text = match files::read_text(&path, MAX_NAME_BYTES).await {
        Ok(text) => Some(text),
        Err(ReadError::NotFound) => None,
        Err(error) => {
            return Err(PluginError::new(
                ErrorKind::Internal,
                format!("The saved region {}: the file {error}", shown_path(&path)),
            ));
        }
    };
    RegionChoice::parse(text).map_err(|NotARegion| {
        PluginError::new(
            ErrorKind::Internal,
            format!(
                "The saved region {} is not a region name. Delete it and sign in again.",
                shown_path(&path)
            ),
        )
    })
}

/// Saves `choice` under `state_dir`, or removes the saved one when it is
/// unset.
async fn save_choice(
    state_dir: &Path,
    choice: &RegionChoice,
    owner_only: &OwnerOnly,
) -> Result<(), PluginError> {
    let path = state_dir.join(REGION_FILE);
    let (saved, failed) = match choice.text() {
        None => (files::remove(state_dir, REGION_FILE).await, "deleted"),
        Some(text) => (
            files::write_private(state_dir, REGION_FILE, text.as_bytes(), owner_only)
                .await
                .map(|_path| ()),
            "saved",
        ),
    };
    saved.map_err(|error| {
        PluginError::new(
            ErrorKind::Internal,
            format!(
                "The region choice {} could not be {failed}: {error}",
                shown_path(&path)
            ),
        )
    })
}

/// The `configuration` field's choices: the configuration an absent field
/// uses, then [`NO_CONFIGURATION`], then the rest of gcloud's
/// configurations, each with its [`Configuration::detail`]. One whose file
/// can't be used, or set up for another account than the Application Default
/// Credentials sign in as, is unavailable. Without a `prover`, accounts aren't
/// compared. With more than it can list, none, so the field takes any name
/// instead of hiding some.
async fn configuration_choices<A: GoogleApi>(
    env: &HashMap<String, String>,
    prover: Option<&Prover<'_, A>>,
) -> Vec<Choice> {
    let no_configuration = Choice {
        detail: None,
        label: "No configuration".to_owned(),
        unavailable: None,
        value: NO_CONFIGURATION.to_owned(),
    };
    let root = match Root::resolve(env) {
        Ok(Some(root)) => root,
        Ok(None) => return vec![no_configuration],
        Err(error) => {
            log(format_args!("{}", error.message()));
            return vec![no_configuration];
        }
    };
    let Some(names) = root.all_configuration_names().await else {
        return Vec::new();
    };
    let untouched = match untouched_configuration(&root, env).await {
        Untouched::Held(name) => Some(name),
        Untouched::Missing(_) | Untouched::Invalid | Untouched::Unset => None,
    };
    let rest = names
        .into_iter()
        .filter(|name| Some(name) != untouched.as_ref());
    let mut listed = Vec::new();
    for name in untouched.iter().cloned().chain(rest) {
        let configuration = root.configuration(&name).await;
        listed.push((name, configuration));
    }
    let user = if let Some(prover) = prover
        && listed
            .iter()
            .any(|(_, c)| matches!(c, Ok(Some(c)) if c.account.is_some()))
    {
        adc_user(&root, prover).await
    } else {
        None
    };
    let mut choices: Vec<Choice> = listed
        .into_iter()
        .map(|(name, configuration)| {
            let value = name.as_str().to_owned();
            let label = if Some(&name) == untouched.as_ref() {
                format!("{value} (active)")
            } else {
                value.clone()
            };
            let (detail, unavailable) = match configuration {
                Ok(Some(c)) => (c.detail(), unavailable(&c, user.as_deref())),
                Ok(None) => (None, None),
                Err(error) => (None, Some(format!("Its file {error}"))),
            };
            Choice {
                detail,
                label,
                unavailable,
                value,
            }
        })
        .collect();
    choices.insert(usize::from(untouched.is_some()), no_configuration);
    choices
}

/// Why signing in with `configuration` fails: it was set up for another
/// account than `user`.
fn unavailable(configuration: &Configuration, user: Option<&str>) -> Option<String> {
    let account = configuration.account.as_deref()?;
    session::another_account(account, user?).then(|| {
        let shown = quoted(account, MAX_UNAVAILABLE_ACCOUNT_CHARS);
        format!("Set up for another account: {shown}")
    })
}

/// The most characters `unavailable` shows of an account, so that the most
/// configurations gcloud lists, with the longest names, fit in one line.
const MAX_UNAVAILABLE_ACCOUNT_CHARS: usize = 64;

/// How long `configure` waits for Google to say who the Application Default
/// Credentials sign in as.
const USER_WAIT: Duration = Duration::from_secs(5);

/// Who the Application Default Credentials sign in as, when they are a
/// user's login and Google says so within [`USER_WAIT`].
async fn adc_user<A: GoogleApi>(root: &Root, prover: &Prover<'_, A>) -> Option<String> {
    let user = async {
        match root.adc().await? {
            Some(document) => prover.user(&Credential::Document(document)).await,
            None => Ok(None),
        }
    };
    let unmarked = "No configuration is marked as set up for another account";
    let kind = match timeout(USER_WAIT, user).await {
        Ok(Ok(user)) => return user,
        Ok(Err(error)) => error.kind(),
        Err(_elapsed) => ErrorKind::TimedOut,
    };
    log(format_args!("{unmarked}: {kind}"));
    None
}

/// Writes `message` to standard error, the protocol's log.
fn log(message: fmt::Arguments<'_>) {
    match writeln!(io::stderr().lock(), "runbooks-credential-google: {message}") {
        // A log line standard error cannot take has nowhere else to go.
        Ok(()) | Err(_) => {}
    }
}

fn methods(
    configurations: Vec<Choice>,
    oauth_unavailable: Option<MethodUnavailable>,
) -> Vec<Method> {
    let field = |name: &str, label: &str, secret: bool| Field {
        choices: Vec::new(),
        label: label.to_owned(),
        name: name.to_owned(),
        required: false,
        secret,
    };
    vec![
        Method {
            fields: vec![
                field("key", "Service account key (JSON)", true),
                field("keyFile", "Key file", false),
                field("project", "Project ID", false),
                field(DEFAULT_REGION, "Default Region", false),
            ],
            label: "Service Account Key".to_owned(),
            name: SERVICE_ACCOUNT.to_owned(),
            one_of: vec![vec!["key".to_owned(), "keyFile".to_owned()]],
            unavailable: None,
        },
        Method {
            fields: vec![
                field("clientId", "OAuth client ID", false),
                field("clientSecret", "OAuth client secret", true),
                field("clientFile", "OAuth client file", false),
                field(DEFAULT_REGION, "Default Region", false),
            ],
            label: "Google Sign-In".to_owned(),
            name: OAUTH.to_owned(),
            one_of: Vec::new(),
            unavailable: oauth_unavailable,
        },
        Method {
            fields: vec![
                Field {
                    choices: configurations,
                    ..field("configuration", "gcloud configuration", false)
                },
                field(DEFAULT_REGION, "Default Region", false),
            ],
            label: "gcloud Config".to_owned(),
            name: GCLOUD.to_owned(),
            one_of: Vec::new(),
            unavailable: None,
        },
    ]
}

/// Whether `project` isn't pending deletion. Google lists those too; gcloud
/// hides them.
fn live(project: &Project) -> bool {
    project
        .state
        .as_deref()
        .is_none_or(|state| state == "ACTIVE")
}

/// The project whose ID or number was typed, checked as a pinned one is:
/// refused when Google says `principal` can't read it or rejects it, taken as
/// typed when Google can't say. Text that isn't a [`ProjectId`] is refused
/// before any call. The refusal doesn't repeat what was typed.
async fn typed_project<A: GoogleApi>(
    api: &A,
    token: &Secret,
    typed: &str,
    principal: &str,
) -> Result<Project, PluginError> {
    let refused = || {
        invalid_params(format!(
            "Type the ID of a project {} can read, such as {EXAMPLE_PROJECT}.",
            quoted(principal, MAX_QUOTED_CHARS)
        ))
    };
    let id = ProjectId::new(typed.trim().to_owned()).ok_or_else(refused)?;
    match api.get_project(token, &id).await {
        Ok(project) => Ok(project),
        Err(error) if denies_project(&error) || rejects_argument(&error) => Err(refused()),
        Err(_unanswered) => Ok(Project {
            id,
            display_name: None,
            state: None,
        }),
    }
}

fn rejects_argument(error: &ApiError) -> bool {
    matches!(
        error,
        ApiError::Status { status: 400, rpc_status: Some(code), .. } if code == "INVALID_ARGUMENT"
    )
}

/// Up to [`MAX_PROJECTS`] live projects the token can see, from at most
/// [`MAX_PAGES`] pages, and `Some(true)` when it left a live project out.
async fn live_projects<A: GoogleApi>(
    api: &A,
    token: &Secret,
    origin: Origin,
) -> Result<(Vec<Project>, Option<bool>), PluginError> {
    let mut projects = Vec::new();
    let mut page_token = None;
    for _page in 0..MAX_PAGES {
        let page = api
            .search_projects(token, page_token.as_deref(), PAGE_SIZE)
            .await
            .map_err(|error| api_error(&error, origin))?;
        projects.extend(page.projects.into_iter().filter(live));
        page_token = page.next_page_token;
        if page_token.is_none() || projects.len() > MAX_PROJECTS {
            let more = (projects.len() > MAX_PROJECTS).then_some(true);
            projects.truncate(MAX_PROJECTS);
            return Ok((projects, more));
        }
    }
    Err(PluginError::new(
        ErrorKind::Internal,
        format!("searchProjects kept paging past {MAX_PAGES} pages"),
    ))
}

/// The zones of `project` that are up and not deprecated, from at most
/// [`MAX_ZONE_PAGES`] pages.
async fn open_zones<A: GoogleApi>(
    api: &A,
    token: &Secret,
    project: &ProjectId,
    origin: Origin,
) -> Result<Vec<Zone>, PluginError> {
    let mut zones = Vec::new();
    let mut page_token = None;
    for _page in 0..MAX_ZONE_PAGES {
        let page = api
            .list_zones(token, project, page_token.as_deref())
            .await
            .map_err(|error| zones_error(&error, origin, project.as_str()))?;
        zones.extend(page.zones);
        page_token = page.next_page_token;
        if page_token.is_none() {
            return Ok(zones);
        }
    }
    Err(PluginError::new(
        ErrorKind::Internal,
        format!("zones.list kept paging past {MAX_ZONE_PAGES} pages"),
    ))
}

/// A list `choices` reads from the selected project's zones.
enum ZoneList {
    /// Their regions.
    Regions,
    /// The zones, only the named region's if given one.
    Zones(Option<String>),
}

impl ZoneList {
    fn parse(params: ChoicesParams) -> Result<Self, PluginError> {
        match (params.list.as_str(), params.parent) {
            (REGION_LIST, None) => Ok(Self::Regions),
            (REGION_LIST, Some(_)) => Err(invalid_params("The region list takes no parent.")),
            (ZONE_LIST, region) => Ok(Self::Zones(region.map(String::from))),
            (other, _) => Err(invalid_params(format!(
                "this plugin has no choice list {}",
                quoted(other, MAX_QUOTED_CHARS)
            ))),
        }
    }

    /// The names it lists from `zones`, each once, in order.
    fn choices(&self, zones: Vec<Zone>) -> Vec<Choice> {
        let names: BTreeSet<String> = zones
            .into_iter()
            .filter_map(|zone| match self {
                Self::Regions => Some(zone.region),
                Self::Zones(region) => region
                    .as_ref()
                    .is_none_or(|region| *region == zone.region.as_str())
                    .then_some(zone.name),
            })
            .map(String::from)
            .collect();
        names
            .into_iter()
            .map(|name| Choice {
                detail: None,
                label: name.clone(),
                unavailable: None,
                value: name,
            })
            .collect()
    }
}

/// A detection source, checked before any is read.
enum Lookup {
    Vars {
        vars: HashMap<String, String>,
        prefix: Prefix,
        name: &'static str,
        /// A values source's block, which a credential found here names as
        /// its source.
        from: Option<String>,
    },
    /// gcloud's Application Default Credentials file.
    Adc,
    /// gcloud's active configuration, with the Application Default Credentials.
    Gcloud,
}

impl<A: GoogleApi> CredentialPlugin for GooglePlugin<A> {
    async fn configure(&self, params: ConfigureParams) -> Result<ConfigureResult, PluginError> {
        let state_dir = PathBuf::from(&params.state_dir);
        let settings = Settings::parse(params.settings)?;
        files::create_private_dir(&state_dir)
            .await
            .map_err(|error| {
                PluginError::new(
                    ErrorKind::Internal,
                    format!("stateDir could not be created: {error}"),
                )
            })?;
        let region = saved_choice(&state_dir).await?;
        let ca_bundle = match &params.ca_bundle_file {
            None => None,
            Some(path) => Some(read_ca_bundle(Path::new(path)).await?),
        };
        let network = Network {
            ca_bundle,
            proxy: params.proxy.clone(),
        };
        let api = (self.connect)(&network).map_err(|error| match error {
            NetworkError::CaBundle => unusable_ca_bundle(),
            NetworkError::Proxy => refused_proxy(),
            NetworkError::Client => PluginError::new(ErrorKind::TlsError, error.to_string()),
        })?;
        let prover = (params.detection_off != Some(true)).then(|| self.prover(&api));
        let configurations = configuration_choices(&self.host.env, prover.as_ref()).await;
        {
            let mut state = self.state();
            state.configured = Some(Configured {
                api: Arc::new(api),
                state_dir,
                settings,
            });
            state.region = region;
        }
        Ok(ConfigureResult {
            choice_lists: [REGION_LIST, ZONE_LIST]
                .into_iter()
                .map(|list| MaxChars::try_from(list.to_owned()))
                .collect::<Result<_, _>>()
                .map_err(|error| {
                    PluginError::new(
                        ErrorKind::Internal,
                        format!("a choice list's name is {error}"),
                    )
                })?,
            cloud: Some(ConfigureResultCloud::Gcp),
            driver_version: env!("CARGO_PKG_VERSION").to_owned(),
            levels: vec![Level {
                chosen: LevelChosen::AfterSignIn,
                label: "Project".to_owned(),
                name: PROJECT.to_owned(),
                optional: Some(true),
                reach: None,
                typed: Some(LevelTyped {
                    label: "Other project…".to_owned(),
                    placeholder: Some(EXAMPLE_PROJECT.to_owned()),
                }),
            }],
            methods: methods(configurations, oauth::unavailable(&self.host.env)),
            names: session::names(),
            protocol_version: PROTOCOL_VERSION.to_owned(),
            requirements: vec![RequirementKind::Scopes],
            sources: vec![ADC.to_owned(), GCLOUD.to_owned()],
        })
    }

    async fn detect(&self, params: DetectParams) -> Result<DetectResult, PluginError> {
        let constraints = Constraints::parse(&params.pins, &params.requirements)?;
        let mut lookups = Vec::new();
        let mut problems = Vec::new();
        for source in params.sources {
            match source {
                Source::Env { prefix } => match Prefix::parse(prefix) {
                    Ok(prefix) => lookups.push(Lookup::Vars {
                        vars: self.host.env.clone(),
                        prefix,
                        name: "env",
                        from: None,
                    }),
                    Err(prefix) => problems.push(format!(
                        "env prefix {} must match ^[A-Z][A-Z0-9_]*_$",
                        shown_name(&prefix)
                    )),
                },
                Source::Values { values, from } => lookups.push(Lookup::Vars {
                    vars: values,
                    prefix: Prefix::default(),
                    name: "values",
                    from: Some(from),
                }),
                Source::Named { name } => match name.as_str() {
                    ADC => lookups.push(Lookup::Adc),
                    GCLOUD => lookups.push(Lookup::Gcloud),
                    _ => problems.push(format!(
                        "this plugin has no detection source named {}; its named sources are {ADC} and {GCLOUD}",
                        shown_name(&name)
                    )),
                },
            }
        }
        if !problems.is_empty() {
            return Err(invalid_params(listed(&problems, "; ", MAX_LISTED_ITEMS)));
        }

        // A credential that fails, or lacks a required scope, is skipped for
        // the next.
        let mut refusals = Refusals::default();
        let choice = self.state().region.clone();
        for lookup in lookups {
            let from = match &lookup {
                Lookup::Vars { from, .. } => from.clone(),
                Lookup::Adc | Lookup::Gcloud => None,
            };
            for candidate in self.find(lookup).await {
                let proved = match candidate {
                    Ok((var, candidate)) => self
                        .sign_in_with(candidate, choice.clone(), &constraints)
                        .await
                        .map_err(|error| (error, var)),
                    Err(error) => Err((error, None)),
                };
                match proved {
                    Ok(session) => return Ok(found(session, from)),
                    Err((error, var)) => refusals.add(error, var.as_deref()),
                }
            }
        }
        refusals.answer()
    }

    async fn sign_in(
        &self,
        params: SignInParams,
        prompts: Prompts,
    ) -> Result<SignInResult, PluginError> {
        let constraints = Constraints::parse(&params.pins, &params.requirements)?;
        let session = match params.method.as_str() {
            SERVICE_ACCOUNT => {
                self.sign_in_service_account(params.fields, &constraints)
                    .await?
            }
            OAUTH => {
                self.sign_in_oauth(params.fields, &constraints, &prompts)
                    .await?
            }
            GCLOUD => self.sign_in_gcloud(params.fields, &constraints).await?,
            other => {
                return Err(invalid_params(format!(
                    "this plugin has no sign-in method {other:?}; its methods are {SERVICE_ACCOUNT}, {OAUTH} and {GCLOUD}"
                )));
            }
        };
        Ok(SignInResult(session.identity()))
    }

    async fn targets(&self, params: TargetsParams) -> Result<TargetsResult, PluginError> {
        let api = self.configured()?.api;
        let session = self.session()?;
        let origin = Origin::of(&session.credential);
        let token = self.prover(&api).token(&session.credential).await?;
        let (projects, more) = if let Some(typed) = params.typed {
            (
                vec![typed_project(&*api, &token, &String::from(typed), &session.principal).await?],
                None,
            )
        } else {
            let (projects, more) = live_projects(&*api, &token, origin).await?;
            self.state().project_names.clear();
            (projects, more)
        };
        self.state().project_names.extend(
            projects
                .iter()
                .filter_map(|project| Some((project.id.clone(), project.display_name.clone()?))),
        );
        Ok(TargetsResult {
            more,
            targets: projects
                .into_iter()
                .map(|project| session::target(&project.id, project.display_name.as_deref()))
                .collect(),
        })
    }

    fn select(
        &self,
        params: SelectParams,
    ) -> impl Future<Output = Result<SelectResult, PluginError>> + Send {
        future::ready(self.state().select(params))
    }

    async fn choices(&self, params: ChoicesParams) -> Result<ChoicesResult, PluginError> {
        let list = ZoneList::parse(params)?;
        let api = self.configured()?.api;
        let session = self.session()?;
        let ProjectChoice::Chosen(project) = session.project else {
            return Err(PluginError::new(
                ErrorKind::NotSignedIn,
                "Choose a project first.",
            ));
        };
        let token = self.prover(&api).token(&session.credential).await?;
        let origin = Origin::of(&session.credential);
        let zones = open_zones(&*api, &token, &project.id, origin).await?;
        Ok(ChoicesResult {
            choices: list.choices(zones),
        })
    }

    async fn env(&self) -> Result<EnvResult, PluginError> {
        let state_dir = self.configured()?.state_dir;
        let session = self.session()?;
        if let Some(expired) = session.expires_at.filter(|at| *at <= (self.host.now)()) {
            let at = expired
                .format(&Rfc3339)
                .unwrap_or_else(|_unformattable| expired.to_string());
            return Err(PluginError::new(
                ErrorKind::Expired,
                format!("This access token expired at {at}. Sign in again."),
            ));
        }
        let file = match &session.credential {
            Credential::AccessToken(_) => None,
            Credential::Document(document) => {
                let path = files::write_private(
                    &state_dir,
                    CREDENTIALS_FILE,
                    document.text.expose().as_bytes(),
                    &self.host.owner_only,
                )
                .await
                .map_err(|error| {
                    PluginError::new(
                        ErrorKind::Internal,
                        format!(
                            "The credentials file could not be written under stateDir: {error}"
                        ),
                    )
                })?;
                Some(path.to_string_lossy().into_owned())
            }
        };
        Ok(EnvResult {
            expires_at: session.expires_at.map(Into::into),
            values: session.env_values(file.as_deref()),
        })
    }

    async fn sign_out(&self) -> Result<SignOutResult, PluginError> {
        let state_dir = {
            let mut state = self.state();
            state.session = None;
            state.region = RegionChoice::Unset;
            state.project_names.clear();
            state
                .configured
                .as_ref()
                .map(|configured| configured.state_dir.clone())
        };
        let Some(state_dir) = state_dir else {
            return Ok(SignOutResult(Map::new()));
        };
        let mut failed = Vec::new();
        for name in [CREDENTIALS_FILE, REGION_FILE] {
            if let Err(error) = files::remove(&state_dir, name).await {
                failed.push(format!("{}: {error}", shown_path(&state_dir.join(name))));
            }
        }
        if failed.is_empty() {
            Ok(SignOutResult(Map::new()))
        } else {
            Err(PluginError::new(
                ErrorKind::Internal,
                format!("Signing out could not delete {}", failed.join("; ")),
            ))
        }
    }
}

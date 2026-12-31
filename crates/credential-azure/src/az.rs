//! The one owner of the Azure CLI. The plugin asks [`Az`] in Azure's terms;
//! [`AzCli`] answers by running `az` as a child process with the sign-in's
//! own config directory, and turns its output into those terms.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::{DisplayName, MAX_QUOTED_CHARS, PluginError, quoted, shown_path};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::oneshot;

use crate::claims::{Principal, principal_of_token};
use crate::cloud::Cloud;
use crate::id_token::IdTokens;
use crate::ids::{LocationName, ObjectId, SubscriptionId, TenantId, TenantRef};
use crate::process_tree::{GONE_WAIT, Killer, ProcessTree, STOP_GRACE};
use crate::service_principal::{Credential, FederatedToken, Secret, ServicePrincipal};
use crate::shown::QUOTED_CHARS;

/// Where the error for a missing `az` sends the person to install it.
pub const AZ_INSTALL_URL: &str = "https://learn.microsoft.com/cli/azure/install-azure-cli";

/// How long one `az` call that needs no person may take.
pub const AZ_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an interactive `az login` may wait for the person.
pub const LOGIN_TIMEOUT: Duration = Duration::from_mins(15);

/// The most `az` may print to standard output: `az account list` for a
/// large directory is a few hundred kilobytes.
const MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// How much of `az`'s standard error is kept to explain a failure: its last
/// lines, up to this many bytes. The rest is read and dropped.
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// How long before `expires_on` `az` stops serving a cached access token:
/// MSAL's `if expires_in < 5*60:  # Then consider it expired`
/// (`msal/application.py`, MSAL 1.39.0 in azure-cli 2.93.0).
const CACHE_MARGIN: time::Duration = time::Duration::minutes(5);

/// The most a federated token file may hold. An OIDC token is a few
/// kilobytes.
pub const MAX_FEDERATED_TOKEN_BYTES: u64 = 64 * 1024;

/// Settings for every `az` the plugin runs: no prompts for a new login
/// experience, no colour, no telemetry, no survey, only errors on stderr.
const QUIET: [(&str, &str); 5] = [
    ("AZURE_CORE_LOGIN_EXPERIENCE_V2", "off"),
    ("AZURE_CORE_NO_COLOR", "true"),
    ("AZURE_CORE_ONLY_SHOW_ERRORS", "true"),
    ("AZURE_CORE_COLLECT_TELEMETRY", "false"),
    ("AZURE_CORE_SURVEY_MESSAGE", "false"),
];

/// Azure's tenant list, "Tenants - List" in
/// <https://learn.microsoft.com/en-us/rest/api/resources/tenants/list?view=rest-resources-2022-12-01>.
const TENANTS_URL: &str = "/tenants?api-version=2022-12-01";

const TENANTS_COMMAND: &str = "az rest /tenants";

/// A guard against a tenant list that never ends.
const MAX_TENANT_PAGES: usize = 100;

/// The most tenants kept from Azure's tenant list. `targets` answers 400 in
/// one line under 1 MiB, even with each name and domain a [`DisplayName`]
/// of 256 four-byte characters. The tenants `az account list` holds come on
/// top, uncapped.
const MAX_TENANTS: usize = 400;

/// How long the tenant list's pages after the first may take, together, so
/// a slow page holds up a sign-in no longer.
const TENANT_PAGES_TIME: Duration = Duration::from_secs(30);

/// `az`'s CA bundle in a sign-in's config directory.
const CA_BUNDLE: &str = "ca-bundle.pem";

/// Where [`CA_BUNDLE`] is written before it is renamed into place.
const CA_BUNDLE_PARTIAL: &str = "ca-bundle.pem.partial";

/// The PEM certificates `az` trusts in place of its own.
#[derive(Clone)]
struct Trusted {
    pem: Arc<[u8]>,
    /// Held by the call writing [`CA_BUNDLE`].
    writing: Arc<tokio::sync::Mutex<()>>,
}

impl Trusted {
    /// [`CA_BUNDLE`] in `config`, written there whole by the first call.
    async fn in_dir(&self, config: &Path) -> Result<PathBuf, PluginError> {
        let path = config.join(CA_BUNDLE);
        let _writing = self.writing.lock().await;
        let exists = tokio::fs::try_exists(&path)
            .await
            .map_err(|error| unwritable(&path, &error))?;
        if !exists {
            let partial = config.join(CA_BUNDLE_PARTIAL);
            tokio::fs::write(&partial, &self.pem)
                .await
                .map_err(|error| unwritable(&partial, &error))?;
            tokio::fs::rename(&partial, &path)
                .await
                .map_err(|error| unwritable(&path, &error))?;
        }
        Ok(path)
    }
}

fn unwritable(path: &Path, error: &std::io::Error) -> PluginError {
    PluginError::new(
        ErrorKind::Internal,
        format!(
            "az's CA bundle {} could not be written: {error}",
            shown_path(path)
        ),
    )
}

/// The config directory one sign-in's `az` runs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AzDir {
    /// `AZURE_CONFIG_DIR`.
    pub config: PathBuf,
    /// `AZURE_EXTENSION_DIR`. `None` leaves `az` its default, a
    /// `cliextensions` directory inside `config`.
    pub extensions: Option<PathBuf>,
}

/// How an `az login` with a person signs them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interactive {
    /// `az login`, which opens a browser.
    Browser,
    /// `az login --use-device-code`.
    DeviceCode,
}

/// Which subscription list [`Az::accounts`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listing {
    /// The one `az` saved when it signed in.
    Saved,
    /// Fetched again from Azure first (`--refresh`). `az` keeps an
    /// account's saved list when fetching it fails.
    Refreshed,
}

/// Where the person enters a device code, and the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCode {
    /// The page to open.
    pub url: String,
    /// The code to enter there.
    pub code: String,
}

/// A subscription, as `az account list` has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    /// Its id.
    pub id: SubscriptionId,
    /// Its name as a [`DisplayName`], or its id when `az` gives none.
    pub name: String,
    /// The tenant it belongs to.
    pub tenant_id: TenantId,
}

/// What a login can use, as `az account list --all` has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Accounts {
    /// Enabled subscriptions.
    pub subscriptions: Vec<Subscription>,
    /// Every tenant the login holds, including those with no subscription,
    /// with the account that makes it a bare `az`'s default: its
    /// tenant-level entry, else its first enabled subscription, else its
    /// first.
    pub defaults: BTreeMap<TenantId, SubscriptionId>,
    /// The account a bare `az` uses: az's default.
    pub in_use: Option<Account>,
    /// Names the login gives the tenants it holds.
    pub named: Vec<Tenant>,
}

/// An account `az` holds: a subscription, or a tenant-level account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The subscription's id, or the tenant's for a tenant-level account.
    pub id: SubscriptionId,
    /// The tenant it belongs to.
    pub tenant_id: TenantId,
}

/// A tenant the login can see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tenant {
    /// Its id.
    pub id: TenantId,
    /// The name its administrator gave it.
    pub display_name: Option<DisplayName>,
    /// Its default domain.
    pub domain: Option<DisplayName>,
}

impl Tenant {
    /// Its display name, or else its default domain.
    #[must_use]
    pub fn name(&self) -> Option<&DisplayName> {
        self.display_name.as_ref().or(self.domain.as_ref())
    }
}

/// A physical region, as Azure's location list has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    /// Its name, such as `eastus`.
    pub name: LocationName,
    /// Such as `East US`.
    pub display_name: DisplayName,
    /// Such as `(US) East US`.
    pub regional_display_name: Option<DisplayName>,
}

/// What an access token from `az account get-access-token` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Who it was issued to.
    pub principal: Principal,
    /// When `az` stops serving it, 5 minutes before it expires, if `az` says
    /// when that is.
    pub expires_at: Option<OffsetDateTime>,
}

/// Why Azure would not give a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The tenant wants multi-factor authentication.
    NeedsMfa,
    /// The tenant wants the person to sign in again, or to consent.
    NeedsSignIn,
    /// The person can't use the tenant, however they sign in.
    NoAccess,
}

impl Refusal {
    /// The refusal `text` from `az` names by its AADSTS code, else by its
    /// words.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        let text = text.to_lowercase();
        Self::by_code(&text).or_else(|| {
            if text.contains("does not exist in tenant")
                || text.contains("not found in the directory")
            {
                Some(Self::NoAccess)
            } else if text.contains("interactive authentication is needed") || says_no_login(&text)
            {
                Some(Self::NeedsSignIn)
            } else {
                None
            }
        })
    }

    /// The refusal lower-case `text` names by its AADSTS code.
    fn by_code(text: &str) -> Option<Self> {
        text.split("aadsts").skip(1).find_map(|rest| {
            let code = rest.split(|c: char| !c.is_ascii_digit()).next()?;
            match code {
                "50072" | "50074" | "50076" | "50078" | "50079" | "50158" => Some(Self::NeedsMfa),
                "50132" | "50173" | "65001" | "70043" | "500133" | "700082" => {
                    Some(Self::NeedsSignIn)
                }
                "50020" | "50034" | "50053" | "50057" | "50059" | "50128" | "53003" | "90002"
                | "500011" | "530003" | "530032" => Some(Self::NoAccess),
                _ => None,
            }
        })
    }

    /// An error's kind for this refusal, and what it adds to say.
    const fn kind(self) -> (ErrorKind, &'static str) {
        match self {
            Self::NeedsSignIn => (
                ErrorKind::Expired,
                " The Azure CLI sign-in has expired: sign in again.",
            ),
            Self::NeedsMfa | Self::NoAccess => (ErrorKind::AccessDenied, ""),
        }
    }
}

/// Whether lower-case `text` is az saying it holds no login at all.
fn says_no_login(text: &str) -> bool {
    ["please run 'az login'", "not logged in"]
        .iter()
        .any(|words| text.contains(words))
}

/// A token `az` did not give.
#[derive(Clone, Debug)]
pub struct TokenError {
    /// Why Azure refused it, if `az` said.
    pub refusal: Option<Refusal>,
    /// The error, as any other `az` call gives it.
    pub error: Box<PluginError>,
}

impl From<TokenError> for PluginError {
    fn from(failed: TokenError) -> Self {
        *failed.error
    }
}

impl From<PluginError> for TokenError {
    fn from(error: PluginError) -> Self {
        Self {
            refusal: None,
            error: Box::new(error),
        }
    }
}

/// The Azure CLI, in Azure's terms. Every call names the config directory
/// of the sign-in it is about. Dropping a call's future stops its `az`.
pub trait Az: Clone + Send + Sync + 'static {
    /// # Errors
    ///
    /// `toolMissing` when there is no `az` to run: the error every other
    /// call answers.
    fn installed(&self) -> Result<(), PluginError>;

    /// Makes `cloud` the one `dir`'s `az` signs in to and calls.
    fn set_cloud(
        &self,
        dir: &AzDir,
        cloud: Cloud,
    ) -> impl Future<Output = Result<(), PluginError>> + Send;

    /// The cloud `dir`'s `az` is in, if a block can name it.
    fn cloud(&self, dir: &AzDir)
    -> impl Future<Output = Result<Option<Cloud>, PluginError>> + Send;

    /// Signs in to `dir`. A device code is sent on `device_code` as soon as
    /// `az` prints it.
    fn login(
        &self,
        dir: &AzDir,
        how: Interactive,
        tenant: Option<&TenantRef>,
        device_code: oneshot::Sender<DeviceCode>,
    ) -> impl Future<Output = Result<(), PluginError>> + Send;

    /// Signs `principal` in to `dir`, with no person involved.
    fn login_service_principal(
        &self,
        dir: &AzDir,
        principal: &ServicePrincipal,
    ) -> impl Future<Output = Result<(), PluginError>> + Send;

    /// `dir`'s access token, in `tenant` or in its default tenant.
    fn token(
        &self,
        dir: &AzDir,
        tenant: Option<&TenantRef>,
    ) -> impl Future<Output = Result<Token, TokenError>> + Send;

    /// The subscriptions and tenants `dir`'s login can use, from `listing`.
    fn accounts(
        &self,
        dir: &AzDir,
        listing: Listing,
    ) -> impl Future<Output = Result<Accounts, PluginError>> + Send;

    /// The tenants the login can see, including those it is a guest in,
    /// from Azure's tenant list in `cloud`.
    fn tenants(
        &self,
        dir: &AzDir,
        cloud: Option<Cloud>,
    ) -> impl Future<Output = Result<TenantList, PluginError>> + Send;

    /// Makes `subscription` the default for a bare `az` in `dir`.
    fn set_subscription(
        &self,
        dir: &AzDir,
        subscription: &SubscriptionId,
    ) -> impl Future<Output = Result<(), PluginError>> + Send;

    /// The names, in lower case, of the roles `principal` holds at `scope`:
    /// assigned there or above it, to it or to one of its groups. `az` asks
    /// through `account`, else through its default.
    fn role_names(
        &self,
        dir: &AzDir,
        scope: &str,
        principal: &ObjectId,
        account: Option<&SubscriptionId>,
    ) -> impl Future<Output = Result<BTreeSet<String>, PluginError>> + Send;

    /// The physical regions in Azure's location list for `subscription`.
    fn locations(
        &self,
        dir: &AzDir,
        subscription: &SubscriptionId,
    ) -> impl Future<Output = Result<Vec<Location>, PluginError>> + Send;
}

/// [`Az`] by running the Azure CLI.
#[derive(Clone)]
pub struct AzCli {
    /// `None` when `main` found no `az` on `PATH`.
    program: Option<PathBuf>,
    env: Vec<(OsString, OsString)>,
    killer: Killer,
    /// Where a requested federated token comes from.
    id_tokens: IdTokens,
    trusted: Option<Trusted>,
}

/// The environment's names only: its values may hold the person's secrets.
impl fmt::Debug for AzCli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzCli")
            .field("program", &self.program)
            .field(
                "env",
                &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .field("killer", &self.killer)
            .field("id_tokens", &self.id_tokens)
            .finish_non_exhaustive()
    }
}

impl AzCli {
    /// Runs `program` with exactly `env`, plus the sign-in's config
    /// directory and settings that keep `az` quiet. `killer` ends a call's
    /// `az`, and what it started, when the call times out or is dropped.
    /// `id_tokens` requests a federated token a sign-in asks for. `az`
    /// trusts the PEM certificates in `ca_bundle` in place of its own.
    #[must_use]
    pub fn new(
        program: Option<PathBuf>,
        env: Vec<(OsString, OsString)>,
        killer: Killer,
        id_tokens: IdTokens,
        ca_bundle: Option<Arc<[u8]>>,
    ) -> Self {
        Self {
            program,
            env,
            killer,
            id_tokens,
            trusted: ca_bundle.map(|pem| Trusted {
                pem,
                writing: Arc::default(),
            }),
        }
    }

    async fn run(
        &self,
        dir: &AzDir,
        command: &str,
        args: &[&str],
        timeout: Duration,
        input: Option<&Secret>,
        mut on_stderr_line: impl FnMut(&str) + Send,
    ) -> Result<Vec<u8>, PluginError> {
        let Some(program) = &self.program else {
            return Err(az_missing());
        };
        let mut child = Command::new(program);
        child
            .args(args)
            .arg("--only-show-errors")
            .env_clear()
            .envs(self.env.iter().map(|(key, value)| (key, value)))
            .envs(QUIET)
            .env("AZURE_CONFIG_DIR", &dir.config)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(extensions) = &dir.extensions {
            child.env("AZURE_EXTENSION_DIR", extensions);
        }
        if let Some(trusted) = &self.trusted {
            child.env("REQUESTS_CA_BUNDLE", trusted.in_dir(&dir.config).await?);
        }
        let spawned = ProcessTree::spawn(&mut child, self.killer.clone(), GONE_WAIT);
        let mut tree = spawned.map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                az_missing()
            } else {
                PluginError::new(
                    ErrorKind::Internal,
                    format!("could not start {}: {error}", program.display()),
                )
            }
        })?;
        let child = tree.child();
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let write = async {
            if let (Some(mut stdin), Some(input)) = (stdin, input) {
                // An az that exits without reading it says why on stderr.
                let _unread = stdin.write_all(input.expose().as_bytes()).await;
                // Dropping stdin closes it: az reads to the end.
            }
        };
        let finished = tokio::time::timeout(timeout, async {
            let ((), stdout, stderr) = tokio::join!(
                write,
                read_capped(stdout),
                read_stderr(stderr, &mut on_stderr_line)
            );
            // Reaped once its output has closed: until then, a process az
            // left holding that output is still in the group a stop ends.
            (stdout, stderr, tree.child().wait().await)
        })
        .await;
        let Ok((stdout, stderr, status)) = finished else {
            tree.stop(STOP_GRACE).await;
            return Err(PluginError::new(
                ErrorKind::TimedOut,
                format!(
                    "{command} did not finish within {} seconds",
                    timeout.as_secs()
                ),
            ));
        };
        let read_failed = |error: std::io::Error| {
            PluginError::new(
                ErrorKind::Internal,
                format!("reading the output of {command}: {error}"),
            )
        };
        let (stdout, stderr, status) = (
            stdout.map_err(read_failed)?,
            stderr.map_err(read_failed)?,
            status.map_err(read_failed)?,
        );
        if !status.success() {
            let stderr: Vec<String> = match input {
                Some(secret) => stderr.iter().map(|line| secret.redact(line)).collect(),
                None => stderr,
            };
            return Err(failure(command, &stderr));
        }
        stdout.ok_or_else(|| {
            PluginError::new(
                ErrorKind::Internal,
                format!("{command} printed more than {MAX_STDOUT_BYTES} bytes"),
            )
        })
    }

    async fn run_json<T: DeserializeOwned>(
        &self,
        dir: &AzDir,
        command: &str,
        args: &[&str],
    ) -> Result<T, PluginError> {
        let mut args = args.to_vec();
        args.extend(["-o", "json"]);
        let stdout = self
            .run(dir, command, &args, AZ_TIMEOUT, None, |_| ())
            .await?;
        json(command, &stdout)
    }
}

/// `stdout` as the JSON `command` documents.
fn json<T: DeserializeOwned>(command: &str, stdout: &[u8]) -> Result<T, PluginError> {
    // serde's message can quote what it refused, which may be a token.
    serde_json::from_slice(stdout).map_err(|_refused| {
        PluginError::new(
            ErrorKind::Internal,
            format!("{command} printed something other than the JSON it documents"),
        )
    })
}

/// One page of Azure's tenant list.
#[derive(Deserialize)]
struct TenantPage {
    #[serde(default)]
    value: Vec<RawTenant>,
    #[serde(rename = "nextLink")]
    next_link: Option<String>,
}

#[derive(Deserialize)]
struct RawTenant {
    #[serde(rename = "tenantId")]
    tenant_id: Option<String>,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    #[serde(rename = "defaultDomain")]
    default_domain: Option<String>,
}

impl RawTenant {
    fn tenant(self) -> Option<Tenant> {
        Some(Tenant {
            id: TenantId::parse(self.tenant_id.as_deref()?)?,
            display_name: self.display_name.as_deref().and_then(DisplayName::new),
            domain: self.default_domain.as_deref().and_then(DisplayName::new),
        })
    }
}

/// Azure's tenant list, as far as the plugin read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantList {
    /// Every tenant it holds.
    Complete(Vec<Tenant>),
    /// The tenants read before the read stopped early.
    Partial {
        /// What it read.
        tenants: Vec<Tenant>,
        /// Why it stopped.
        why: String,
    },
}

/// Azure's tenant list, each page read from its URL by `read`: the first,
/// then each page's `nextLink`. It stops early, keeping what it read, at a
/// later page that fails, at a link [`next_page`] refuses, past
/// [`MAX_TENANTS`] tenants, or once the pages after the first have taken
/// [`TENANT_PAGES_TIME`].
///
/// # Errors
///
/// `read`'s, for the first page.
async fn tenant_pages<F, Fut>(
    resource_manager: Option<&str>,
    mut read: F,
) -> Result<TenantList, PluginError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<TenantPage, PluginError>>,
{
    let mut asked = vec![TENANTS_URL.to_owned()];
    let mut page = read(TENANTS_URL.to_owned()).await?;
    let started = tokio::time::Instant::now();
    let mut tenants = Vec::new();
    let stopped = loop {
        tenants.extend(page.value.into_iter().filter_map(RawTenant::tenant));
        if tenants.len() > MAX_TENANTS {
            tenants.truncate(MAX_TENANTS);
            break Some(format!("it holds more than {MAX_TENANTS} tenants"));
        }
        let next = match next_page(page.next_link, resource_manager, &asked) {
            Ok(Some(next)) => next,
            Ok(None) => break None,
            Err(refused) => break Some(refused),
        };
        asked.push(next.clone());
        let left = TENANT_PAGES_TIME.saturating_sub(started.elapsed());
        page = match tokio::time::timeout(left, read(next)).await {
            Ok(Ok(page)) => page,
            Ok(Err(error)) => {
                break Some(format!(
                    "a later page failed: {}",
                    quoted(&error.to_string(), QUOTED_CHARS)
                ));
            }
            Err(_) => {
                let time = TENANT_PAGES_TIME.as_secs();
                break Some(format!("its later pages took over {time} seconds"));
            }
        };
    };
    Ok(match stopped {
        None => TenantList::Complete(tenants),
        Some(why) => TenantList::Partial { tenants, why },
    })
}

/// The page `link` names, `None` at the list's end, or why it isn't read:
/// [`MAX_TENANT_PAGES`] pages were `asked` for already, it isn't a page on
/// `resource_manager`, or it is one of them.
fn next_page(
    link: Option<String>,
    resource_manager: Option<&str>,
    asked: &[String],
) -> Result<Option<String>, String> {
    let Some(link) = link.filter(|link| !link.is_empty()) else {
        return Ok(None);
    };
    if asked.len() >= MAX_TENANT_PAGES {
        return Err(format!("it has more than {MAX_TENANT_PAGES} pages"));
    }
    let Some(resource_manager) = resource_manager else {
        return Err("az's cloud is not one whose Resource Manager the plugin knows".to_owned());
    };
    // Its scheme, host and port exactly, with nothing az could read another
    // way or fill in.
    let on_resource_manager = link
        .strip_prefix(resource_manager)
        .is_some_and(|path| path.starts_with('/'))
        && link
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'{' && byte != b'}');
    if !on_resource_manager {
        return Err(format!("a next page is not on {resource_manager}"));
    }
    if asked.contains(&link) {
        return Err("a next page links back to one already read".to_owned());
    }
    Ok(Some(link))
}

/// Azure's location list, "Subscriptions - List Locations" in
/// <https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list-locations?view=rest-resources-2022-12-01>.
#[derive(Deserialize)]
struct LocationPage {
    value: Vec<RawLocation>,
}

#[derive(Deserialize)]
struct RawLocation {
    name: Option<String>,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    #[serde(rename = "regionalDisplayName")]
    regional_display_name: Option<String>,
    #[serde(rename = "type")]
    kind: Option<LocationType>,
    metadata: Option<LocationMetadata>,
}

#[derive(Deserialize)]
struct LocationMetadata {
    #[serde(rename = "regionType")]
    region_type: Option<RegionType>,
}

#[derive(Deserialize)]
enum LocationType {
    Region,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
enum RegionType {
    Physical,
    #[serde(other)]
    Other,
}

impl RawLocation {
    /// It, if it is a physical region with a fit name and display name.
    fn region(self) -> Option<Location> {
        let region_type = self.metadata.and_then(|metadata| metadata.region_type);
        if !matches!(
            (self.kind, region_type),
            (Some(LocationType::Region), Some(RegionType::Physical))
        ) {
            return None;
        }
        Some(Location {
            name: LocationName::parse(self.name.as_deref()?)?,
            display_name: DisplayName::new(self.display_name.as_deref()?)?,
            regional_display_name: self
                .regional_display_name
                .as_deref()
                .and_then(DisplayName::new),
        })
    }
}

impl Az for AzCli {
    fn installed(&self) -> Result<(), PluginError> {
        self.program.as_ref().map(drop).ok_or_else(az_missing)
    }

    async fn set_cloud(&self, dir: &AzDir, cloud: Cloud) -> Result<(), PluginError> {
        let args = ["cloud", "set", "--name", cloud.az_name()];
        self.run(dir, "az cloud set", &args, AZ_TIMEOUT, None, |_| ())
            .await
            .map(drop)
    }

    async fn cloud(&self, dir: &AzDir) -> Result<Option<Cloud>, PluginError> {
        let args = ["cloud", "show", "--query", "name", "-o", "tsv"];
        let stdout = self
            .run(dir, "az cloud show", &args, AZ_TIMEOUT, None, |_| ())
            .await?;
        Ok(Cloud::of_az_name(stdout.trim_ascii()))
    }

    async fn login(
        &self,
        dir: &AzDir,
        how: Interactive,
        tenant: Option<&TenantRef>,
        device_code: oneshot::Sender<DeviceCode>,
    ) -> Result<(), PluginError> {
        let mut args = vec!["login", "--allow-no-subscriptions", "-o", "none"];
        if how == Interactive::DeviceCode {
            args.push("--use-device-code");
        }
        if let Some(tenant) = tenant {
            args.extend(["--tenant", tenant.as_str()]);
        }
        let mut device_code = Some(device_code);
        self.run(dir, "az login", &args, LOGIN_TIMEOUT, None, |line| {
            if let Some(code) = parse_device_code(line)
                && let Some(sender) = device_code.take()
            {
                // The receiver is gone only if the sign-in was cancelled.
                let _cancelled = sender.send(code);
            }
        })
        .await
        .map(drop)
    }

    /// A secret or federated token goes on standard input (`=@-`), never in
    /// the arguments, where other processes can read it.
    async fn login_service_principal(
        &self,
        dir: &AzDir,
        principal: &ServicePrincipal,
    ) -> Result<(), PluginError> {
        let mut args = vec![
            "login",
            "--service-principal",
            "--username",
            principal.client_id.as_str(),
            "--tenant",
            principal.tenant.as_str(),
            "--allow-no-subscriptions",
            "-o",
            "none",
        ];
        let input = match &principal.credential {
            Credential::Secret(secret) => {
                args.push("--password=@-");
                Some(secret.clone())
            }
            Credential::FederatedToken(token) => {
                args.push("--federated-token=@-");
                Some(match token {
                    FederatedToken::Given(token) => token.clone(),
                    FederatedToken::File(path) => read_federated_token(path).await?,
                    FederatedToken::Request(request) => self.id_tokens.fetch(request).await?,
                })
            }
            Credential::Certificate(path) => {
                let path = path.to_str().ok_or_else(|| {
                    PluginError::new(
                        ErrorKind::InvalidParams,
                        "the certificate's path is not valid Unicode",
                    )
                })?;
                args.extend(["--certificate", path]);
                None
            }
        };
        let command = "az login --service-principal";
        self.run(dir, command, &args, AZ_TIMEOUT, input.as_ref(), |_| ())
            .await
            .map(drop)
    }

    async fn token(&self, dir: &AzDir, tenant: Option<&TenantRef>) -> Result<Token, TokenError> {
        #[derive(Deserialize)]
        struct Answer {
            #[serde(rename = "accessToken")]
            access_token: String,
            /// Unix seconds. An older `az` doesn't give it.
            expires_on: Option<i64>,
        }
        const COMMAND: &str = "az account get-access-token";
        let mut args = vec!["account", "get-access-token"];
        if let Some(tenant) = tenant {
            args.extend(["--tenant", tenant.as_str()]);
        }
        args.extend(["-o", "json"]);
        let mut refusal = None;
        let stdout = self
            .run(dir, COMMAND, &args, AZ_TIMEOUT, None, |line| {
                refusal = refusal.or_else(|| Refusal::of(line));
            })
            .await
            .map_err(|error| TokenError {
                refusal,
                error: Box::new(match tenant {
                    Some(tenant) if error.kind() != ErrorKind::ToolMissing => PluginError::new(
                        error.kind(),
                        format!(
                            "az could not get a token for tenant {tenant} without signing in again ({}). Sign in with that tenant ID.",
                            error.message()
                        ),
                    ),
                    _ => error,
                }),
            })?;
        let answer: Answer = json(COMMAND, &stdout)?;
        let principal = principal_of_token(&answer.access_token).ok_or_else(|| {
            PluginError::new(
                ErrorKind::Internal,
                "the Azure CLI's token does not say who is signed in",
            )
        })?;
        let expires_at = answer
            .expires_on
            .map(|seconds| {
                OffsetDateTime::from_unix_timestamp(seconds)
                    .map(|expires_on| expires_on.saturating_sub(CACHE_MARGIN))
                    .map_err(|error| {
                        PluginError::new(
                            ErrorKind::Internal,
                            format!(
                                "the Azure CLI's token expiry {seconds} is not a time: {error}"
                            ),
                        )
                    })
            })
            .transpose()?;
        Ok(Token {
            principal,
            expires_at,
        })
    }

    async fn accounts(&self, dir: &AzDir, listing: Listing) -> Result<Accounts, PluginError> {
        let args: &[&str] = match listing {
            Listing::Saved => &["account", "list", "--all"],
            Listing::Refreshed => &["account", "list", "--all", "--refresh"],
        };
        let raw: Vec<RawAccount> = self.run_json(dir, "az account list", args).await?;
        Ok(accounts_of(raw))
    }

    async fn tenants(&self, dir: &AzDir, cloud: Option<Cloud>) -> Result<TenantList, PluginError> {
        let resource_manager = cloud.map(Cloud::resource_manager);
        tenant_pages(resource_manager, |url| async move {
            self.run_json(
                dir,
                TENANTS_COMMAND,
                &["rest", "--method", "get", "--url", &url],
            )
            .await
        })
        .await
    }

    async fn set_subscription(
        &self,
        dir: &AzDir,
        subscription: &SubscriptionId,
    ) -> Result<(), PluginError> {
        let args = [
            "account",
            "set",
            "--subscription",
            subscription.as_str(),
            "-o",
            "none",
        ];
        self.run(dir, "az account set", &args, AZ_TIMEOUT, None, |_| ())
            .await
            .map(drop)
    }

    async fn role_names(
        &self,
        dir: &AzDir,
        scope: &str,
        principal: &ObjectId,
        account: Option<&SubscriptionId>,
    ) -> Result<BTreeSet<String>, PluginError> {
        #[derive(Deserialize)]
        struct Assignment {
            #[serde(rename = "roleDefinitionName")]
            role_definition_name: Option<String>,
        }
        let mut args = vec![
            "role",
            "assignment",
            "list",
            "--assignee-object-id",
            principal.as_str(),
            "--scope",
            scope,
            "--include-inherited",
            "--include-groups",
            "--fill-principal-name",
            "false",
        ];
        if let Some(account) = account {
            args.extend(["--subscription", account.as_str()]);
        }
        let assignments: Vec<Assignment> =
            self.run_json(dir, "az role assignment list", &args).await?;
        Ok(assignments
            .into_iter()
            .filter_map(|a| a.role_definition_name)
            .map(|name| name.to_lowercase())
            .collect())
    }

    async fn locations(
        &self,
        dir: &AzDir,
        subscription: &SubscriptionId,
    ) -> Result<Vec<Location>, PluginError> {
        let path = format!("/subscriptions/{subscription}/locations");
        let url = format!("{path}?api-version=2022-12-01");
        let args = ["rest", "--method", "get", "--url", &url];
        let page: LocationPage = self
            .run_json(dir, &format!("az rest {path}"), &args)
            .await?;
        Ok(page
            .value
            .into_iter()
            .filter_map(RawLocation::region)
            .collect())
    }
}

fn az_missing() -> PluginError {
    PluginError::tool_missing(
        "az",
        AZ_INSTALL_URL,
        format!(
            "The Azure CLI (az) isn't installed, or isn't on your PATH. Install it from {AZ_INSTALL_URL}, then try again."
        ),
    )
}

#[derive(Deserialize)]
struct RawAccount {
    id: Option<String>,
    name: Option<String>,
    #[serde(rename = "tenantId")]
    tenant_id: Option<String>,
    state: Option<String>,
    #[serde(rename = "isDefault")]
    is_default: Option<bool>,
    #[serde(rename = "tenantDisplayName")]
    tenant_display_name: Option<String>,
    #[serde(rename = "tenantDefaultDomain")]
    tenant_default_domain: Option<String>,
}

/// `az login --allow-no-subscriptions` lists a tenant with no subscription
/// as an account whose id is the tenant's, named like this.
const TENANT_LEVEL_NAME: &str = "N/A(tenant level account)";

/// How well an account makes its tenant a bare `az`'s default, best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    TenantLevel,
    Enabled,
    Disabled,
}

fn accounts_of(raw: Vec<RawAccount>) -> Accounts {
    let mut subscriptions = Vec::new();
    let mut defaults: BTreeMap<TenantId, (Rank, SubscriptionId)> = BTreeMap::new();
    let mut in_use = None;
    let mut named: Vec<Tenant> = Vec::new();
    for account in raw {
        let Some(tenant_id) = account.tenant_id.as_deref().and_then(TenantId::parse) else {
            continue;
        };
        let Some(id) = account.id.as_deref().and_then(SubscriptionId::parse) else {
            continue;
        };
        if account.is_default == Some(true) {
            in_use = Some(Account {
                id: id.clone(),
                tenant_id: tenant_id.clone(),
            });
        }
        if !named.iter().any(|tenant| tenant.id == tenant_id) {
            named.push(Tenant {
                id: tenant_id.clone(),
                display_name: account
                    .tenant_display_name
                    .as_deref()
                    .and_then(DisplayName::new),
                domain: account
                    .tenant_default_domain
                    .as_deref()
                    .and_then(DisplayName::new),
            });
        }
        let rank = if id.as_str() == tenant_id.as_str() {
            Rank::TenantLevel
        } else if account.state.as_deref() == Some("Disabled") {
            Rank::Disabled
        } else {
            Rank::Enabled
        };
        let best = defaults
            .entry(tenant_id.clone())
            .or_insert_with(|| (rank, id.clone()));
        if rank < best.0 {
            *best = (rank, id.clone());
        }
        if rank != Rank::Enabled || account.name.as_deref() == Some(TENANT_LEVEL_NAME) {
            continue;
        }
        subscriptions.push(Subscription {
            name: account
                .name
                .as_deref()
                .and_then(DisplayName::new)
                .map_or_else(|| id.to_string(), |name| name.to_string()),
            id,
            tenant_id,
        });
    }
    Accounts {
        subscriptions,
        defaults: defaults
            .into_iter()
            .map(|(tenant, (_, account))| (tenant, account))
            .collect(),
        in_use,
        named,
    }
}

/// MSAL's device code line: "To sign in, use a web browser to open the page
/// <https://microsoft.com/devicelogin> and enter the code ABCD1234E to
/// authenticate."
fn parse_device_code(line: &str) -> Option<DeviceCode> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let url = words
        .iter()
        .find(|word| word.starts_with("https://"))?
        .trim_end_matches(['.', ',', ';', ':']);
    let code = words
        .windows(2)
        .find(|pair| pair.first().is_some_and(|w| w.eq_ignore_ascii_case("code")))
        .and_then(|pair| pair.get(1))
        .filter(|code| {
            code.len() >= 6
                && code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        })?;
    Some(DeviceCode {
        url: url.to_owned(),
        code: (*code).to_owned(),
    })
}

/// The token in `path`, trimmed.
async fn read_federated_token(path: &Path) -> Result<Secret, PluginError> {
    let unusable = |why: &str| {
        PluginError::new(
            ErrorKind::InvalidParams,
            format!("The federated token file {} {why}.", shown_path(path)),
        )
    };
    let unreadable = |error: std::io::Error| unusable(&format!("could not be read ({error})"));
    if !tokio::fs::metadata(path)
        .await
        .map_err(unreadable)?
        .is_file()
    {
        return Err(unusable(crate::NOT_A_FILE));
    }
    let file = tokio::fs::File::open(path).await.map_err(unreadable)?;
    let mut bytes = Vec::new();
    let read = tokio::io::copy(&mut file.take(MAX_FEDERATED_TOKEN_BYTES + 1), &mut bytes)
        .await
        .map_err(unreadable)?;
    if read > MAX_FEDERATED_TOKEN_BYTES {
        return Err(unusable(&format!(
            "holds more than {MAX_FEDERATED_TOKEN_BYTES} bytes"
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_not_utf8| unusable("is not UTF-8 text"))?;
    match text.trim() {
        "" => Err(unusable("is empty")),
        token => Ok(Secret::new(token.to_owned())),
    }
}

/// A failed `az` as an error kind the app acts on. `az` has no error codes,
/// so its standard error is the only evidence; text that matches nothing is
/// `internal`.
fn failure(command: &str, stderr: &[String]) -> PluginError {
    let text = stderr.join("\n").to_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|needle| text.contains(needle));
    let (kind, hint) = if has(&["certificate_verify_failed", "sslerror", "ssl: "]) {
        (
            ErrorKind::TlsError,
            " Azure's certificate could not be verified: if your network inspects TLS, set Runbooks' custom CA.",
        )
    } else if has(&[
        "max retries exceeded",
        "failed to establish a new connection",
        "name or service not known",
        "nodename nor servname",
        "temporary failure in name resolution",
        "getaddrinfo",
        "connectionerror",
    ]) {
        (
            ErrorKind::Network,
            " Azure could not be reached: check the network connection and any proxy, then try again.",
        )
    } else if has(&["aadsts7000222"]) {
        (
            ErrorKind::Expired,
            " The service principal's client secret has expired: create a new one.",
        )
    } else if has(&["aadsts65001"]) {
        (
            ErrorKind::Expired,
            " Azure CLI has no consent in this tenant: sign in again to consent, or ask an administrator if only they can.",
        )
    } else if let Some(refusal) = Refusal::by_code(&text) {
        refusal.kind()
    } else if says_no_login(&text) {
        (ErrorKind::NotSignedIn, " Sign in again.")
    } else if let Some(refusal) = Refusal::of(&text) {
        refusal.kind()
    } else if has(&["refresh token has expired"]) {
        (
            ErrorKind::Expired,
            " The Azure CLI sign-in has expired: sign in again.",
        )
    } else if has(&[
        // A wrong secret, certificate or federated token, or an app that
        // isn't there.
        "aadsts7000215",
        "aadsts70021",
        "aadsts700027",
        "aadsts700016",
        "authorizationfailed",
        "does not have authorization",
    ]) {
        (ErrorKind::AccessDenied, "")
    } else if has(&["user canceled", "user cancelled", "canceled by the user"]) {
        (ErrorKind::Cancelled, "")
    } else if has(&["az login", "no subscription found"]) {
        (ErrorKind::NotSignedIn, " Sign in again.")
    } else {
        (ErrorKind::Internal, "")
    };
    let said = error_line(stderr).map_or_else(
        || "az exited with an error".to_owned(),
        |line| {
            let line = before_the_ask(line).trim_end();
            quoted(line.trim_end_matches('.'), MAX_QUOTED_CHARS)
        },
    );
    PluginError::new(kind, format!("{command} failed: {said}.{hint}"))
}

/// `line` without a trailing `please run:`, in any case.
fn before_the_ask(line: &str) -> &str {
    const ASK: &str = "please run:";
    line.len()
        .checked_sub(ASK.len())
        .and_then(|at| line.split_at_checked(at))
        .filter(|(_, ask)| ask.eq_ignore_ascii_case(ASK))
        .map_or(line, |(before, _)| before)
}

/// The line that says what went wrong: `az`'s `ERROR:` line, else the first
/// `<name> ERROR` line of a wrapper such as a mise shim, else the last line
/// that is not a warning.
fn error_line(stderr: &[String]) -> Option<&str> {
    let mut lines = stderr
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty());
    if let Some(error) = lines.clone().find_map(|line| line.strip_prefix("ERROR:")) {
        return Some(error.trim());
    }
    if let Some(error) = lines.clone().find(|line| is_wrapper_error(line)) {
        return Some(error);
    }
    lines.rfind(|line| !line.starts_with("WARNING:") && !line.contains("Warning:"))
}

/// `<name> ERROR <text>`, where `<name>` is ASCII letters, digits, `_` or `-`.
fn is_wrapper_error(line: &str) -> bool {
    line.split_once(' ').is_some_and(|(name, rest)| {
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            && rest.starts_with("ERROR ")
    })
}

/// All of `stream`, or `None` once it is longer than [`MAX_STDOUT_BYTES`].
/// The rest is still read, so `az` never blocks on a full pipe.
async fn read_capped(stream: Option<impl AsyncRead + Unpin>) -> std::io::Result<Option<Vec<u8>>> {
    let Some(mut stream) = stream else {
        return Ok(Some(Vec::new()));
    };
    let mut out = Vec::new();
    let mut overflowed = false;
    let mut chunk = [0_u8; 8192];
    loop {
        let read = stream.read(&mut chunk).await?;
        let Some(bytes) = chunk.get(..read).filter(|bytes| !bytes.is_empty()) else {
            return Ok((!overflowed).then_some(out));
        };
        if out.len() + bytes.len() > MAX_STDOUT_BYTES {
            overflowed = true;
            out = Vec::new();
        } else if !overflowed {
            out.extend_from_slice(bytes);
        }
    }
}

/// Reads `stream` to its end, calling `on_line` for each line, and keeps
/// its last lines up to [`MAX_STDERR_BYTES`].
async fn read_stderr(
    stream: Option<impl AsyncRead + Unpin>,
    on_line: &mut (impl FnMut(&str) + Send),
) -> std::io::Result<Vec<String>> {
    let mut tail = Tail::default();
    let Some(mut stream) = stream else {
        return Ok(Vec::new());
    };
    let mut line = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await?;
        let Some(bytes) = chunk.get(..read).filter(|bytes| !bytes.is_empty()) else {
            break;
        };
        for &byte in bytes {
            if byte == b'\n' {
                tail.push(&std::mem::take(&mut line), on_line);
            } else if line.len() < MAX_STDERR_BYTES {
                line.push(byte);
            }
        }
    }
    if !line.is_empty() {
        tail.push(&line, on_line);
    }
    Ok(tail.lines.into())
}

/// The last lines of a stream, up to [`MAX_STDERR_BYTES`].
#[derive(Default)]
struct Tail {
    lines: VecDeque<String>,
    bytes: usize,
}

impl Tail {
    fn push(&mut self, line: &[u8], on_line: &mut impl FnMut(&str)) {
        let line = String::from_utf8_lossy(line)
            .trim_end_matches('\r')
            .to_owned();
        on_line(&line);
        self.bytes += line.len();
        self.lines.push_back(line);
        while self.bytes > MAX_STDERR_BYTES {
            match self.lines.pop_front() {
                Some(dropped) => self.bytes -= dropped.len(),
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use runbooks_plugin_protocol::credential::ErrorKind;
    use runbooks_plugin_transport::PluginError;
    use serde_json::{Value, json};

    use std::error::Error;
    use std::future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[cfg(unix)]
    use super::read_federated_token;
    use super::{
        Cloud, DeviceCode, RawAccount, Refusal, TENANTS_URL, Tail, TenantId, TenantList,
        TenantPage, accounts_of, failure, parse_device_code, read_capped, read_stderr,
        tenant_pages,
    };

    #[test]
    fn a_refusal_is_named_by_its_aadsts_code_or_its_words() {
        let codes: [(Refusal, &[&str]); 3] = [
            (
                Refusal::NeedsMfa,
                &["50072", "50074", "50076", "50078", "50079", "50158"],
            ),
            (
                Refusal::NeedsSignIn,
                &["50132", "50173", "65001", "70043", "500133", "700082"],
            ),
            (
                Refusal::NoAccess,
                &[
                    "50020", "50034", "50053", "50057", "50059", "50128", "53003", "90002",
                    "500011", "530003", "530032",
                ],
            ),
        ];
        for (refusal, codes) in codes {
            for code in codes {
                let text = format!("ERROR: AADSTS{code}: what Azure says.");
                assert_eq!(Refusal::of(&text), Some(refusal), "{text}");
            }
        }
        for (text, refusal) in [
            ("aadsts50076: lower case", Some(Refusal::NeedsMfa)),
            (
                "AADSTS9999: first. AADSTS50076: second.",
                Some(Refusal::NeedsMfa),
            ),
            (
                "Interactive authentication is needed. Please run:\naz login",
                Some(Refusal::NeedsSignIn),
            ),
            (
                "ERROR: Please run 'az login' to setup account.",
                Some(Refusal::NeedsSignIn),
            ),
            (
                "ERROR: You are not logged in. Run az login.",
                Some(Refusal::NeedsSignIn),
            ),
            (
                "User account 'ana@contoso.com' from identity provider 'live.com' does not exist in tenant 'Fabrikam'.",
                Some(Refusal::NoAccess),
            ),
            (
                "Application with identifier 'x' was not found in the directory 'Fabrikam'.",
                Some(Refusal::NoAccess),
            ),
            ("AADSTS5000111: a longer code", None),
            ("AADSTS5007: a shorter code", None),
            ("AADSTS7000215: Invalid client secret provided.", None),
            ("AADSTS", None),
            ("", None),
        ] {
            assert_eq!(Refusal::of(text), refusal, "{text}");
        }
    }

    #[test]
    fn reads_msals_device_code_line() {
        let line = "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD1234E to authenticate.";
        assert_eq!(
            parse_device_code(line),
            Some(DeviceCode {
                url: "https://microsoft.com/devicelogin".to_owned(),
                code: "ABCD1234E".to_owned()
            })
        );
        assert_eq!(parse_device_code("WARNING: Retrieving tenants"), None);
        assert_eq!(
            parse_device_code("open https://example.com/ and enter the code abc"),
            None
        );
        let code = |line: &str| parse_device_code(line).map(|device| device.code);
        assert_eq!(
            code("open https://example.com/ and enter the code ABCD-1234"),
            Some("ABCD-1234".to_owned())
        );
        for short_or_lower in ["ABC12", "abcd1234"] {
            assert_eq!(
                code(&format!(
                    "open https://example.com/ and enter the code {short_or_lower}"
                )),
                None,
                "{short_or_lower}"
            );
        }
    }

    fn stderr(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    #[test]
    fn a_failure_is_classified_by_what_az_printed() {
        for (lines, kind) in [
            (
                vec!["ERROR: Please run 'az login' to setup account."],
                ErrorKind::NotSignedIn,
            ),
            (
                vec!["ERROR: AADSTS700082: The refresh token has expired due to inactivity."],
                ErrorKind::Expired,
            ),
            (
                vec![
                    "ERROR: AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication.",
                    "Run the command below to authenticate interactively: az login --tenant x",
                ],
                ErrorKind::AccessDenied,
            ),
            (
                vec![
                    "ERROR: AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication.",
                    "Please run 'az login' to setup account.",
                ],
                ErrorKind::AccessDenied,
            ),
            (
                vec![
                    "ERROR: AADSTS50020: User account 'ana@contoso.com' from identity provider 'live.com' does not exist in tenant 'Fabrikam' and cannot access the application.",
                ],
                ErrorKind::AccessDenied,
            ),
            (
                vec![
                    "ERROR: HTTPSConnectionPool(host='login.microsoftonline.com', port=443): Max retries exceeded with url: /x (Caused by NewConnectionError('Failed to establish a new connection'))",
                ],
                ErrorKind::Network,
            ),
            (
                vec![
                    "ERROR: HTTPSConnectionPool: Max retries exceeded (Caused by SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED]')))",
                ],
                ErrorKind::TlsError,
            ),
            (
                vec![
                    "ERROR: AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value.",
                ],
                ErrorKind::AccessDenied,
            ),
            (
                vec![
                    "ERROR: AADSTS7000222: The provided client secret keys for app 'x' are expired.",
                ],
                ErrorKind::Expired,
            ),
            (
                vec![
                    "ERROR: AADSTS70021: No matching federated identity record found for presented assertion.",
                ],
                ErrorKind::AccessDenied,
            ),
            (
                vec!["ERROR: The subscription of 'x' doesn't exist in cloud 'AzureCloud'."],
                ErrorKind::Internal,
            ),
        ] {
            let error = failure("az account set", &stderr(&lines));
            assert_eq!(error.kind(), kind, "{lines:?}");
            assert!(
                error.message().starts_with("az account set failed: "),
                "{}",
                error.message()
            );
        }
    }

    #[test]
    fn a_missing_consent_says_how_to_give_it() {
        let error = failure(
            "az account get-access-token",
            &stderr(&[
                "ERROR: AADSTS65001: The user or administrator has not consented to use the application with ID '04b07795-8ddb-461a-bbee-02f9e1bf7b46' named 'Microsoft Azure CLI'. Send an interactive authorization request for this user and resource.",
            ]),
        );
        assert_eq!(error.kind(), ErrorKind::Expired);
        assert!(
            error.message().ends_with(
                ". Azure CLI has no consent in this tenant: sign in again to consent, or ask an administrator if only they can."
            ),
            "{}",
            error.message()
        );
    }

    /// An error line that asks to run the command on the next line ends
    /// before the ask, in any case: the message leaves that line out. İ, a
    /// byte longer in lower case, does not move the cut.
    #[test]
    fn an_error_line_ends_before_asking_to_run_a_command() {
        for (said, ask) in [
            ("Interactive authentication is needed", "Please run:"),
            ("Interactive authentication is needed", "please run:"),
            (
                "Interactive authentication is needed in İzmir",
                "Please run:",
            ),
        ] {
            let error = failure(
                "az account get-access-token",
                &stderr(&[
                    &format!("ERROR: {said}. {ask}"),
                    "az login --scope https://management.core.windows.net//.default",
                ]),
            );
            assert_eq!(error.kind(), ErrorKind::Expired);
            assert_eq!(
                error.message(),
                format!(
                    "az account get-access-token failed: \"{said}\". The Azure CLI sign-in has expired: sign in again."
                )
            );
        }
    }

    #[test]
    fn the_error_line_wins_over_warnings() {
        let error = failure(
            "az login",
            &stderr(&[
                "WARNING: A web browser has been opened",
                "ERROR: Something broke.",
                "WARNING: later",
            ]),
        );
        assert_eq!(error.message(), "az login failed: \"Something broke\".");
        let error = failure("az login", &stderr(&["WARNING: only a warning"]));
        assert_eq!(error.message(), "az login failed: az exited with an error.");
        let error = failure("az login", &stderr(&["ERROR: Bad\u{1b}[2J\u{202e}news"]));
        assert_eq!(
            error.message(),
            r#"az login failed: "Bad\u{1b}[2J\u{202e}news"."#
        );
        let long = format!("ERROR: {}", "x".repeat(1_000_000));
        let error = failure("az login", &stderr(&[&long]));
        assert!(error.message().len() < 300, "{}", error.message().len());
        // Without an ERROR: line, the last line that is no Python warning.
        let error = failure(
            "az login",
            &stderr(&[
                "The token is not valid",
                "/opt/az/lib/python3.12/site-packages/x.py:1: UserWarning: deprecated",
            ]),
        );
        assert_eq!(
            error.message(),
            "az login failed: \"The token is not valid\"."
        );
    }

    #[test]
    fn a_wrappers_first_error_wins_over_its_closing_hint() {
        let error = failure(
            "az login",
            &stderr(&[
                "mise ERROR No version is set for shim: az",
                "Set a global default version with one of the following:",
                "mise use -g azure-cli@2.85.0",
                "mise ERROR Run with --verbose or MISE_VERBOSE=1 for more information",
            ]),
        );
        assert_eq!(
            error.message(),
            "az login failed: \"mise ERROR No version is set for shim: az\"."
        );
    }

    #[test]
    fn a_wrappers_error_is_a_plain_name_then_error_then_text() {
        let error = failure(
            "az account list",
            &stderr(&[
                "WARNING: ERROR details are in the log file",
                "mise ERRORS: 3 found",
                "az_wrap-2 ERROR No az installed",
                "Subscription not found.",
            ]),
        );
        assert_eq!(
            error.message(),
            "az account list failed: \"az_wrap-2 ERROR No az installed\"."
        );
    }

    #[test]
    fn accounts_skip_disabled_and_tenant_level_entries_but_keep_their_tenants()
    -> Result<(), serde_json::Error> {
        let tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let guest = "f8cdef31-a31e-4b4a-93e4-5f571e91255a";
        let raw: Vec<RawAccount> = serde_json::from_value(json!([
            {"id": "11111111-1111-1111-1111-111111111111", "name": "Prod", "tenantId": tenant, "state": "Enabled"},
            {"id": "22222222-2222-2222-2222-222222222222", "name": "Old", "tenantId": tenant, "state": "Disabled"},
            {"id": guest, "name": "N/A(tenant level account)", "tenantId": guest, "state": "Enabled"},
            {"id": guest, "name": "Fabrikam", "tenantId": guest, "state": "Enabled"},
            {"id": "33333333-3333-3333-3333-333333333333", "tenantId": "not-a-guid"},
        ]))?;
        let accounts = accounts_of(raw);
        let names: Vec<&str> = accounts
            .subscriptions
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(names, ["Prod"]);
        let tenants: Vec<&str> = accounts.defaults.keys().map(TenantId::as_str).collect();
        assert_eq!(tenants, [tenant, guest]);
        Ok(())
    }

    /// A tenant's tenant-level entry, the one whose id is the tenant's, else
    /// its first enabled subscription, else its first, wherever each comes in
    /// the list.
    #[test]
    fn a_tenants_default_account_is_its_tenant_level_entry_then_an_enabled_subscription()
    -> Result<(), Box<dyn Error>> {
        let home = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let guest = "f8cdef31-a31e-4b4a-93e4-5f571e91255a";
        let lapsed = "0d3f9c2a-5b1e-4c7d-8e6f-9a0b1c2d3e4f";
        let named = "5e1f0a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
        let raw: Vec<RawAccount> = serde_json::from_value(json!([
            {"id": "22222222-2222-2222-2222-222222222222", "name": "Old", "tenantId": home, "state": "Disabled"},
            {"id": "11111111-1111-1111-1111-111111111111", "name": "Prod", "tenantId": home, "state": "Enabled", "isDefault": true},
            {"id": "55555555-5555-5555-5555-555555555555", "name": "Dev", "tenantId": home, "state": "Enabled"},
            {"id": "33333333-3333-3333-3333-333333333333", "name": "Shared", "tenantId": guest, "state": "Enabled"},
            {"id": guest.to_uppercase(), "name": "N/A(tenant level account)", "tenantId": guest},
            {"id": "44444444-4444-4444-4444-444444444444", "name": "Gone", "tenantId": lapsed, "state": "Disabled"},
            {"id": "66666666-6666-6666-6666-666666666666", "name": "Gone too", "tenantId": lapsed, "state": "Disabled"},
            {"id": "77777777-7777-7777-7777-777777777777", "name": "Ops", "tenantId": named, "state": "Enabled"},
            {"id": "88888888-8888-8888-8888-888888888888", "name": "N/A(tenant level account)", "tenantId": named},
        ]))?;
        let accounts = accounts_of(raw);
        let defaults: Vec<(&str, &str)> = accounts
            .defaults
            .iter()
            .map(|(tenant, account)| (tenant.as_str(), account.as_str()))
            .collect();
        assert_eq!(
            defaults,
            [
                (lapsed, "44444444-4444-4444-4444-444444444444"),
                (named, "77777777-7777-7777-7777-777777777777"),
                (home, "11111111-1111-1111-1111-111111111111"),
                (guest, guest),
            ]
        );
        let listed: Vec<&str> = accounts
            .subscriptions
            .iter()
            .map(|sub| sub.name.as_str())
            .collect();
        assert_eq!(listed, ["Prod", "Dev", "Shared", "Ops"]);
        let in_use = accounts.in_use.as_ref();
        assert_eq!(
            in_use.map(|account| (account.id.as_str(), account.tenant_id.as_str())),
            Some(("11111111-1111-1111-1111-111111111111", home))
        );
        Ok(())
    }

    /// `az`'s standard output may be 16 MiB. One byte more and none of it is
    /// kept, though all of it is read.
    #[tokio::test]
    async fn standard_output_may_be_16_mib() -> std::io::Result<()> {
        let most = vec![b'a'; 16 * 1024 * 1024];
        let read = read_capped(Some(most.as_slice())).await?;
        assert_eq!(read.map(|out| out.len()), Some(16 * 1024 * 1024));
        let over = vec![b'a'; 16 * 1024 * 1024 + 1];
        let read = read_capped(Some(over.as_slice())).await?;
        assert_eq!(read.map(|out| out.len()), None);
        assert_eq!(read_capped(None::<&[u8]>).await?, Some(Vec::new()));
        Ok(())
    }

    /// Each line of standard error reaches `on_line` as it is read, without
    /// its `\r`, a last line without a newline too. A line is cut at 64 KiB.
    #[tokio::test]
    async fn standard_error_is_read_line_by_line_and_a_line_is_cut_at_64_kib() -> std::io::Result<()>
    {
        let mut input = b"WARNING: one\r\ntwo\n".to_vec();
        input.extend(vec![b'x'; 64 * 1024 + 10]);
        input.extend(b"\nlast");
        let mut seen = Vec::new();
        let kept = read_stderr(Some(input.as_slice()), &mut |line: &str| {
            seen.push(line.len());
        })
        .await?;
        assert_eq!(seen, [12, 3, 64 * 1024, 4]);
        assert_eq!(kept, ["last"], "only the last line fits beside the cut one");
        Ok(())
    }

    const ARM: &str = "https://management.azure.com";

    /// The URL of a later page of Azure's tenant list.
    fn page_url(n: usize) -> String {
        format!("{ARM}/tenants?api-version=2022-12-01&%24skiptoken={n}")
    }

    fn tenant_n(n: usize) -> String {
        format!("{n:08x}-0000-4000-8000-000000000000")
    }

    fn page(tenants: &[&str], next: Option<&str>) -> Value {
        let value: Vec<Value> = tenants.iter().map(|id| json!({"tenantId": id})).collect();
        json!({"value": value, "nextLink": next})
    }

    /// A tenant list of `pages` pages, each linking to the next.
    fn chain(pages: usize) -> Vec<(String, Value)> {
        let url = |n: usize| {
            if n == 0 {
                TENANTS_URL.to_owned()
            } else {
                page_url(n)
            }
        };
        (0..pages)
            .map(|n| {
                let next = (n + 1 < pages).then(|| page_url(n + 1));
                (url(n), page(&[&tenant_n(n)], next.as_deref()))
            })
            .collect()
    }

    /// What [`tenant_pages`] read.
    #[derive(Debug, PartialEq, Eq)]
    struct Read {
        tenants: Vec<String>,
        asked: Vec<String>,
        /// Why it stopped before the list's end, if it did.
        stopped: Option<String>,
    }

    /// Each tenant's id in `list`, and why it stopped early, if it did.
    fn ids(list: TenantList) -> (Vec<String>, Option<String>) {
        let (tenants, stopped) = match list {
            TenantList::Complete(tenants) => (tenants, None),
            TenantList::Partial { tenants, why } => (tenants, Some(why)),
        };
        let ids = tenants.iter().map(|t| t.id.to_string()).collect();
        (ids, stopped)
    }

    /// The page at `url` in `pages`. A page not in `pages` fails.
    fn page_at(pages: &[(String, Value)], url: &str) -> Result<TenantPage, PluginError> {
        let page = pages
            .iter()
            .find(|(at, _)| at == url)
            .map(|(_, page)| page.clone())
            .ok_or_else(|| PluginError::new(ErrorKind::Network, "no such page"))?;
        serde_json::from_value(page)
            .map_err(|error| PluginError::new(ErrorKind::Internal, error.to_string()))
    }

    /// What [`tenant_pages`] reads from `pages`, by URL, on
    /// `resource_manager`.
    async fn read_pages(
        pages: &[(String, Value)],
        resource_manager: Option<&str>,
    ) -> Result<Read, PluginError> {
        let mut asked = Vec::new();
        let read = |url: String| {
            let page = page_at(pages, &url);
            asked.push(url);
            future::ready(page)
        };
        let (tenants, stopped) = ids(tenant_pages(resource_manager, read).await?);
        Ok(Read {
            tenants,
            asked,
            stopped,
        })
    }

    /// "Tenants - List" pages its answer: each page's `value`, then the page
    /// at its `nextLink`. A missing, null or empty `nextLink` ends it.
    #[tokio::test]
    async fn the_tenant_list_follows_each_next_link_to_its_end() -> Result<(), PluginError> {
        let (one, two) = (tenant_n(1), tenant_n(2));
        for end in [json!(null), json!("")] {
            let pages = [
                (TENANTS_URL.to_owned(), page(&[&one], Some(&page_url(2)))),
                (
                    page_url(2),
                    json!({"value": [{"tenantId": two}], "nextLink": end}),
                ),
            ];
            let read = Read {
                tenants: vec![one.clone(), two.clone()],
                asked: vec![TENANTS_URL.to_owned(), page_url(2)],
                stopped: None,
            };
            assert_eq!(read_pages(&pages, Some(ARM)).await?, read, "{end}");
        }
        Ok(())
    }

    /// `az rest` attaches a token for whichever of the cloud's endpoints a
    /// URL starts with, and fills `{subscriptionId}` in any URL, so the list
    /// follows only a link to a page on the cloud's Resource Manager, in
    /// visible ASCII with no braces.
    #[tokio::test]
    async fn a_next_link_off_resource_manager_is_never_asked_for() -> Result<(), PluginError> {
        let on_arm = page_url(2);
        let government = Some(Cloud::UsGovernment.resource_manager());
        let off_arm = format!("a next page is not on {ARM}");
        let cases = [
            "https://management.azure.com/tenants\u{7f}",
            "https://management.azure.com/tenants\t",
            "https://management.azure.com/tenants\r",
            "https://management.azure.com/tenants\0",
            "https://management.azure.com/ténants",
            "https://management.azure.com/subscriptions/{subscriptionId}",
            "https://management.azure.com/tenants{",
            "https://management.azure.com/tenants}",
            "https://evil.example/tenants",
            "https://management.azure.com:8443/tenants",
            "https://management.azure.com.evil.example/tenants",
            "https://management.azure.com@evil.example/tenants",
            "https://management.azure.com./tenants",
            "https://MANAGEMENT.azure.com/tenants",
            "https://xn--mnagement-2fd.azure.com/tenants",
            "https://management.azure.com/tenants\n?x=1",
            "https://management.azure.com/ten ants",
            "http://management.azure.com/tenants",
            "/tenants?api-version=2022-12-01&%24skiptoken=2",
            "//management.azure.com/tenants",
            "file:///tenants",
            "ftp://management.azure.com/tenants",
            "data:application/json,{}",
        ]
        .map(|link| (link, Some(ARM), off_arm.clone()));
        let unknown = "az's cloud is not one whose Resource Manager the plugin knows".to_owned();
        let off_government =
            "a next page is not on https://management.usgovcloudapi.net".to_owned();
        let one = tenant_n(1);
        for (link, resource_manager, why) in cases.into_iter().chain([
            (on_arm.as_str(), None, unknown),
            (on_arm.as_str(), government, off_government),
        ]) {
            let pages = [
                (TENANTS_URL.to_owned(), page(&[&one], Some(link))),
                (link.to_owned(), page(&[&tenant_n(2)], None)),
            ];
            let read = Read {
                tenants: vec![one.clone()],
                asked: vec![TENANTS_URL.to_owned()],
                stopped: Some(why),
            };
            assert_eq!(
                read_pages(&pages, resource_manager).await?,
                read,
                "{link:?}"
            );
        }
        Ok(())
    }

    /// A later page that fails, or a link back to a page already read,
    /// stops the list, keeping the tenants read before it.
    #[tokio::test]
    async fn the_tenant_list_keeps_what_it_read_when_it_stops_early() -> Result<(), PluginError> {
        let (one, two, three) = (tenant_n(1), tenant_n(2), tenant_n(3));
        let failing = [(TENANTS_URL.to_owned(), page(&[&one], Some(&page_url(2))))];
        let read = Read {
            tenants: vec![one.clone()],
            asked: vec![TENANTS_URL.to_owned(), page_url(2)],
            stopped: Some("a later page failed: \"network: no such page\"".to_owned()),
        };
        assert_eq!(read_pages(&failing, Some(ARM)).await?, read);

        let looping = [
            (TENANTS_URL.to_owned(), page(&[&one], Some(&page_url(2)))),
            (page_url(2), page(&[&two], Some(&page_url(3)))),
            (page_url(3), page(&[&three], Some(&page_url(2)))),
        ];
        let read = Read {
            tenants: vec![one, two, three],
            asked: vec![TENANTS_URL.to_owned(), page_url(2), page_url(3)],
            stopped: Some("a next page links back to one already read".to_owned()),
        };
        assert_eq!(read_pages(&looping, Some(ARM)).await?, read);
        Ok(())
    }

    /// A later page's failure shows only the start of az's error.
    #[tokio::test]
    async fn a_later_page_failure_shows_only_the_start_of_azs_error() -> Result<(), PluginError> {
        let pages = [(
            TENANTS_URL.to_owned(),
            page(&[&tenant_n(1)], Some(&page_url(2))),
        )];
        let long = |error: PluginError| PluginError::new(error.kind(), "\u{1b}".repeat(70_000));
        let read = |url: String| future::ready(page_at(&pages, &url).map_err(long));
        let (_, stopped) = ids(tenant_pages(Some(ARM), read).await?);
        let shown = format!("\"network: {}\\…\"", "\\u{1b}".repeat(9));
        assert_eq!(stopped, Some(format!("a later page failed: {shown}")));
        Ok(())
    }

    /// The pages after the first get 30 seconds together, counted from the
    /// first page's answer: a page still running when they're up stops the
    /// list there, keeping what it read, and is left running nowhere.
    #[tokio::test(start_paused = true)]
    async fn the_tenant_list_gives_its_later_pages_30_seconds() -> Result<(), PluginError> {
        let pages = chain(3);
        let over = Some("its later pages took over 30 seconds".to_owned());
        for (each, read, stopped, took) in [(14, 3, None, 68), (16, 2, over, 70)] {
            let running = AtomicUsize::new(0);
            let page = |url: String| timed_page(&pages, url, Duration::from_secs(each), &running);
            let started = tokio::time::Instant::now();
            let (tenants, why) = ids(tenant_pages(Some(ARM), page).await?);
            assert_eq!(started.elapsed(), Duration::from_secs(took), "{each} s");
            assert_eq!(running.load(Ordering::SeqCst), 0, "{each} s");
            assert_eq!((tenants.len(), why), (read, stopped), "{each} s");
        }
        Ok(())
    }

    /// Counts itself in its counter while it lives.
    struct Running<'a>(&'a AtomicUsize);

    impl<'a> Running<'a> {
        fn new(count: &'a AtomicUsize) -> Self {
            count.fetch_add(1, Ordering::SeqCst);
            Self(count)
        }
    }

    impl Drop for Running<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The page at `url` in `pages`, after 40 seconds for the first and
    /// `later` for each after, counted in `running` while it is read.
    async fn timed_page(
        pages: &[(String, Value)],
        url: String,
        later: Duration,
        running: &AtomicUsize,
    ) -> Result<TenantPage, PluginError> {
        let _running = Running::new(running);
        let wait = if url == TENANTS_URL {
            Duration::from_secs(40)
        } else {
            later
        };
        tokio::time::sleep(wait).await;
        page_at(pages, &url)
    }

    /// The list reads at most 100 pages and keeps at most 400 tenants.
    #[tokio::test]
    async fn the_tenant_list_stops_at_its_page_and_tenant_caps() -> Result<(), PluginError> {
        let pages_over = Some("it has more than 100 pages".to_owned());
        for (pages, stopped) in [(100, None), (101, pages_over)] {
            let read = read_pages(&chain(pages), Some(ARM)).await?;
            assert_eq!((read.asked.len(), read.stopped), (100, stopped), "{pages}");
        }
        let tenants_over = Some("it holds more than 400 tenants".to_owned());
        for (count, stopped) in [(400, None), (401, tenants_over)] {
            let ids: Vec<String> = (0..count).map(tenant_n).collect();
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            let pages = [(TENANTS_URL.to_owned(), page(&ids, None))];
            let read = read_pages(&pages, Some(ARM)).await?;
            assert_eq!(
                (read.tenants.len(), read.stopped),
                (400, stopped),
                "{count}"
            );
        }
        Ok(())
    }

    fn push(tail: &mut Tail, byte: u8, len: usize) {
        tail.push(&vec![byte; len], &mut |_line: &str| {});
    }

    /// The first byte of each line the tail keeps.
    fn kept(tail: &Tail) -> String {
        tail.lines
            .iter()
            .filter_map(|line| line.chars().next())
            .collect()
    }

    /// The tail keeps the last lines that fit in 64 KiB, dropping the
    /// oldest first.
    #[test]
    fn the_tail_keeps_the_last_64_kib_of_lines() {
        let half = 32 * 1024;
        let mut tail = Tail::default();
        push(&mut tail, b'a', half);
        push(&mut tail, b'b', half);
        assert_eq!(kept(&tail), "ab", "exactly 64 KiB fits");
        push(&mut tail, b'c', 1);
        assert_eq!(kept(&tail), "bc");
        push(&mut tail, b'd', half);
        assert_eq!(kept(&tail), "cd");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_federated_token_file_must_be_or_link_to_a_regular_file() -> Result<(), Box<dyn Error>>
    {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("token");
        crate::fifo::make(&fifo)?;
        let within = Duration::from_secs(5);
        let read = crate::fifo::answer(&fifo, within, read_federated_token(&fifo)).await?;
        assert!(
            matches!(&read, Some(Err(e)) if e.kind() == ErrorKind::InvalidParams && e.message().contains("FIFO")),
            "{read:?}"
        );

        let file = dir.path().join("projected");
        std::fs::write(&file, "jwt")?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link)?;
        read_federated_token(&link).await?;
        Ok(())
    }
}

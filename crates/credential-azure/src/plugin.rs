//! The credential protocol's methods for Azure.
//!
//! - Each sign-in gets its own `az` config directory under the block's state
//!   directory. A detected login is a copy of the person's own, so neither
//!   the block nor a script it runs changes `~/.azure`.
//! - `detect` and `signIn` both leave the plugin signed in: the credential
//!   they return is the one `targets`, `select` and `env` then use. One that
//!   replaces another deletes the other's directory unless it uses the same
//!   one. If it can't, it logs why.
//! - `env` calls `az` only to set its default where a `signInTo`, or a
//!   `select` or `detect` that didn't replace the choice, may have moved it,
//!   and to renew a federated token read from a file or requested, which sets
//!   the default too. `az` refreshes its other tokens during the run. A
//!   federated token given as is leaves the plugin nothing to renew it from:
//!   once its sign-in expires, `env` answers `expired`.
//! - A federated sign-in's `expiresAt` is when `az` stops serving its
//!   current token, 5 minutes before that token's own expiry. An `expired`
//!   answer shows it.
//! - A service principal signs in through `az` too, so a script's bare `az`
//!   works; `env` adds its credential for the tools that read it directly.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use runbooks_plugin_protocol::credential::{
    self, ChoicesParams, ChoicesResult, ConfigureParams, ConfigureResult, DetectParams,
    DetectResult, EnvResult, ErrorKind, ReachParams, ReachResult, ReachStatus, ReachTarget,
    SelectParams, SelectResult, SignInParams, SignInResult, SignInToParams, SignInToResult,
    SignOutResult, Source, TargetsParams, TargetsResult,
};
use runbooks_plugin_transport::{CredentialPlugin, PluginError, Prompts, quoted};
use serde_json::Map;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{Notify, RwLock, RwLockReadGuard, RwLockWriteGuard, oneshot};

use crate::az::{
    Az, AzDir, Interactive, Listing, Location, Refusal, Tenant, TenantList, Token, TokenError,
};
use crate::choose::{self, Choice, Pins, Resolution, TenantPin};
use crate::claims::{Principal, PrincipalKind};
use crate::cloud::Cloud;
use crate::describe::{self, CLI_SOURCE, LOCATION_LIST, SUBSCRIPTION_LEVEL, TENANT_LEVEL};
use crate::host::Host;
use crate::ids::{SubscriptionId, TenantId, TenantRef};
use crate::log;
use crate::params::{self, Constraints};
use crate::roles::{self, MissingRole, RoleRequirement};
use crate::service_principal::{self, Credential, Found, ServicePrincipal};
use crate::session::{AzDefault, Chosen, ChosenAccount, Session, SignInMethod, Stage, Tenants};
use crate::shown::QUOTED_CHARS;
use crate::state_dir::StateDir;

/// The `source` of a credential found in the environment.
const ENV_SOURCE: &str = "env";

/// The app's network settings from `configure`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Network {
    /// The CA bundle `configure` gave, for `az` to trust.
    pub ca_bundle_file: Option<PathBuf>,
    /// May carry a proxy password, so `Debug` does not show it.
    pub proxy: Option<String>,
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Network")
            .field("ca_bundle_file", &self.ca_bundle_file)
            .field("proxy", &self.proxy.as_ref().map(|_| "<set>"))
            .finish()
    }
}

/// Builds the plugin's clients once `configure` has given the network
/// settings they need.
pub trait Connect: Send + Sync + 'static {
    /// The [`Az`] the plugin's calls go through.
    type Az: Az;

    /// # Errors
    ///
    /// A [`PluginError`] `configure` answers with.
    fn connect(
        &self,
        network: &Network,
    ) -> impl Future<Output = Result<Self::Az, PluginError>> + Send;
}

/// The Azure credential plugin. One process serves one block.
pub struct AzurePlugin<C: Connect> {
    /// The environment `main` read: the `env` source, and where the
    /// person's own `az` login is.
    host: Host,
    connect: C,
    /// The clock, for a federated sign-in's expiry.
    now: fn() -> OffsetDateTime,
    /// How long `reach` waits for its answers.
    reach_within: Duration,
    configured: OnceLock<Configured<C::Az>>,
    /// The block's sign-in. A call holds a guard while it uses or changes it,
    /// or runs `az` in a sign-in directory it didn't make itself: the write
    /// guard for a change, or for an `az` that signs in or sets its default.
    /// It never asks for a guard while it holds one: a second read waits
    /// behind a queued writer, which waits for the first.
    session: RwLock<Option<Session>>,
    /// How many times the block has signed out. A `signOut` keeps it locked
    /// while it deletes the sign-in directories. A call locks it alone or
    /// after `session`, never before.
    sign_outs: tokio::sync::Mutex<u64>,
    /// Stops every running `choices`.
    stop_listings: Notify,
}

/// Shows only whether `configure` has succeeded: the session is behind an
/// async lock.
impl<C: Connect> fmt::Debug for AzurePlugin<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzurePlugin")
            .field("configured", &self.configured.get().is_some())
            .finish_non_exhaustive()
    }
}

struct Configured<A> {
    az: A,
    state: StateDir,
    cloud: Option<Cloud>,
}

impl<A: Az> Configured<A> {
    /// Sets `dir` to the block's cloud, if it names one, and refuses when
    /// az is in another cloud after.
    async fn enter_cloud(&self, dir: &AzDir) -> Result<(), PluginError> {
        let Some(cloud) = self.cloud else {
            return Ok(());
        };
        self.az.set_cloud(dir, cloud).await?;
        match self.az.cloud(dir).await? {
            Some(entered) if entered == cloud => Ok(()),
            entered => Err(PluginError::new(
                ErrorKind::Internal,
                format!(
                    "az is in {}, not the block's {}, after az cloud set: unset AZURE_CLOUD_NAME if it names another cloud",
                    entered.map_or("another cloud", Cloud::az_name),
                    cloud.az_name()
                ),
            )),
        }
    }
}

impl<C: Connect> AzurePlugin<C> {
    /// `host` is the environment `main` read: the `cli` source copies its
    /// `az` login, and the `env` source reads its variables. `now` is the
    /// clock.
    pub fn new(host: Host, connect: C, now: fn() -> OffsetDateTime) -> Self {
        Self {
            host,
            connect,
            now,
            reach_within: REACH_WITHIN,
            configured: OnceLock::new(),
            session: RwLock::new(None),
            sign_outs: tokio::sync::Mutex::new(0),
            stop_listings: Notify::new(),
        }
    }

    /// How long `reach` waits for its answers: [`REACH_WITHIN`] unless set.
    #[must_use]
    pub const fn reach_within(mut self, limit: Duration) -> Self {
        self.reach_within = limit;
        self
    }

    fn configured(&self) -> Result<&Configured<C::Az>, PluginError> {
        self.configured.get().ok_or_else(|| {
            PluginError::new(ErrorKind::NotConfigured, "configure has not succeeded")
        })
    }

    /// The session's write guard, for a `signOut`, or for a `signIn` to store
    /// its login. Every running `choices` stops and answers `cancelled`,
    /// rather than hold the call up.
    async fn lock_stopping_listings(&self) -> RwLockWriteGuard<'_, Option<Session>> {
        // With an await in between, a listing could start and not be stopped.
        self.stop_listings.notify_waiters();
        self.session.write().await
    }

    /// Makes `session`, whose login ran without the write guard `held`, the
    /// block's sign-in, and returns its identity. If the block has signed out
    /// since it had done so `sign_outs` times, deletes `session`'s directory
    /// instead, and returns `None`.
    ///
    /// # Errors
    ///
    /// `internal` when that directory cannot be deleted.
    async fn install_unless_signed_out(
        &self,
        mut held: RwLockWriteGuard<'_, Option<Session>>,
        state: &StateDir,
        session: Session,
        sign_outs: u64,
    ) -> Result<Option<credential::Identity>, PluginError> {
        if *self.sign_outs.lock().await != sign_outs {
            state.remove(&session.dir.config).await?;
            return Ok(None);
        }
        Ok(Some(install(&mut held, state, session).await))
    }

    /// The answer to a `signIn` that began when the block had signed out
    /// `sign_outs` times, and whose login gave `session`: `notSignedIn` if the
    /// block has signed out since. That stops no `choices`, nor does a failed
    /// login.
    async fn finish_sign_in(
        &self,
        state: &StateDir,
        session: Result<Session, PluginError>,
        sign_outs: u64,
    ) -> Result<SignInResult, PluginError> {
        let signed_out = *self.sign_outs.lock().await != sign_outs;
        let session = match session {
            Ok(session) if signed_out => {
                state.remove(&session.dir.config).await?;
                return Err(not_signed_in());
            }
            Ok(session) => session,
            Err(error) if signed_out => {
                log(format_args!("a signIn failed after a signOut: {error}"));
                return Err(not_signed_in());
            }
            Err(error) => return Err(error),
        };
        let held = self.lock_stopping_listings().await;
        self.install_unless_signed_out(held, state, session, sign_outs)
            .await?
            .map(SignInResult)
            .ok_or_else(not_signed_in)
    }

    /// The session's write guard, for `az` to work in `dir`, one of the
    /// block's own sign-in directories, or `None` if its login is gone. A
    /// choice held there is marked [`AzDefault::Moved`].
    async fn lock_login(
        &self,
        state: &StateDir,
        dir: &Path,
    ) -> Result<Option<RwLockWriteGuard<'_, Option<Session>>>, PluginError> {
        let mut held = self.session.write().await;
        // Another call may have deleted it while this one waited, and az
        // would make it anew.
        if !state.holds_login(dir).await? {
            return Ok(None);
        }
        if let Some(session) = held.as_mut().filter(|held| held.dir.config == dir) {
            session.mark_default_moved();
        }
        Ok(Some(held))
    }

    /// The `az` login in `from`, with its subscriptions read by `listing`,
    /// if it is one the block can use. A login in the block's own sign-in
    /// directory is used where it is, under the session's write guard, and any
    /// other is copied.
    async fn detect_login(
        &self,
        configured: &Configured<C::Az>,
        method: SignInMethod,
        from: &Path,
        extensions: Option<&Path>,
        listing: Listing,
        constraints: &Constraints,
    ) -> Result<Option<Detected<'_>>, PluginError> {
        let (config, held) = if configured.state.holds_login(from).await? {
            let Some(held) = self.lock_login(&configured.state, from).await? else {
                return Ok(None);
            };
            (from.to_owned(), Some(held))
        } else {
            let Some(copy) = configured.state.copy_login(from).await? else {
                return Ok(None);
            };
            (copy, None)
        };
        let extensions = match extensions {
            Some(dir) if tokio::fs::try_exists(dir).await.unwrap_or(false) => Some(dir.to_owned()),
            Some(_) | None => None,
        };
        let dir = AzDir { config, extensions };
        let session = async {
            configured.enter_cloud(&dir).await?;
            establish(
                &configured.az,
                method,
                dir.clone(),
                listing,
                constraints,
                None,
            )
            .await
        }
        .await;
        let session = if held.is_some() {
            session
        } else {
            keep_or_remove(&configured.state, &dir, session).await?
        };
        Ok(signed_out_is_none(session)?.map(|session| Detected { session, held }))
    }

    /// The `cli` source: a copy of the person's own `az` login, if they have
    /// one the block can use.
    async fn detect_local(
        &self,
        configured: &Configured<C::Az>,
        constraints: &Constraints,
    ) -> Result<Option<Detected<'_>>, PluginError> {
        let local = self.host.local_login();
        let Some(from) = &local.config_dir else {
            return Ok(None);
        };
        let extensions = local.extension_dir.as_deref();
        // The person's login lists the subscriptions az saw when they last
        // signed in, without any created since.
        self.detect_login(
            configured,
            SignInMethod::Cli,
            from,
            extensions,
            Listing::Refreshed,
            constraints,
        )
        .await
    }

    /// The `env` source: each whole service principal in the variables
    /// whose names start with `prefix`, tried in turn.
    async fn detect_env(
        &self,
        configured: &Configured<C::Az>,
        prefix: Option<&str>,
        constraints: &Constraints,
        refusals: &mut Refusals,
    ) -> Option<Detected<'_>> {
        let get = |name: &str| {
            self.host
                .var(name)
                .and_then(|value| value.to_str())
                .map(str::to_owned)
        };
        for found in service_principal::from_vars(prefix.unwrap_or_default(), get) {
            let session = self.detect_service_principal(configured, found, constraints);
            if let Some(session) = refusals.keep(session.await.map(Some)) {
                return Some(session);
            }
        }
        None
    }

    /// A service principal from the environment or an earlier block, signed
    /// in to a new directory. Its subscription is the block's unless the
    /// block pins one. An error names its variables.
    async fn detect_service_principal(
        &self,
        configured: &Configured<C::Az>,
        found: Found,
        constraints: &Constraints,
    ) -> Result<Detected<'_>, PluginError> {
        let session = async {
            if let (Some(TenantRef::Id(pin)), TenantRef::Id(tenant)) =
                (&constraints.tenant, &found.principal.tenant)
                && pin != tenant
            {
                return Err(PluginError::new(
                    ErrorKind::PinMismatch,
                    format!("The block pins tenant {pin}, not {tenant}."),
                ));
            }
            let mut constraints = constraints.clone();
            if constraints.subscription.is_none() {
                constraints.subscription = found.subscription;
            }
            self.sign_in_service_principal(configured, found.principal, &constraints)
                .await?
        };
        session
            .await
            .map(|session| Detected {
                session,
                held: None,
            })
            .map_err(|error| error.context(&found.variables))
    }

    /// What an earlier block's outputs hold: each service principal, tried
    /// in turn, or else the `az` login in its `AZURE_CONFIG_DIR`, with its
    /// choice of tenant and subscription where the block's pins allow it.
    async fn detect_values(
        &self,
        configured: &Configured<C::Az>,
        values: &HashMap<String, String>,
        constraints: &Constraints,
        refusals: &mut Refusals,
    ) -> Option<Detected<'_>> {
        let get = |name: &str| values.get(name).cloned();
        let principals = service_principal::from_vars("", get);
        // A service principal's outputs carry its own directory too: the
        // same login, so a secret az refuses isn't retried from there.
        let holds_principal = !principals.is_empty();
        for found in principals {
            let session = self.detect_service_principal(configured, found, constraints);
            if let Some(session) = refusals.keep(session.await.map(Some)) {
                return Some(session);
            }
        }
        if holds_principal {
            return None;
        }
        let from = values
            .get("AZURE_CONFIG_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())?;
        let mut constraints = constraints.clone();
        constraints.resumed = resumed_choice(values);
        let method = values
            .get("AZURE_AUTH_TYPE")
            .and_then(|name| SignInMethod::parse(name))
            .filter(|method| *method != SignInMethod::ServicePrincipal)
            .unwrap_or(SignInMethod::Cli);
        let extensions = values.get("AZURE_EXTENSION_DIR").map(PathBuf::from);
        let session = self.detect_login(
            configured,
            method,
            &from,
            extensions.as_deref(),
            Listing::Saved,
            &constraints,
        );
        refusals.keep(session.await)
    }

    /// Signs `principal` in to a new directory: `az` with its secret or
    /// with the block's own copy of its certificate. The outer error is for a
    /// directory that cannot be made, or deleted once the sign-in failed.
    async fn sign_in_service_principal(
        &self,
        configured: &Configured<C::Az>,
        mut principal: ServicePrincipal,
        constraints: &Constraints,
    ) -> Result<Result<Session, PluginError>, PluginError> {
        let dir = AzDir {
            config: configured.state.create().await?,
            extensions: None,
        };
        let session = async {
            configured.enter_cloud(&dir).await?;
            if let Credential::Certificate(path) = &principal.credential {
                let copy = configured.state.copy_certificate(path, &dir.config).await?;
                principal.credential = Credential::Certificate(copy);
            }
            configured
                .az
                .login_service_principal(&dir, &principal)
                .await?;
            let method = SignInMethod::ServicePrincipal;
            establish(
                &configured.az,
                method,
                dir.clone(),
                Listing::Saved,
                constraints,
                Some(principal),
            )
            .await
        }
        .await;
        keep_or_remove(&configured.state, &dir, session).await
    }

    /// The session for `env` to answer from, once az's default is put back and
    /// the sign-in renewed, if [`Session::env_writes`] says so.
    async fn session_for_env(&self) -> Result<RwLockReadGuard<'_, Option<Session>>, PluginError> {
        let held = self.session.read().await;
        if !held
            .as_ref()
            .is_some_and(|session| session.env_writes((self.now)()))
        {
            return Ok(held);
        }
        drop(held);
        let mut held = self.session.write().await;
        let now = (self.now)();
        // Another call may have changed it while this one waited.
        if let Some(session) = held.as_mut().filter(|held| held.env_writes(now)) {
            let az = &self.configured()?.az;
            put_back_default(az, session).await?;
            renew(az, session, now).await?;
        }
        Ok(RwLockWriteGuard::downgrade(held))
    }

    /// The session for `choices` to list from, once the sign-in is renewed if
    /// that is due and a subscription is chosen.
    async fn session_for_listing(
        &self,
        az: &C::Az,
    ) -> Result<RwLockReadGuard<'_, Option<Session>>, PluginError> {
        let held = self.session.read().await;
        let session = held.as_ref().ok_or_else(not_signed_in)?;
        if session.renewal((self.now)()).is_none() {
            return Ok(held);
        }
        drop(held);
        let mut held = self.session.write().await;
        // Another call may have changed it while this one waited.
        if let Some(session) = held.as_mut() {
            listed_subscription(session)?;
            renew(az, session, (self.now)()).await?;
        }
        Ok(RwLockWriteGuard::downgrade(held))
    }
}

/// The tenant, and subscription if any, that `env` gave.
fn resumed_choice(values: &HashMap<String, String>) -> Option<Choice> {
    let tenant = TenantId::parse(values.get("AZURE_TENANT_ID")?)?;
    let subscription = match values.get("AZURE_SUBSCRIPTION_ID") {
        Some(id) => Some(SubscriptionId::parse(id)?),
        None => None,
    };
    Some(Choice {
        tenant,
        subscription,
    })
}

/// Makes `session` the block's sign-in, deleting the directory of the one it
/// replaces unless `session` uses it too, and returns its identity. A login
/// that ran without the session's write guard goes through
/// [`AzurePlugin::install_unless_signed_out`]. A call cut off before the end
/// leaves no sign-in, and `session`'s directory until a `signOut`.
async fn install(
    held: &mut Option<Session>,
    state: &StateDir,
    session: Session,
) -> credential::Identity {
    let identity = session.identity();
    if let Some(old) = held.take()
        && old.dir.config != session.dir.config
        && let Err(error) = state.remove(&old.dir.config).await
    {
        log(format_args!(
            "leaving the directory of the sign-in this one replaces: {error}"
        ));
    }
    *held = Some(session);
    identity
}

/// `session`, its directory removed if it failed. The outer error is for a
/// directory that cannot be deleted.
async fn keep_or_remove(
    state: &StateDir,
    dir: &AzDir,
    session: Result<Session, PluginError>,
) -> Result<Result<Session, PluginError>, PluginError> {
    if session.is_err() {
        state.remove(&dir.config).await?;
    }
    Ok(session)
}

/// A login `detect` found.
struct Detected<'a> {
    session: Session,
    /// The session's write guard, if `session` is in a directory the block had
    /// before.
    held: Option<RwLockWriteGuard<'a, Option<Session>>>,
}

/// Why detection found nothing: the first login that lacked a requirement,
/// since it names what's missing, else the first other failure, such as a
/// login the pins rule out.
#[derive(Default)]
struct Refusals {
    unmet: Option<PluginError>,
    refused: Option<PluginError>,
}

impl Refusals {
    /// The login `attempt` found, or `None` with its error kept.
    fn keep<'a>(
        &mut self,
        attempt: Result<Option<Detected<'a>>, PluginError>,
    ) -> Option<Detected<'a>> {
        let error = match attempt {
            Ok(found) => return found,
            Err(error) => error,
        };
        let first = if error.kind() == ErrorKind::RequirementNotMet {
            &mut self.unmet
        } else {
            &mut self.refused
        };
        first.get_or_insert(error);
        None
    }

    fn answer(self) -> Result<DetectResult, PluginError> {
        self.unmet
            .or(self.refused)
            .map_or_else(|| Ok(DetectResult::not_found()), Err)
    }
}

/// A detected login that is signed out is not found. Any other error, an
/// expired login's too, is the answer.
fn signed_out_is_none(
    session: Result<Session, PluginError>,
) -> Result<Option<Session>, PluginError> {
    match session {
        Ok(session) => Ok(Some(session)),
        Err(error) => match error.kind() {
            ErrorKind::NotSignedIn => Ok(None),
            ErrorKind::ToolMissing
            | ErrorKind::NotConfigured
            | ErrorKind::UnsupportedProtocolVersion
            | ErrorKind::InvalidParams
            | ErrorKind::Expired
            | ErrorKind::PinMismatch
            | ErrorKind::RequirementNotMet
            | ErrorKind::AccessDenied
            | ErrorKind::InteractionRequired
            | ErrorKind::Cancelled
            | ErrorKind::TimedOut
            | ErrorKind::Network
            | ErrorKind::TlsError
            | ErrorKind::Internal => Err(error),
        },
    }
}

/// Reads what a fresh sign-in in `dir` can see, and chooses what the pins
/// and the login leave no choice about.
async fn establish<A: Az>(
    az: &A,
    method: SignInMethod,
    dir: AzDir,
    listing: Listing,
    constraints: &Constraints,
    service_principal: Option<ServicePrincipal>,
) -> Result<Session, PluginError> {
    let (
        Token {
            principal: mut home,
            expires_at,
        },
        from,
    ) = first_token(az, &dir).await?;
    let tenant = match &constraints.tenant {
        None => None,
        Some(TenantRef::Id(id)) => Some(TenantPin {
            id: id.clone(),
            written: id.to_string(),
        }),
        Some(domain @ TenantRef::Domain(written)) => Some(TenantPin {
            id: az
                .token(&dir, Some(domain))
                .await
                .map_err(|failed| sign_in_fixes(failed, written, None))?
                .principal
                .tenant_id,
            written: written.clone(),
        }),
    };
    let accounts = match (az.accounts(&dir, listing).await, listing) {
        (Err(error), Listing::Refreshed) => {
            log(format_args!(
                "using the subscriptions az already lists: refreshing them failed: {error}"
            ));
            az.accounts(&dir, Listing::Saved).await?
        }
        (answered, _) => answered?,
    };
    let cloud = az.cloud(&dir).await?;
    let listed = listed_tenants(az, &dir, cloud).await;
    let tenants = Tenants {
        list: choose::visible_tenants(listed.list, &accounts, &home.tenant_id),
        ..listed
    };
    let home_warning =
        (from == TokenFrom::Another).then(|| read_elsewhere(&mut home, &tenants.list));
    let pins = Pins {
        tenant,
        subscription: constraints.subscription.clone(),
    };
    let mut session = Session {
        method,
        dir,
        cloud,
        home,
        home_warning,
        tenants,
        subscriptions: accounts.subscriptions,
        defaults: accounts.defaults,
        pins,
        roles: constraints.roles.clone(),
        stage: Stage::Choosing { tenant: None },
        service_principal,
        token_expires_at: expires_at,
    };
    let resolution = match &constraints.resumed {
        Some(Choice {
            tenant,
            subscription,
        }) if choose::check_choice(
            &session.tenants.list,
            &session.subscriptions,
            &session.pins,
            tenant,
            subscription.as_ref(),
        )
        .is_ok()
            && session
                .default_account(tenant, subscription.as_ref())
                .is_ok() =>
        {
            Resolution::Chosen {
                tenant: tenant.clone(),
                subscription: subscription.clone(),
            }
        }
        Some(_) | None => {
            choose::resolve(&session.tenants.list, &session.subscriptions, &session.pins)
                .map_err(|error| error.context(&session.home.name))?
        }
    };
    session.stage = match resolution {
        Resolution::Chosen {
            tenant,
            subscription,
        } => Stage::Ready(Box::new(
            commit(az, &mut session, &tenant, subscription.as_ref()).await?,
        )),
        Resolution::Open { tenant } => Stage::Choosing { tenant },
    };
    Ok(session)
}

/// Which tenant gave a sign-in's token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenFrom {
    Default,
    Another,
}

/// The sign-in's token in az's default tenant or, where that tenant wants
/// MFA, in another tenant the login holds.
///
/// # Errors
///
/// When no tenant gives a token, `interactionRequired` for az's default
/// tenant, else that tenant's error.
async fn first_token<A: Az>(az: &A, dir: &AzDir) -> Result<(Token, TokenFrom), PluginError> {
    let refused = match az.token(dir, None).await {
        Err(failed) if failed.refusal == Some(Refusal::NeedsMfa) => failed,
        token => return Ok((token?, TokenFrom::Default)),
    };
    let accounts = match az.accounts(dir, Listing::Saved).await {
        Ok(accounts) => accounts,
        Err(error) => {
            log(format_args!(
                "no other tenant to take the sign-in from: {error}"
            ));
            return Err(refused.into());
        }
    };
    let held: Vec<TenantRef> = accounts.defaults.into_keys().map(TenantRef::Id).collect();
    let found = tokens(az, dir, &held, REACH_WITHIN, Wanted::FirstToken)
        .await
        .into_iter()
        .find_map(|answer| answer?.ok());
    match (found, accounts.in_use) {
        (Some(token), _) => Ok((token, TokenFrom::Another)),
        (None, Some(default)) => {
            let name = accounts
                .named
                .iter()
                .find(|tenant| tenant.id == default.tenant_id)
                .and_then(Tenant::name)
                .map(ToString::to_string);
            Err(sign_in_fixes(refused, default.tenant_id.as_str(), name))
        }
        (None, None) => Err(refused.into()),
    }
}

/// Azure's tenant list in `cloud`, as far as it was read, or none. It adds
/// only names and tenants with no subscription, so a sign-in works without
/// it, and logs why.
async fn listed_tenants<A: Az>(az: &A, dir: &AzDir, cloud: Option<Cloud>) -> Tenants {
    match az.tenants(dir, cloud).await {
        Ok(TenantList::Complete(list)) => Tenants { list, cut: false },
        Ok(TenantList::Partial { tenants: list, why }) => {
            log(format_args!(
                "using the start of Azure's tenant list: {why}"
            ));
            Tenants { list, cut: true }
        }
        Err(error) => {
            log(format_args!(
                "signing in without Azure's tenant list: {error}"
            ));
            Tenants {
                list: Vec::new(),
                cut: false,
            }
        }
    }
}

/// Read in another tenant, a person's kind in their default tenant is
/// unknown: they are a user, and the warning says so.
fn read_elsewhere(home: &mut Principal, tenants: &[Tenant]) -> String {
    if home.kind == PrincipalKind::Guest {
        home.kind = PrincipalKind::User;
    }
    let tenant = tenants
        .iter()
        .find(|tenant| tenant.id == home.tenant_id)
        .and_then(Tenant::name)
        .map_or_else(|| home.tenant_id.to_string(), ToString::to_string);
    format!(
        "Who you are was read in {tenant}: your default tenant wants multi-factor authentication, so whether you are a guest there is unknown."
    )
}

/// Renews `session`'s federated sign-in if [`Session::renewal`] says so at
/// `now`. Renewing signs in again, so the token file is read, or the token
/// requested, afresh. The login can move az's default, so this makes it
/// [`Chosen::account`] again. The new expiry is stored last: a renewal that
/// fails or is cut off is still due.
async fn renew<A: Az>(
    az: &A,
    session: &mut Session,
    now: OffsetDateTime,
) -> Result<(), PluginError> {
    let Some(principal) = session.renewal(now) else {
        return Ok(());
    };
    session.token_expires_at = async {
        az.login_service_principal(&session.dir, principal).await?;
        if let Stage::Ready(chosen) = &session.stage
            && let Some(account) = chosen.account.id()
        {
            az.set_subscription(&session.dir, account).await?;
        }
        Ok(az.token(&session.dir, None).await?.expires_at)
    }
    .await
    .map_err(|error: PluginError| error.context("renewing the federated sign-in"))?;
    Ok(())
}

/// When `session`'s sign-in expires.
///
/// # Errors
///
/// `expired` once it has at `now`.
fn unexpired(
    session: &Session,
    now: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, PluginError> {
    let expires_at = session.expires_at();
    if let Some(expired) = expires_at.filter(|at| *at <= now) {
        let at = expired
            .format(&Rfc3339)
            .unwrap_or_else(|_| expired.to_string());
        return Err(PluginError::new(
            ErrorKind::Expired,
            format!(
                "The federated sign-in expired at {at}. Sign in again with a new federated token."
            ),
        ));
    }
    Ok(expires_at)
}

/// The chosen subscription, whose locations `choices` lists.
///
/// # Errors
///
/// `notSignedIn` without a choice, and `invalidParams` for one without a
/// subscription.
fn listed_subscription(session: &Session) -> Result<&SubscriptionId, PluginError> {
    let Stage::Ready(chosen) = &session.stage else {
        return Err(still_choosing());
    };
    let subscription = chosen.subscription.as_ref().ok_or_else(|| {
        PluginError::new(
            ErrorKind::InvalidParams,
            format!(
                "choices: list {LOCATION_LIST} needs a subscription, and this sign-in has none"
            ),
        )
    })?;
    Ok(&subscription.id)
}

/// `locations` as choices, by label.
fn location_choices(locations: Vec<Location>) -> Vec<credential::Choice> {
    let mut choices: Vec<credential::Choice> = locations
        .into_iter()
        .map(|location| credential::Choice {
            detail: location.regional_display_name.map(|name| name.to_string()),
            label: location.display_name.to_string(),
            unavailable: None,
            value: location.name.to_string(),
        })
        .collect();
    choices.sort_by(|a, b| a.label.cmp(&b.label));
    choices
}

/// Most token requests one `reach` runs at once.
pub const REACH_AT_ONCE: usize = 4;

/// How long `reach`, and a sign-in looking for a tenant that gives a token,
/// wait for token requests. A tenant whose request is still waiting its turn
/// then has no answer either.
pub const REACH_WITHIN: Duration = Duration::from_secs(30);

/// Which answers [`tokens`] waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wanted {
    Every,
    FirstToken,
}

/// A token request in `dir` for each of `tenants`, answered in their order:
/// `None` for one with no answer `within`, or still running once `wanted`
/// is met.
async fn tokens<A: Az>(
    az: &A,
    dir: &AzDir,
    tenants: &[TenantRef],
    within: Duration,
    wanted: Wanted,
) -> Vec<Option<Result<Token, TokenError>>> {
    let mut answers: Vec<_> = tenants.iter().map(|_| None).collect();
    let answering = answer_tokens(az, dir, tenants, wanted, &mut answers);
    // Past the limit, the answers in by then are kept.
    let (Ok(()) | Err(_)) = tokio::time::timeout(within, answering).await;
    answers
}

/// Puts each of `tenants`' token answers in `answers`, at its index, until
/// all are in or `wanted` is met. The requests run in this call, so dropping
/// it ends every `az` before the caller goes on.
async fn answer_tokens<A: Az>(
    az: &A,
    dir: &AzDir,
    tenants: &[TenantRef],
    wanted: Wanted,
    answers: &mut [Option<Result<Token, TokenError>>],
) {
    struct Met;
    let waiting = Mutex::new(tenants.iter().zip(answers));
    let next = || {
        waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next()
    };
    let answer_waiting = || async {
        while let Some((tenant, slot)) = next() {
            let answer = az.token(dir, Some(tenant)).await;
            let got_token = answer.is_ok();
            *slot = Some(answer);
            if got_token && wanted == Wanted::FirstToken {
                return Err(Met);
            }
        }
        Ok(())
    };
    let [first, second, third, fourth] = [(); REACH_AT_ONCE].map(|()| Box::pin(answer_waiting()));
    let (Ok(_) | Err(Met)) = tokio::try_join!(first, second, third, fourth);
}

/// Most characters of one tenant's message in a `reach` answer.
const MAX_REACH_MESSAGE: usize = 1024;

/// `text`, cut to [`MAX_REACH_MESSAGE`] characters.
fn cut(text: &str) -> String {
    match text.char_indices().nth(MAX_REACH_MESSAGE) {
        Some((end, _)) => format!("{}…", text.get(..end).unwrap_or(text)),
        None => text.to_owned(),
    }
}

/// What `reach` says of the tenant asked as `id`, from its token request's
/// answer, or from none `within`. A service principal can't `signInTo`, so
/// any refusal is `noAccess`.
fn reach_target(
    id: &str,
    name: Option<String>,
    answer: Option<Result<Token, TokenError>>,
    within: Duration,
    method: SignInMethod,
) -> ReachTarget {
    let (status, message) = match answer {
        None => (
            ReachStatus::Unknown,
            Some(format!("no answer within {within:?}")),
        ),
        Some(Ok(_)) => (ReachStatus::Reachable, None),
        Some(Err(failed)) => {
            let status = match (failed.refusal, method) {
                (Some(Refusal::NoAccess), _) | (Some(_), SignInMethod::ServicePrincipal) => {
                    ReachStatus::NoAccess
                }
                (Some(Refusal::NeedsMfa), _) => ReachStatus::NeedsMfa,
                (Some(Refusal::NeedsSignIn), _) => ReachStatus::NeedsSignIn,
                (None, _) => ReachStatus::Unknown,
            };
            (status, Some(cut(failed.error.message())))
        }
    };
    ReachTarget {
        id: id.to_owned(),
        message,
        name,
        status,
    }
}

/// `interactionRequired` for the tenant `id` names when a sign-in to it fixes
/// `failed`, else `failed`'s error.
fn sign_in_fixes(failed: TokenError, id: &str, name: Option<String>) -> PluginError {
    match failed.refusal {
        Some(Refusal::NeedsMfa | Refusal::NeedsSignIn) => {
            PluginError::interaction_required(TENANT_LEVEL, id, name, failed.error.message())
        }
        Some(Refusal::NoAccess) | None => *failed.error,
    }
}

/// Signs `session` in to `tenant`, checks the required roles there, and only
/// then makes `subscription`, or with none the tenant, the default for a bare
/// `az`. With no account for either, `az` keeps the default it has once
/// [`put_back_default`] has run.
///
/// # Errors
///
/// `interactionRequired` in a tenant that wants MFA or a new sign-in, and
/// with no subscription in a tenant other than the signed-in one that
/// `session` knows no account in.
async fn commit<A: Az>(
    az: &A,
    session: &mut Session,
    tenant: &TenantId,
    subscription: Option<&SubscriptionId>,
) -> Result<Chosen, PluginError> {
    let account = session.default_account(tenant, subscription)?.cloned();
    let principal = az
        .token(&session.dir, Some(&TenantRef::Id(tenant.clone())))
        .await
        .map_err(|failed| sign_in_fixes(failed, tenant.as_str(), session.tenant_name(tenant)))?
        .principal;
    let account = if let Some(account) = account {
        ChosenAccount::Own(account)
    } else {
        put_back_default(az, session).await?;
        // A failed signInTo can add an account that `session` doesn't know.
        let mut accounts = az.accounts(&session.dir, Listing::Saved).await?;
        accounts.defaults.remove(tenant).map_or_else(
            || ChosenAccount::Kept(accounts.in_use.map(|in_use| in_use.id)),
            ChosenAccount::Own,
        )
    };
    let own = match &account {
        ChosenAccount::Own(account) => Some(account),
        ChosenAccount::Kept(_) => None,
    };
    check_roles(
        az,
        &session.dir,
        &principal,
        &session.roles,
        subscription,
        own,
    )
    .await?;
    if let Some(account) = own {
        session.mark_default_moved();
        az.set_subscription(&session.dir, account).await?;
    }
    let tenant = session.tenant(tenant).cloned().unwrap_or_else(|| Tenant {
        id: tenant.clone(),
        display_name: None,
        domain: None,
    });
    let subscription = subscription.and_then(|id| {
        session
            .subscriptions
            .iter()
            .find(|sub| &sub.id == id)
            .cloned()
    });
    Ok(Chosen {
        tenant,
        subscription,
        principal,
        account,
        az_default: AzDefault::Chosen,
    })
}

/// Makes [`Chosen::account`] az's default if the choice is marked
/// [`AzDefault::Moved`].
///
/// # Errors
///
/// `az account set`'s, leaving it moved.
async fn put_back_default<A: Az>(az: &A, session: &mut Session) -> Result<(), PluginError> {
    let Stage::Ready(chosen) = &mut session.stage else {
        return Ok(());
    };
    if chosen.az_default == AzDefault::Moved
        && let Some(account) = chosen.account.id()
    {
        az.set_subscription(&session.dir, account).await?;
    }
    chosen.az_default = AzDefault::Chosen;
    Ok(())
}

async fn check_roles<A: Az>(
    az: &A,
    dir: &AzDir,
    principal: &Principal,
    required: &[RoleRequirement],
    subscription: Option<&SubscriptionId>,
    account: Option<&SubscriptionId>,
) -> Result<(), PluginError> {
    let mut missing = Vec::new();
    let mut held: HashMap<String, BTreeSet<String>> = HashMap::new();
    for requirement in required {
        let Some(scope) = requirement.arm_scope(subscription) else {
            missing.push(MissingRole {
                role: requirement.role.clone(),
                scope: requirement.scope.clone(),
            });
            continue;
        };
        if !held.contains_key(&scope) {
            let names = az
                .role_names(dir, &scope, &principal.object_id, account)
                .await?;
            held.insert(scope.clone(), names);
        }
        if !held
            .get(&scope)
            .is_some_and(|names| names.contains(&requirement.role.to_lowercase()))
        {
            missing.push(MissingRole {
                role: requirement.role.clone(),
                scope,
            });
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(roles::unmet(&missing, &principal.name))
    }
}

/// Runs the interactive `az login`, telling the person what to do.
async fn login<A: Az>(
    az: &A,
    how: Interactive,
    dir: &AzDir,
    tenant: Option<&TenantRef>,
    prompts: &Prompts,
) -> Result<(), PluginError> {
    let (sender, receiver) = oneshot::channel();
    match how {
        Interactive::Browser => {
            prompts.waiting().await?;
            az.login(dir, Interactive::Browser, tenant, sender).await
        }
        Interactive::DeviceCode => {
            let forward = async {
                match receiver.await {
                    Ok(code) => prompts.open_url(code.url, Some(code.code)).await,
                    // `az login` ended without printing a code.
                    Err(_ended) => Ok(()),
                }
            };
            tokio::try_join!(
                az.login(dir, Interactive::DeviceCode, tenant, sender),
                forward
            )
            .map(drop)
        }
    }
}

fn not_signed_in() -> PluginError {
    PluginError::new(
        ErrorKind::NotSignedIn,
        "This block isn't signed in to Azure. Sign in first.",
    )
}

fn still_choosing() -> PluginError {
    PluginError::new(
        ErrorKind::NotSignedIn,
        "Choose a tenant and subscription first.",
    )
}

impl<C: Connect> CredentialPlugin for AzurePlugin<C> {
    async fn configure(&self, params: ConfigureParams) -> Result<ConfigureResult, PluginError> {
        let cloud = Cloud::of_settings(&params.settings)?;
        let configured = if let Some(configured) = self.configured.get() {
            configured
        } else {
            let network = Network {
                ca_bundle_file: params.ca_bundle_file.map(PathBuf::from),
                proxy: params.proxy,
            };
            let az = self.connect.connect(&network).await?;
            self.configured.get_or_init(|| Configured {
                az,
                state: StateDir::new(PathBuf::from(&params.state_dir), self.host.owner_only()),
                cloud,
            })
        };
        describe::configure_result(&configured.az)
    }

    async fn detect(&self, params: DetectParams) -> Result<DetectResult, PluginError> {
        let configured = self.configured()?;
        let constraints = params::constraints("detect", &params.pins, &params.requirements)?;
        let mut problems = params::Problems::default();
        for source in &params.sources {
            match source {
                Source::Named { name } if name != CLI_SOURCE => problems.add(format!(
                    "source {} is not one this plugin names: it names {CLI_SOURCE:?}",
                    quoted(name, QUOTED_CHARS)
                )),
                Source::Env {
                    prefix: Some(prefix),
                } if !prefix.is_empty() && !service_principal::is_prefix(prefix) => {
                    problems.add(format!(
                        "the env source's prefix must be capital letters, digits and underscores, starting with a letter and ending with _, such as CI_, not {}",
                        quoted(prefix, QUOTED_CHARS)
                    ));
                }
                Source::Named { .. } | Source::Env { .. } | Source::Values { .. } => {}
            }
        }
        problems.check("detect")?;

        let sign_outs = *self.sign_outs.lock().await;
        let mut refusals = Refusals::default();
        for source in &params.sources {
            let (found, name) = match source {
                Source::Named { .. } => (
                    refusals.keep(self.detect_local(configured, &constraints).await),
                    CLI_SOURCE,
                ),
                Source::Env { prefix } => (
                    self.detect_env(configured, prefix.as_deref(), &constraints, &mut refusals)
                        .await,
                    ENV_SOURCE,
                ),
                Source::Values { values, from } => (
                    self.detect_values(configured, values, &constraints, &mut refusals)
                        .await,
                    from.as_str(),
                ),
            };
            let Some(Detected { session, held }) = found else {
                continue;
            };
            let state = &configured.state;
            let stored = match held {
                // The `signOut` answers for a directory it could not delete.
                Some(_) if *self.sign_outs.lock().await != sign_outs => None,
                Some(mut held) => Some(install(&mut held, state, session).await),
                None => {
                    // This stops no listing: the login found can be a copy of the one it uses.
                    let held = self.session.write().await;
                    self.install_unless_signed_out(held, state, session, sign_outs)
                        .await?
                }
            };
            return Ok(stored.map_or_else(DetectResult::not_found, |identity| {
                DetectResult::found(identity, name)
            }));
        }
        refusals.answer()
    }

    async fn sign_in(
        &self,
        params: SignInParams,
        prompts: Prompts,
    ) -> Result<SignInResult, PluginError> {
        let configured = self.configured()?;
        let method = SignInMethod::parse(&params.method).ok_or_else(|| {
            let names: Vec<&str> = SignInMethod::ALL.iter().map(|m| m.name()).collect();
            PluginError::new(
                ErrorKind::InvalidParams,
                format!(
                    "signIn: method {:?} is not one of {}",
                    params.method,
                    names.join(", ")
                ),
            )
        })?;
        let constraints = params::constraints("signIn", &params.pins, &params.requirements)?;
        let sign_outs = *self.sign_outs.lock().await;
        let how = match method {
            SignInMethod::Cli => Interactive::Browser,
            SignInMethod::DeviceCode => Interactive::DeviceCode,
            SignInMethod::ServicePrincipal => {
                let principal = params::service_principal(&params.fields, &constraints)?;
                let session = self
                    .sign_in_service_principal(configured, principal, &constraints)
                    .await?;
                return self
                    .finish_sign_in(&configured.state, session, sign_outs)
                    .await;
            }
        };
        let tenant = params::login_tenant(&params.fields, &constraints)?;

        let dir = AzDir {
            config: configured.state.create().await?,
            extensions: None,
        };
        let session = async {
            configured.enter_cloud(&dir).await?;
            login(&configured.az, how, &dir, tenant.as_ref(), &prompts).await?;
            establish(
                &configured.az,
                method,
                dir.clone(),
                Listing::Saved,
                &constraints,
                None,
            )
            .await
        }
        .await;
        let session = keep_or_remove(&configured.state, &dir, session).await?;
        self.finish_sign_in(&configured.state, session, sign_outs)
            .await
    }

    async fn targets(&self, params: TargetsParams) -> Result<TargetsResult, PluginError> {
        let held = self.session.read().await;
        let session = held.as_ref().ok_or_else(not_signed_in)?;
        let (targets, more) = match params.level.as_str() {
            TENANT_LEVEL => (
                choose::tenant_targets(&session.tenants.list, &session.pins),
                // A sign-in sees its pinned tenant, the only one listed.
                (session.tenants.cut && session.pins.tenant.is_none()).then_some(true),
            ),
            SUBSCRIPTION_LEVEL => {
                let parent = params.parent.as_deref().unwrap_or_default();
                let tenant = TenantId::parse(parent).ok_or_else(|| {
                    PluginError::new(
                        ErrorKind::InvalidParams,
                        format!(
                            "targets: the {SUBSCRIPTION_LEVEL} level needs parent, a tenant id from the {TENANT_LEVEL} level, not {}",
                            quoted(parent, QUOTED_CHARS)
                        ),
                    )
                })?;
                // A tenant with no account in the login lists nothing until a sign-in to it.
                session.default_account(&tenant, None)?;
                (
                    choose::subscription_targets(&session.subscriptions, &tenant, &session.pins),
                    None,
                )
            }
            other => {
                return Err(PluginError::new(
                    ErrorKind::InvalidParams,
                    format!(
                        "targets: {other:?} is not a level: the levels are {TENANT_LEVEL} and {SUBSCRIPTION_LEVEL}"
                    ),
                ));
            }
        };
        drop(held);
        Ok(TargetsResult { more, targets })
    }

    async fn select(&self, params: SelectParams) -> Result<SelectResult, PluginError> {
        let configured = self.configured()?;
        let mut held = self.session.write().await;
        let session = held.as_mut().ok_or_else(not_signed_in)?;
        let (tenant, subscription) = params::choice(&params.targets)?;
        choose::check_choice(
            &session.tenants.list,
            &session.subscriptions,
            &session.pins,
            &tenant,
            subscription.as_ref(),
        )?;
        let chosen = commit(&configured.az, session, &tenant, subscription.as_ref()).await?;
        session.stage = Stage::Ready(Box::new(chosen));
        let identity = session.identity();
        drop(held);
        Ok(SelectResult(identity))
    }

    async fn env(&self) -> Result<EnvResult, PluginError> {
        let held = self.session_for_env().await?;
        let session = held.as_ref().ok_or_else(not_signed_in)?;
        let Stage::Ready(chosen) = &session.stage else {
            return Err(still_choosing());
        };
        let expires_at = unexpired(session, (self.now)())?;
        let values = session.env(chosen);
        drop(held);
        Ok(EnvResult {
            expires_at: expires_at.map(Into::into),
            values,
        })
    }

    /// `location`, the one list `configure` names.
    async fn choices(&self, params: ChoicesParams) -> Result<ChoicesResult, PluginError> {
        let az = &self.configured()?.az;
        if params.parent.is_some() {
            return Err(PluginError::new(
                ErrorKind::InvalidParams,
                format!("choices: list {LOCATION_LIST} takes no parent"),
            ));
        }
        let listing = async {
            // The guard is declared before the call to `az`, so a listing that
            // is stopped or runs out of time drops the call first, which ends
            // what `az` started. Only then can another call get the write
            // guard and delete the directory `az` works in.
            let held = self.session_for_listing(az).await?;
            let session = held.as_ref().ok_or_else(not_signed_in)?;
            let subscription = listed_subscription(session)?;
            unexpired(session, (self.now)())?;
            let locations = az.locations(&session.dir, subscription).await;
            drop(held);
            locations
        };
        let locations = tokio::select! {
            biased;
            () = self.stop_listings.notified() => {
                return Err(PluginError::new(
                    ErrorKind::Cancelled,
                    "The list of locations was stopped because the sign-in changed.",
                ));
            }
            listed = listing => listed?,
        };
        Ok(ChoicesResult {
            choices: location_choices(locations),
        })
    }

    async fn reach(&self, params: ReachParams) -> Result<ReachResult, PluginError> {
        let configured = self.configured()?;
        let asked = params::reach_ids(&params)?;
        let held = self.session.read().await;
        let session = held.as_ref().ok_or_else(not_signed_in)?;
        let tenants: Vec<TenantRef> = asked.iter().flatten().cloned().collect();
        let within = self.reach_within;
        let mut answers = tokens(
            &configured.az,
            &session.dir,
            &tenants,
            within,
            Wanted::Every,
        )
        .await
        .into_iter();
        let targets = params
            .ids
            .iter()
            .zip(&asked)
            .enumerate()
            .map(|(n, (id, tenant))| {
                let Some(tenant) = tenant else {
                    return ReachTarget {
                        id: id.as_str().to_owned(),
                        message: Some(format!("ids[{n}] is neither a tenant id nor a domain")),
                        name: None,
                        status: ReachStatus::Unknown,
                    };
                };
                let answer = answers.next().flatten();
                let named = match (tenant, &answer) {
                    (TenantRef::Id(id), _) => Some(id),
                    (TenantRef::Domain(_), Some(Ok(token))) => Some(&token.principal.tenant_id),
                    (TenantRef::Domain(_), _) => None,
                };
                let name = named
                    .and_then(|id| session.tenant(id))
                    .and_then(Tenant::name)
                    .map(ToString::to_string);
                reach_target(id.as_str(), name, answer, within, session.method)
            })
            .collect();
        drop(held);
        Ok(ReachResult { targets })
    }

    async fn sign_in_to(
        &self,
        params: SignInToParams,
        prompts: Prompts,
    ) -> Result<SignInToResult, PluginError> {
        let configured = self.configured()?;
        let tenant = params::sign_in_to_tenant(&params)?;
        let mut held = self.session.write().await;
        let session = held.as_mut().ok_or_else(not_signed_in)?;
        let how = match session.method {
            SignInMethod::Cli => Interactive::Browser,
            SignInMethod::DeviceCode => Interactive::DeviceCode,
            SignInMethod::ServicePrincipal => {
                return Err(PluginError::new(
                    ErrorKind::InvalidParams,
                    "signInTo: a service principal signs in to its own tenant, with no person to sign in again",
                ));
            }
        };
        let az = &configured.az;
        session.mark_default_moved();
        let signed_in = login(az, how, &session.dir, Some(&tenant), &prompts).await;
        if let Err(error) = put_back_default(az, session).await {
            log(format_args!(
                "putting az's default back, which env tries again: {error}"
            ));
        }
        signed_in?;
        let accounts = az.accounts(&session.dir, Listing::Saved).await?;
        let listed = match az.tenants(&session.dir, session.cloud).await {
            Ok(TenantList::Complete(list)) => Tenants { list, cut: false },
            Ok(TenantList::Partial { why, .. }) => {
                log(format_args!(
                    "keeping the tenant list from before signInTo: {why}"
                ));
                session.tenants.clone()
            }
            Err(error) => {
                log(format_args!(
                    "keeping the tenant list from before signInTo: {error}"
                ));
                session.tenants.clone()
            }
        };
        session.tenants = Tenants {
            list: choose::visible_tenants(listed.list, &accounts, &session.home.tenant_id),
            ..listed
        };
        session.subscriptions = accounts.subscriptions;
        session.defaults = accounts.defaults;
        session.adopt_account();
        drop(held);
        Ok(SignInToResult(Map::new()))
    }

    async fn sign_out(&self) -> Result<SignOutResult, PluginError> {
        let configured = self.configured()?;
        let mut session = self.lock_stopping_listings().await;
        let mut sign_outs = self.sign_outs.lock().await;
        *sign_outs += 1;
        *session = None;
        configured.state.remove_all().await?;
        drop(sign_outs);
        drop(session);
        Ok(SignOutResult(Map::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::cut;

    #[test]
    fn cut_keeps_at_most_1024_characters() {
        let fits = "é".repeat(1024);
        assert_eq!(cut(""), "");
        assert_eq!(cut(&fits), fits);
        assert_eq!(cut(&format!("{fits}é")), format!("{fits}…"));
    }
}

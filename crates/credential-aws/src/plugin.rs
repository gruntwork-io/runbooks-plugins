use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::{self, Future};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use runbooks_plugin_protocol::credential::EnvValueKind::{Plain, Sensitive};
use runbooks_plugin_protocol::credential::{
    Choice, ChoicesParams, ChoicesResult, ConfigureParams, ConfigureResult, DetectParams,
    DetectResult, EnvResult, EnvValue, EnvValueToItem, ErrorKind, Identity, IdentityWarningsItem,
    Requirement, SelectParams, SelectResult, SignInParams, SignInResult, SignOutResult, Target,
    TargetsParams, TargetsResult,
};
use runbooks_plugin_transport::{
    CredentialPlugin, DisplayName, MAX_QUOTED_CHARS, PluginError, Prompts, quoted, read_ca_bundle,
    refused_proxy, shown_path, unusable_ca_bundle,
};
use serde_json::Map;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::fs;
use tokio::io::AsyncReadExt;

use crate::aws::{
    Aws, AwsCredentials, AwsError, AwsErrorKind, Network, NetworkError, Os, SsoAccount,
    read_profiles,
};
use crate::credential::{Credential, WebIdentity};
use crate::detect::{
    AWS_ACCESS_KEY_ID, AWS_CREDENTIAL_EXPIRATION, AWS_DEFAULT_REGION, AWS_REGION,
    AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, Environment, Origin, parse_sources,
};
use crate::error::{self, invalid_params};
use crate::identity::{ACCOUNT, AccountId, Pins, Principal, ROLE};
use crate::methods::{
    self, ACCESS_KEY_ID, AWS_ACCOUNT_ID, AWS_ACCOUNT_NAME, AWS_AUTH_TYPE, AWS_PRINCIPAL_ARN,
    AWS_ROLE_NAME, DEFAULT_REGION, Fields, PROFILE, SECRET_ACCESS_KEY, SESSION_TOKEN, SSO_REGION,
    SignInMethod,
};
use crate::profile::{self, Base};
use crate::region::Region;
use crate::secret::Secret;
use crate::settings;
use crate::sso::{self, SsoLogin};

/// How long before a role's keys expire `env` gets fresh ones.
const REFRESH_MARGIN: time::Duration = time::Duration::minutes(5);

/// The wall clock, for expiry. Tests pass a fixed one.
pub trait Clock: Send + Sync + 'static {
    /// The current time.
    fn now(&self) -> OffsetDateTime;
}

/// The system's clock, in UTC.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Makes the [`Aws`] the plugin calls once `configure` says how to reach AWS.
pub type Connect<A> = Box<dyn Fn(&Network) -> Result<A, NetworkError> + Send + Sync>;

/// The longest `WebIdentityToken` STS takes.
const MAX_WEB_IDENTITY_TOKEN_BYTES: usize = 20_000;

/// The AWS credential plugin for one block. It holds at most one credential:
/// the last one `detect` found or a sign-in produced.
pub struct AwsPlugin<A, C> {
    connect: Connect<A>,
    clock: C,
    env: Environment,
    os: Os,
    state: Mutex<State<A>>,
}

impl<A: fmt::Debug, C: fmt::Debug> fmt::Debug for AwsPlugin<A, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsPlugin")
            .field("clock", &self.clock)
            .field("env", &self.env)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct State<A> {
    /// Set by each `configure`. The transport refuses every other call until
    /// one has succeeded.
    configured: Option<Arc<Configured<A>>>,
    /// Counts every change of session, so a call that read the session
    /// before an await can tell whether it is still the same one.
    generation: u64,
    session: Session,
}

/// What `configure` set up.
#[derive(Debug)]
struct Configured<A> {
    /// AWS, reached through the network `configure` gave.
    aws: A,
    /// The run's region when neither the credential nor the sign-in names
    /// one: the block's `defaultRegion` setting, else us-east-1.
    default_region: Region,
    /// The `profile` field's choices. When there are any, signing in with
    /// another profile is refused, as the contract has it.
    profiles: BTreeSet<String>,
}

impl<A> Configured<A> {
    /// Whether the `profile` field lets the person give `name`.
    fn lists(&self, name: &str) -> bool {
        self.profiles.is_empty() || self.profiles.contains(name)
    }
}

#[derive(Clone, Debug)]
enum Session {
    SignedOut,
    /// Signed in to IAM Identity Center, with no role chosen yet.
    Choosing(Box<SsoLogin>),
    Ready(Box<Ready>),
}

/// A credential STS accepted, or a role's fresh keys from IAM Identity
/// Center, with what a run gets besides the keys.
#[derive(Clone, Debug)]
struct Ready {
    credentials: AwsCredentials,
    /// The run's `AWS_REGION` and `AWS_DEFAULT_REGION`.
    region: Region,
    /// AWS said the account has not enabled `region`. False when the check
    /// failed: that says nothing about the region.
    region_not_enabled: bool,
    principal: Principal,
    via: Via,
    renewal: Renewal,
}

/// The sign-in method, or the detected credential's kind and origin.
#[derive(Clone, Debug)]
enum Via {
    SignIn(SignInMethod),
    DetectedKeys(Origin),
    DetectedWebIdentity(Origin),
}

impl Via {
    /// The identity's method.
    fn method(&self) -> String {
        match self {
            Self::SignIn(method) => method.name().to_owned(),
            Self::DetectedKeys(origin) | Self::DetectedWebIdentity(origin) => origin.to_string(),
        }
    }

    /// The run's [`AWS_AUTH_TYPE`].
    const fn auth_type(&self) -> &'static str {
        match self {
            Self::SignIn(method) => method.name(),
            Self::DetectedKeys(_) => SignInMethod::Credentials.name(),
            Self::DetectedWebIdentity(_) => "web_identity",
        }
    }
}

/// How fresh keys are got.
#[derive(Clone, Debug)]
enum Renewal {
    /// They aren't: static keys, or keys a source held.
    Fixed,
    /// From IAM Identity Center, whose login also lists other targets.
    Sso(SsoRole),
    /// By signing in with the profile again.
    Profile(ProfileSignIn),
    /// By assuming a detected web identity's role again. Its ARN fixes the
    /// account and role the pins were checked against.
    WebIdentity { web: WebIdentity, origin: Origin },
}

/// A sign-in with a profile, as it was asked for.
#[derive(Clone, Debug)]
struct ProfileSignIn {
    name: String,
    /// The run's region if the profile names none.
    default_region: Region,
    pins: Pins,
}

#[derive(Clone, Debug)]
struct SsoRole {
    login: SsoLogin,
    account: AccountId,
    role: String,
}

impl Ready {
    /// With today's block's warning when the run's region is not enabled.
    fn identity(&self) -> Identity {
        let mut identity = self
            .principal
            .identity(&self.via.method(), self.credentials.expires_at);
        if self.region_not_enabled {
            identity.warnings.push(IdentityWarningsItem {
                message: format!("Region {} is not enabled for this AWS account", self.region),
            });
        }
        identity
    }
}

/// The session a sign-in leaves, with the identity it answers.
fn ready(ready: Ready) -> (Session, Identity) {
    let identity = ready.identity();
    (Session::Ready(Box::new(ready)), identity)
}

impl<A: Aws, C: Clock> AwsPlugin<A, C> {
    /// `connect` makes the [`Aws`] the plugin calls from what `configure`
    /// says of the network. `env` is the environment the `env` detection
    /// source reads. `os` decides which of `env`'s variables give the home
    /// directory the profile files are under.
    pub fn new(connect: Connect<A>, clock: C, env: Environment, os: Os) -> Self {
        Self {
            connect,
            clock,
            env,
            os,
            state: Mutex::new(State {
                configured: None,
                generation: 0,
                session: Session::SignedOut,
            }),
        }
    }

    // No guard is held across an await or a call that can panic.
    fn lock(&self) -> MutexGuard<'_, State<A>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn configured(&self) -> Result<Arc<Configured<A>>, PluginError> {
        self.lock().configured.clone().ok_or_else(|| {
            PluginError::new(ErrorKind::NotConfigured, "configure the AWS plugin first")
        })
    }

    /// The region a sign-in's Default Region field names, else the block's.
    fn run_region(&self, fields: Fields<'_>) -> Result<Region, PluginError> {
        match fields
            .region(DEFAULT_REGION)
            .map_err(|error| invalid_params(&error))?
        {
            Some(region) => Ok(region),
            None => Ok(self.configured()?.default_region.clone()),
        }
    }

    fn set(&self, session: Session) {
        let mut state = self.lock();
        state.generation += 1;
        state.session = session;
    }

    /// Sets `session` only if nothing changed it since `generation`.
    fn set_if(&self, generation: u64, session: Session) {
        let mut state = self.lock();
        if state.generation == generation {
            state.generation += 1;
            state.session = session;
        }
    }

    fn current(&self) -> (u64, Session) {
        let state = self.lock();
        (state.generation, state.session.clone())
    }

    /// The IAM Identity Center login that `level`'s targets are chosen from.
    fn sso_login(&self, level: &str) -> Result<SsoLogin, PluginError> {
        match self.current().1 {
            Session::SignedOut => Err(not_signed_in()),
            Session::Choosing(login) => Ok(*login),
            Session::Ready(ready) => match ready.renewal {
                Renewal::Sso(sso) => Ok(sso.login),
                Renewal::Fixed | Renewal::Profile(_) | Renewal::WebIdentity { .. } => {
                    Err(invalid_params(&format!(
                        "AWS has no {level} to choose for these credentials: their account and role are fixed"
                    )))
                }
            },
        }
    }

    /// Keeps account names, whichever login is held.
    fn remember(&self, accounts: &[SsoAccount]) {
        let mut state = self.lock();
        match &mut state.session {
            Session::Choosing(login) => login.remember(accounts),
            Session::Ready(ready) => {
                if let Renewal::Sso(sso) = &mut ready.renewal {
                    sso.login.remember(accounts);
                }
            }
            Session::SignedOut => {}
        }
    }

    /// Asks STS who `credentials` belong to, in the partition of
    /// `sts_region`, and checks that against the pins. Then asks whether the
    /// account has enabled the run's region.
    async fn check(
        &self,
        credentials: AwsCredentials,
        region: Region,
        sts_region: &Region,
        via: Via,
        pins: &Pins,
    ) -> Result<Ready, PluginError> {
        let configured = self.configured()?;
        let home = sts_region.partition_home();
        let caller = configured
            .aws
            .caller_identity(&credentials, &home)
            .await
            .map_err(|e| error::aws(&e, &format!("checking the credentials in {home}")))?;
        let principal = Principal::from_caller(caller);
        pins.check(&principal)
            .map_err(|mismatch| PluginError::new(ErrorKind::PinMismatch, mismatch.to_string()))?;
        // As in today's block, a check that fails (keys that may not call
        // account:GetRegionOptStatus, an SCP, the network) warns of nothing.
        let region_not_enabled = match configured
            .aws
            .region_enabled(&credentials, &region, &region.partition_home())
            .await
        {
            Ok(enabled) => !enabled,
            Err(_unchecked) => false,
        };
        Ok(Ready {
            credentials,
            region,
            region_not_enabled,
            principal,
            via,
            renewal: Renewal::Fixed,
        })
    }

    async fn sign_in_with_keys(
        &self,
        fields: Fields<'_>,
        pins: &Pins,
    ) -> Result<Ready, PluginError> {
        let region = self.run_region(fields)?;
        let credentials = AwsCredentials {
            access_key_id: fields.required(ACCESS_KEY_ID).to_owned(),
            secret_access_key: Secret::new(fields.required(SECRET_ACCESS_KEY)),
            session_token: fields.get(SESSION_TOKEN).map(Secret::new),
            expires_at: None,
        };
        let via = Via::SignIn(SignInMethod::Credentials);
        self.check(credentials, region.clone(), &region, via, pins)
            .await
    }

    /// Reads the profile files where the environment says they are, for how
    /// to get the profile's keys and the run's region: the profile's, else
    /// the sign-in's default region.
    async fn profile_plan(
        &self,
        sign_in: &ProfileSignIn,
    ) -> Result<(profile::Plan, Region), PluginError> {
        let profiles = read_profiles(profile::file_env(&self.env), self.os)
            .await
            .map_err(|e| invalid_params(&format!("{e}: fix the line it names")))?;
        let plan = profile::plan(&profiles, &sign_in.name, &self.env, self.clock.now())
            .map_err(|error| invalid_params(&error))?;
        let region = match plan.region.as_deref() {
            Some(region) => Region::parse(region).map_err(|e| {
                invalid_params(&format!(
                    "profile {:?}'s region is invalid: {e}",
                    sign_in.name
                ))
            })?,
            None => sign_in.default_region.clone(),
        };
        Ok((plan, region))
    }

    /// Signs in with the profile as the files are now, for fresh keys of the
    /// account and role the person signed in to. The ARNs may differ: each
    /// sign-in can name its role session anew.
    async fn profile_sign_in_again(
        &self,
        sign_in: &ProfileSignIn,
        held: &Principal,
    ) -> Result<Ready, PluginError> {
        let (plan, region) = self.profile_plan(sign_in).await?;
        let ready = self
            .sign_in_with_profile(sign_in.clone(), plan, region)
            .await?;
        let fresh = &ready.principal;
        if fresh.account != held.account || fresh.iam_role() != held.iam_role() {
            return Err(PluginError::new(
                ErrorKind::Expired,
                format!(
                    "profile {} now signs in as {}, not as {}: sign in again",
                    quoted(&sign_in.name, MAX_QUOTED_CHARS),
                    fresh.description(),
                    held.description(),
                ),
            ));
        }
        Ok(ready)
    }

    /// The role's keys, with the token its file holds now.
    async fn assume_web_identity(
        &self,
        web: &WebIdentity,
        home: &Region,
    ) -> Result<AwsCredentials, PluginError> {
        let request = web.request(read_web_identity_token(web).await?);
        self.configured()?
            .aws
            .assume_role_with_web_identity(&request, home)
            .await
            .map_err(|e| error::web_identity(&e, web, &assuming(&request.role_arn, home)))
    }

    /// Assumes a detected web identity's role in the partition of `region`,
    /// and checks the keys.
    async fn sign_in_with_web_identity(
        &self,
        web: WebIdentity,
        pins: Pins,
        region: Region,
        origin: Origin,
    ) -> Result<Ready, PluginError> {
        let credentials = self
            .assume_web_identity(&web, &region.partition_home())
            .await?;
        let via = Via::DetectedWebIdentity(origin.clone());
        let mut ready = self
            .check(credentials, region.clone(), &region, via, &pins)
            .await?;
        ready.renewal = Renewal::WebIdentity { web, origin };
        Ok(ready)
    }

    /// Gets the profile's keys, assuming each role in its chain in the
    /// partition of the run's region, and checks them.
    async fn sign_in_with_profile(
        &self,
        sign_in: ProfileSignIn,
        plan: profile::Plan,
        region: Region,
    ) -> Result<Ready, PluginError> {
        let configured = self.configured()?;
        let home = region.partition_home();
        let mut credentials = match plan.base {
            Base::Credential(Credential::Keys(keys)) => keys,
            Base::Credential(Credential::WebIdentity(web)) => {
                self.assume_web_identity(&web, &home).await?
            }
            Base::Source { profile, source } => configured
                .aws
                .source_credentials(source)
                .await
                .map_err(|e| error::aws(&e, &format!("getting profile {profile:?}'s keys")))?,
        };
        for role in &plan.roles {
            credentials = configured
                .aws
                .assume_role(&credentials, role, &home)
                .await
                .map_err(|e| error::aws(&e, &assuming(&role.role_arn, &home)))?;
        }
        let mut ready = self
            .check(
                credentials,
                region.clone(),
                &region,
                Via::SignIn(SignInMethod::Profile),
                &sign_in.pins,
            )
            .await?;
        ready.renewal = Renewal::Profile(sign_in);
        Ok(ready)
    }

    /// The device authorization, then as far as the choice goes without the
    /// person: straight to the role when both are pinned, and to the only
    /// role of the only account. Otherwise the person chooses.
    async fn sign_in_with_sso(
        &self,
        fields: Fields<'_>,
        pins: Pins,
        prompts: &Prompts,
    ) -> Result<(Session, Identity), PluginError> {
        let start_url = fields
            .start_url()
            .map_err(|error| invalid_params(&error))?
            .to_owned();
        let sso_region = fields
            .region(SSO_REGION)
            .map_err(|error| invalid_params(&error))?
            .unwrap_or_else(Region::default_region);
        let run_region = self.run_region(fields)?;
        let configured = self.configured()?;
        let token = sso::device_sign_in(&configured.aws, prompts, &start_url, &sso_region).await?;
        let expires_at = token
            .expires_in
            .and_then(|lifetime| time::Duration::try_from(lifetime).ok())
            .and_then(|lifetime| self.clock.now().checked_add(lifetime));
        let mut login = SsoLogin {
            start_url,
            token,
            expires_at,
            sso_region,
            run_region,
            pins,
            account_names: HashMap::new(),
            account: None,
        };
        if let (Some(account), Some(role)) = (login.pins.account.clone(), login.pins.role.clone()) {
            return Ok(ready(self.sign_in_to_role(login, account, role).await?));
        }
        let accounts = sso::accounts(&configured.aws, &login).await?;
        login.remember(&accounts);
        if let [only] = accounts.as_slice() {
            let roles = sso::roles(&configured.aws, &login, &only.id).await?;
            if let [role] = roles.as_slice() {
                let (account, role) = (only.id.clone(), role.clone());
                return Ok(ready(self.sign_in_to_role(login, account, role).await?));
            }
        }
        let identity = login.identity();
        Ok((Session::Choosing(Box::new(login)), identity))
    }

    /// Gets `role`'s keys in `account` and checks them as any others.
    async fn sign_in_to_role(
        &self,
        mut login: SsoLogin,
        account: AccountId,
        role: String,
    ) -> Result<Ready, PluginError> {
        sso::check_choice(&login.pins, &account, Some(&role))?;
        if !sso::fits_iam(&role) {
            return Err(PluginError::new(
                ErrorKind::AccessDenied,
                format!(
                    "there is no role {}: IAM allows no role name longer than {} characters",
                    quoted(&role, MAX_QUOTED_CHARS),
                    sso::MAX_ROLE_NAME_CHARS
                ),
            ));
        }
        let credentials = self
            .configured()?
            .aws
            .role_credentials(&login.token, &account, &role, &login.sso_region)
            .await
            .map_err(|e| {
                sso::sso_error(
                    &e,
                    &format!(
                        "getting keys for role {} in account {account}",
                        quoted(&role, MAX_QUOTED_CHARS)
                    ),
                )
            })?;
        let mut ready = self
            .check(
                credentials,
                login.run_region.clone(),
                &login.sso_region,
                Via::SignIn(SignInMethod::Sso),
                &login.pins,
            )
            .await?;
        // The name the person chose it by, over the IAM alias.
        if let Some(name) = login.account_names.get(&account) {
            ready.principal.account_name = Some(name.clone());
        }
        login.account = Some(account.clone());
        ready.renewal = Renewal::Sso(SsoRole {
            login,
            account,
            role,
        });
        Ok(ready)
    }

    /// The keys, fresh ones first when these are about to expire: a role's
    /// from IAM Identity Center, a profile's by signing in with it again, a
    /// web identity's by assuming its role again.
    /// Keys that still work are kept if fresh ones cannot be got or are refused.
    async fn refreshed(&self, generation: u64, ready: Ready) -> Result<Ready, PluginError> {
        let Some(expires_at) = ready.credentials.expires_at else {
            return Ok(ready);
        };
        let now = self.clock.now();
        if expires_at - now > REFRESH_MARGIN {
            return Ok(ready);
        }
        let fresh = match &ready.renewal {
            Renewal::Fixed => return Ok(ready),
            Renewal::Sso(sso) => self
                .configured()?
                .aws
                .role_credentials(
                    &sso.login.token,
                    &sso.account,
                    &sso.role,
                    &sso.login.sso_region,
                )
                .await
                .map(|credentials| Ready {
                    credentials,
                    ..ready.clone()
                })
                .map_err(|e| sso::sso_error(&e, "getting fresh keys for the role")),
            Renewal::Profile(sign_in) => {
                self.profile_sign_in_again(sign_in, &ready.principal).await
            }
            Renewal::WebIdentity { web, origin } => {
                self.sign_in_with_web_identity(
                    web.clone(),
                    Pins::default(),
                    ready.region.clone(),
                    origin.clone(),
                )
                .await
            }
        };
        match fresh {
            Ok(fresh) => {
                self.set_if(generation, Session::Ready(Box::new(fresh.clone())));
                Ok(fresh)
            }
            Err(_) if expires_at > now => Ok(ready),
            Err(e) => Err(e),
        }
    }

    /// The session's keys, fresh ones when due, unless they have expired.
    async fn live(&self) -> Result<Ready, PluginError> {
        let (generation, session) = self.current();
        let ready = match session {
            Session::Ready(ready) => self.refreshed(generation, *ready).await?,
            Session::Choosing(_) => {
                return Err(PluginError::new(
                    ErrorKind::NotSignedIn,
                    "signed in to IAM Identity Center, but no role is chosen yet: choose an account and role first",
                ));
            }
            Session::SignedOut => return Err(not_signed_in()),
        };
        if let Some(expired) = ready
            .credentials
            .expires_at
            .filter(|at| *at <= self.clock.now())
        {
            let at = expired
                .format(&Rfc3339)
                .unwrap_or_else(|_| expired.to_string());
            return Err(PluginError::new(
                ErrorKind::Expired,
                format!("the AWS credentials expired at {at}: sign in again"),
            ));
        }
        Ok(ready)
    }
}

/// AWS has no requirement kinds: a request that names one is refused.
fn no_requirements(requirements: &[Requirement]) -> Result<(), PluginError> {
    if requirements.is_empty() {
        Ok(())
    } else {
        Err(invalid_params(
            &"AWS sign-in takes no requirements: remove them from the request",
        ))
    }
}

fn not_signed_in() -> PluginError {
    PluginError::new(
        ErrorKind::NotSignedIn,
        "not signed in to AWS: sign in first",
    )
}

/// What a failed role assumption was doing, for its error.
fn assuming(role_arn: &str, home: &Region) -> String {
    format!(
        "assuming role {} in {home}",
        quoted(role_arn, MAX_QUOTED_CHARS)
    )
}

/// `ListRegions` failing. Keys it denies still work.
fn region_list_error(error: &AwsError, home: &Region) -> PluginError {
    if error.kind == AwsErrorKind::Denied {
        return PluginError::new(
            ErrorKind::AccessDenied,
            format!(
                "AWS denied account:ListRegions ({}): a region typed in still works",
                error.detail
            ),
        );
    }
    error::aws(error, &format!("listing the account's regions in {home}"))
}

/// The OIDC token in a web identity's file, without the whitespace around
/// it. The plugin's working directory is not the person's, so a relative
/// path is refused.
async fn read_web_identity_token(web: &WebIdentity) -> Result<Secret, PluginError> {
    let refused = |why: &str| {
        invalid_params(&format!(
            "{} {} {why}",
            web.setting(),
            shown_path(web.token_file())
        ))
    };
    if !web.token_file().is_absolute() {
        return Err(refused("is not an absolute path: give its full path"));
    }
    let bytes = read_bounded(web.token_file(), MAX_WEB_IDENTITY_TOKEN_BYTES, &refused).await?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_not_utf8| refused("is not UTF-8"))?
        .trim();
    if token.is_empty() {
        return Err(refused("is empty"));
    }
    Ok(Secret::new(token))
}

/// The file's bytes, up to `limit`. A missing, unreadable or larger file, or
/// one that is not a regular file, such as a FIFO whose open would wait for
/// a writer, is `refused` with why.
async fn read_bounded(
    path: &Path,
    limit: usize,
    refused: impl Fn(&str) -> PluginError + Send + Sync,
) -> Result<Vec<u8>, PluginError> {
    let unreadable = |error: io::Error| refused(&format!("could not be read: {}", error.kind()));
    let unopened = |error: io::Error| {
        if error.kind() == io::ErrorKind::NotFound {
            refused("does not exist")
        } else {
            unreadable(error)
        }
    };
    if !fs::metadata(path).await.map_err(unopened)?.is_file() {
        return Err(refused(
            "is a directory, FIFO, socket or device, not a regular file",
        ));
    }
    let file = fs::File::open(path).await.map_err(unopened)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .await
        .map_err(unreadable)?;
    if bytes.len() > limit {
        return Err(refused(&format!("is larger than {limit} bytes")));
    }
    Ok(bytes)
}

impl<A: Aws, C: Clock> CredentialPlugin for AwsPlugin<A, C> {
    /// Takes the block's settings and reaches AWS through the network it
    /// names: `caBundleFile`'s roots beside the platform's, and `proxy` for
    /// every call but those to the instance's or container's own credential
    /// endpoint. Lists the shared files' profiles as the `profile` field's
    /// choices. Files that do not parse list none: signing in with a profile
    /// names the line.
    async fn configure(&self, params: ConfigureParams) -> Result<ConfigureResult, PluginError> {
        let default_region =
            settings::default_region(&params.settings).map_err(|error| invalid_params(&error))?;
        let ca_bundle = match &params.ca_bundle_file {
            Some(path) => Some(read_ca_bundle(Path::new(path)).await?),
            None => None,
        };
        let network = Network {
            ca_bundle,
            proxy: params.proxy,
        };
        let aws = (self.connect)(&network).map_err(|error| match error {
            NetworkError::NoCertificate | NetworkError::BadCertificate => unusable_ca_bundle(),
            NetworkError::Proxy => refused_proxy(),
        })?;
        let choices = match read_profiles(profile::file_env(&self.env), self.os).await {
            Ok(profiles) => profile::choices(&profiles),
            Err(_unparsed) => Vec::new(),
        };
        let profiles = choices.iter().map(|choice| choice.value.clone()).collect();
        self.lock().configured = Some(Arc::new(Configured {
            aws,
            default_region,
            profiles,
        }));
        methods::describe(&choices).map_err(|error| {
            PluginError::new(
                ErrorKind::Internal,
                format!("a choices list's name is {error}"),
            )
        })
    }

    /// Tries each source in order and keeps the first credential AWS accepts
    /// that matches the pins. When none does, a source whose credential AWS
    /// refused or the pins ruled out answers with that error, so the block
    /// can say why; with no credential in any source, nothing was found.
    async fn detect(&self, params: DetectParams) -> Result<DetectResult, PluginError> {
        let pins = Pins::parse(&params.pins).map_err(|error| invalid_params(&error))?;
        no_requirements(&params.requirements)?;
        let sources = parse_sources(params.sources).map_err(|error| invalid_params(&error))?;
        let default_region = self.configured()?.default_region.clone();

        let mut first_failure = None;
        for source in &sources {
            let found = match source.read(&self.env, self.clock.now()) {
                Ok(Some(found)) => found,
                Ok(None) => continue,
                Err(unreadable) => {
                    first_failure.get_or_insert_with(|| invalid_params(&unreadable));
                    continue;
                }
            };
            let region = found.region.unwrap_or_else(|| default_region.clone());
            let source = found.origin.source();
            let variables = found.origin.variables();
            let checked = match found.credential {
                Credential::Keys(keys) => {
                    let via = Via::DetectedKeys(found.origin);
                    self.check(keys, region.clone(), &region, via, &pins).await
                }
                Credential::WebIdentity(web) => {
                    self.sign_in_with_web_identity(web, pins.clone(), region, found.origin)
                        .await
                }
            };
            match checked {
                Ok(ready) => {
                    let identity = ready.identity();
                    self.set(Session::Ready(Box::new(ready)));
                    return Ok(DetectResult::found(identity, source));
                }
                Err(error) => {
                    first_failure.get_or_insert_with(|| error.context(&variables));
                }
            }
        }
        first_failure.map_or_else(|| Ok(DetectResult::not_found()), Err)
    }

    async fn sign_in(
        &self,
        params: SignInParams,
        prompts: Prompts,
    ) -> Result<SignInResult, PluginError> {
        let Some(method) = SignInMethod::parse(&params.method) else {
            let known: Vec<&str> = SignInMethod::ALL.iter().map(|m| m.name()).collect();
            return Err(invalid_params(&format!(
                "AWS has no sign-in method {:?}: its methods are {}",
                params.method.chars().take(64).collect::<String>(),
                known.join(", ")
            )));
        };
        let pins = Pins::parse(&params.pins).map_err(|error| invalid_params(&error))?;
        no_requirements(&params.requirements)?;
        let fields =
            Fields::parse(method, &params.fields).map_err(|error| invalid_params(&error))?;
        let (session, identity) = match method {
            SignInMethod::Credentials => ready(self.sign_in_with_keys(fields, &pins).await?),
            SignInMethod::Sso => self.sign_in_with_sso(fields, pins, &prompts).await?,
            SignInMethod::Profile => {
                let sign_in = ProfileSignIn {
                    name: fields.required(PROFILE).to_owned(),
                    default_region: self.run_region(fields)?,
                    pins,
                };
                // The files' reason first: it says what to do instead.
                let (plan, region) = self.profile_plan(&sign_in).await?;
                if !self.configured()?.lists(&sign_in.name) {
                    return Err(invalid_params(&format!(
                        "profile {:?} is not one of the profiles this block lists, which are the files' profiles when it was configured",
                        sign_in.name
                    )));
                }
                ready(self.sign_in_with_profile(sign_in, plan, region).await?)
            }
        };
        self.set(session);
        Ok(SignInResult(identity))
    }

    /// The accounts of an IAM Identity Center login, or the roles in one of
    /// them: `parent`, else the account `select` chose.
    async fn targets(&self, params: TargetsParams) -> Result<TargetsResult, PluginError> {
        let level = params.level.as_str();
        let login = self.sso_login(level)?;
        let configured = self.configured()?;
        let targets = if level == ACCOUNT {
            let accounts = sso::accounts(&configured.aws, &login).await?;
            self.remember(&accounts);
            accounts
                .into_iter()
                .map(|account| Target {
                    id: account.id.to_string(),
                    name: account.name.unwrap_or_else(|| account.id.to_string()),
                })
                .collect()
        } else {
            let account = match params.parent.as_deref() {
                Some(parent) => AccountId::parse(parent).map_err(|error| invalid_params(&error))?,
                None => login.account.clone().ok_or_else(|| {
                    invalid_params(
                        &"the role level lists the roles of one account: pass its id as parent",
                    )
                })?,
            };
            sso::check_choice(&login.pins, &account, None)?;
            sso::roles(&configured.aws, &login, &account)
                .await?
                .into_iter()
                .map(|role| Target {
                    name: DisplayName::new(&role)
                        .map_or_else(|| quoted(&role, MAX_QUOTED_CHARS), |name| name.to_string()),
                    id: role,
                })
                .collect()
        };
        Ok(TargetsResult {
            more: None,
            targets,
        })
    }

    /// An account alone is kept for choosing its role; an account with a
    /// role signs in to it.
    async fn select(&self, params: SelectParams) -> Result<SelectResult, PluginError> {
        let role = params.targets.get(ROLE).and_then(Option::as_ref);
        let mut login = self.sso_login(if role.is_some() { ROLE } else { ACCOUNT })?;
        let account = params
            .targets
            .get(ACCOUNT)
            .and_then(Option::as_ref)
            .ok_or_else(|| {
                invalid_params(&"select needs the account: a role is chosen within one")
            })?;
        let account = AccountId::parse(account).map_err(|error| invalid_params(&error))?;
        let Some(role) = role else {
            sso::check_choice(&login.pins, &account, None)?;
            login.account = Some(account);
            let identity = login.identity();
            self.set(Session::Choosing(Box::new(login)));
            return Ok(SelectResult(identity));
        };
        let (session, identity) = ready(self.sign_in_to_role(login, account, role.clone()).await?);
        self.set(session);
        Ok(SelectResult(identity))
    }

    /// The `region` list: the regions the account of the run's keys has
    /// enabled, asked in the partition's home region.
    async fn choices(&self, params: ChoicesParams) -> Result<ChoicesResult, PluginError> {
        if params.parent.is_some() {
            return Err(invalid_params(&"the region list takes no parent"));
        }
        let ready = self.live().await?;
        let home = ready.region.partition_home();
        let regions = self
            .configured()?
            .aws
            .enabled_regions(&ready.credentials, &home)
            .await
            .map_err(|e| region_list_error(&e, &home))?;
        let mut choices: Vec<Choice> = regions
            .iter()
            .map(|region| Choice {
                value: region.as_str().to_owned(),
                label: region.as_str().to_owned(),
                detail: None,
                unavailable: None,
            })
            .collect();
        choices.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(ChoicesResult { choices })
    }

    async fn env(&self) -> Result<EnvResult, PluginError> {
        let ready = self.live().await?;
        Ok(EnvResult {
            expires_at: ready.credentials.expires_at.map(Into::into),
            values: env_values(&ready)?,
        })
    }

    fn sign_out(&self) -> impl Future<Output = Result<SignOutResult, PluginError>> + Send {
        self.set(Session::SignedOut);
        future::ready(Ok(SignOutResult(Map::new())))
    }
}

/// What a run gets. A credential with no session token still sets the
/// output, empty, as the block always has; the variable is left unset.
/// Keys that expire say when, so that detecting them again, as a resumed
/// session does, keeps their expiry.
fn env_values(ready: &Ready) -> Result<Vec<EnvValue>, PluginError> {
    let both = || vec![EnvValueToItem::Env, EnvValueToItem::Output];
    let output = || vec![EnvValueToItem::Output];
    let credentials = &ready.credentials;
    let principal = &ready.principal;
    let mut values = vec![
        EnvValue::new(AWS_ACCESS_KEY_ID, &credentials.access_key_id, Plain, both()),
        EnvValue::new(
            AWS_SECRET_ACCESS_KEY,
            credentials.secret_access_key.expose(),
            Sensitive,
            both(),
        ),
        credentials.session_token.as_ref().map_or_else(
            || {
                EnvValue::new(
                    AWS_SESSION_TOKEN,
                    "",
                    Sensitive,
                    vec![EnvValueToItem::Output],
                )
            },
            |token| EnvValue::new(AWS_SESSION_TOKEN, token.expose(), Sensitive, both()),
        ),
        EnvValue::new(AWS_REGION, ready.region.as_str(), Plain, both()),
        EnvValue::new(AWS_DEFAULT_REGION, ready.region.as_str(), Plain, both()),
        EnvValue::new(AWS_ACCOUNT_ID, principal.account.as_str(), Plain, both()),
        EnvValue::new(
            AWS_ACCOUNT_NAME,
            principal.account_name.as_deref().unwrap_or_default(),
            Plain,
            output(),
        ),
        EnvValue::new(AWS_PRINCIPAL_ARN, &principal.arn, Plain, output()),
        EnvValue::new(
            AWS_ROLE_NAME,
            principal.role.as_deref().unwrap_or_default(),
            Plain,
            output(),
        ),
        EnvValue::new(AWS_AUTH_TYPE, ready.via.auth_type(), Plain, output()),
    ];
    if let Some(expires_at) = credentials.expires_at {
        let at = expires_at.format(&Rfc3339).map_err(|error| {
            PluginError::new(
                ErrorKind::Internal,
                format!("the AWS credentials' expiry {expires_at} cannot be written in RFC 3339: {error}"),
            )
        })?;
        values.push(EnvValue::new(AWS_CREDENTIAL_EXPIRATION, at, Plain, both()));
    }
    Ok(values)
}

#[cfg(all(test, unix))]
mod tests {
    use std::error::Error;
    use std::time::Duration;

    use runbooks_plugin_protocol::credential::ErrorKind;
    use runbooks_plugin_transport::read_ca_bundle;

    #[tokio::test]
    async fn a_ca_bundle_must_be_or_link_to_a_regular_file() -> Result<(), Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("ca.pem");
        crate::fifo::make(&fifo)?;
        let within = Duration::from_secs(5);
        let read = crate::fifo::answer(&fifo, within, read_ca_bundle(&fifo)).await?;
        assert!(
            matches!(&read, Some(Err(e)) if e.kind() == ErrorKind::InvalidParams && e.message().contains("FIFO")),
            "{read:?}"
        );

        let pem = b"-----BEGIN CERTIFICATE-----\n";
        let file = dir.path().join("bundle");
        std::fs::write(&file, pem)?;
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&file, &link)?;
        assert_eq!(read_ca_bundle(&link).await?, pem);
        Ok(())
    }
}

//! An in-memory Azure CLI. Like `az`, it keeps a login in the config
//! directory it is given: a directory holding `azureProfile.json` is signed
//! in, and `login` writes one.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::error::Error;
use std::fs;
use std::future::{self, Future};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use runbooks_credential_azure::az::{
    Account, Accounts, Az, AzDir, DeviceCode, Interactive, Listing, Location, Refusal,
    Subscription, Tenant, TenantList, Token, TokenError,
};
use runbooks_credential_azure::claims::{Principal, PrincipalKind};
use runbooks_credential_azure::cloud::Cloud;
use runbooks_credential_azure::ids::{ObjectId, SubscriptionId, TenantId, TenantRef};
use runbooks_credential_azure::service_principal::{Credential, ServicePrincipal};
use runbooks_credential_azure::{Connect, Network};
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::{DisplayName, PluginError};
use time::{Duration, OffsetDateTime};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

use crate::support::{TestResult, WAIT, now};

pub(crate) const CONTOSO: &str = "11111111-1111-4111-8111-111111111111";
pub(crate) const FABRIKAM: &str = "22222222-2222-4222-8222-222222222222";
pub(crate) const PROD: &str = "aaaaaaaa-0000-4000-8000-000000000001";
pub(crate) const DEV: &str = "aaaaaaaa-0000-4000-8000-000000000002";
pub(crate) const SHARED: &str = "aaaaaaaa-0000-4000-8000-000000000003";
pub(crate) const DEVICE_URL: &str = "https://microsoft.com/devicelogin";
pub(crate) const DEVICE_CODE: &str = "FAKECODE1";
pub(crate) const CLIENT: &str = "33333333-3333-4333-8333-333333333333";

pub(crate) fn tenant_id(id: &str) -> Result<TenantId, Box<dyn Error>> {
    Ok(TenantId::parse(id).ok_or_else(|| format!("{id} is not a GUID"))?)
}

pub(crate) fn subscription_id(id: &str) -> Result<SubscriptionId, Box<dyn Error>> {
    Ok(SubscriptionId::parse(id).ok_or_else(|| format!("{id} is not a GUID"))?)
}

fn subscription(id: &str, name: &str, tenant: &str) -> Result<Subscription, Box<dyn Error>> {
    Ok(Subscription {
        id: subscription_id(id)?,
        name: name.to_owned(),
        tenant_id: tenant_id(tenant)?,
    })
}

fn principal(
    name: &str,
    object_id: &str,
    kind: PrincipalKind,
    tenant: &str,
) -> Result<Principal, Box<dyn Error>> {
    Ok(Principal {
        name: name.to_owned(),
        object_id: ObjectId::parse(object_id)
            .ok_or_else(|| format!("{object_id} is not a GUID"))?,
        kind,
        tenant_id: tenant_id(tenant)?,
    })
}

/// What the fake was asked to do that changes something outside the plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    SetCloud {
        config: PathBuf,
        cloud: Cloud,
    },
    Login {
        config: PathBuf,
        how: Interactive,
        tenant: Option<String>,
    },
    SetSubscription {
        config: PathBuf,
        subscription: String,
    },
    /// `az account list --refresh`, which rewrites the login's list.
    RefreshAccounts {
        config: PathBuf,
    },
    LoginServicePrincipal {
        config: PathBuf,
        client_id: String,
        tenant: String,
        credential: Credential,
    },
}

/// What a failed login leaves.
pub(crate) enum Left {
    /// This subscription as az's default.
    Default(String),
    /// No profile, so az's accounts can't be listed.
    NoProfile,
}

/// How an `az account set` ends once the default has moved.
pub(crate) enum AfterMove {
    Fails(PluginError),
    /// It succeeds once the test sends, and hangs while the test keeps the
    /// sender.
    Waits(oneshot::Receiver<()>),
}

pub(crate) struct World {
    /// The tenant a login lands in.
    pub home: TenantId,
    /// Who the login is in each tenant it can get a token for.
    pub principals: HashMap<TenantId, Principal>,
    /// The tenants that refuse a token, and why.
    pub refusals: HashMap<TenantId, Refusal>,
    /// The tenants whose token request never answers.
    pub hung: BTreeSet<TenantId>,
    pub tokens_running: usize,
    /// The most token requests that were running at once.
    pub most_tokens_running: usize,
    pub domains: HashMap<String, TenantId>,
    pub accounts: Accounts,
    pub listed: Vec<Tenant>,
    /// Roles the login holds, by ARM scope.
    pub roles: HashMap<String, BTreeSet<String>>,
    pub login_error: Option<PluginError>,
    /// A login signs in, then never exits.
    pub login_hangs: bool,
    /// What a failed login leaves, as an `az` killed mid-write might.
    pub failed_login_leaves: Option<Left>,
    /// The one account a service principal's login finds, which makes it az's
    /// default. With `None`, the default stays.
    pub login_finds: Option<String>,
    /// Taken by the first interactive login that signs in, which then ends
    /// once the test sends.
    pub after_interactive_login: Option<oneshot::Receiver<()>>,
    /// Taken by the first service principal's login that signs in, which
    /// then ends once the test sends.
    pub after_service_principal_login: Option<oneshot::Receiver<()>>,
    /// Why `az account set` fails before the default moves, if it does.
    pub set_error: Option<PluginError>,
    /// Taken by the first `az account set` that moves the default.
    pub after_move: Option<AfterMove>,
    /// Why Azure's tenant list fails, if it does.
    pub listing_error: Option<PluginError>,
    /// How many tenants a read of Azure's tenant list gets before it stops
    /// early, if it does.
    pub listing_stops_after: Option<usize>,
    /// The cloud each read of Azure's tenant list was in.
    pub listed_in: Vec<Option<Cloud>>,
    /// Why `az account list` fails, if it does.
    pub list_error: Option<PluginError>,
    /// Why `az account list --refresh` fails, if it does.
    pub refresh_error: Option<PluginError>,
    pub calls: Vec<Call>,
    /// The account a bare `az` uses, as a login or `az account set` leaves it.
    pub default: Option<String>,
    /// When each token the login gives expires.
    pub expires_at: Option<OffsetDateTime>,
    /// Each subscription's physical regions. Any other has none.
    pub locations: HashMap<SubscriptionId, Vec<Location>>,
    /// Each location list takes the first as it starts, and ends once the
    /// test sends. With none left, a list ends at once.
    pub location_gates: VecDeque<oneshot::Receiver<()>>,
    /// The login's folder was deleted before a stopped [`Running`] ended.
    pub deleted_early: bool,
}

impl World {
    /// Ana, a member of Contoso with one subscription, Prod.
    pub(crate) fn one_subscription() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            home: tenant_id(CONTOSO)?,
            principals: HashMap::from([(
                tenant_id(CONTOSO)?,
                principal(
                    "ana@contoso.com",
                    "00000000-0000-4000-8000-0000000000a1",
                    PrincipalKind::User,
                    CONTOSO,
                )?,
            )]),
            refusals: HashMap::new(),
            hung: BTreeSet::new(),
            tokens_running: 0,
            most_tokens_running: 0,
            domains: HashMap::from([("contoso.onmicrosoft.com".to_owned(), tenant_id(CONTOSO)?)]),
            accounts: Accounts {
                subscriptions: vec![subscription(PROD, "Prod", CONTOSO)?],
                defaults: BTreeMap::from([(tenant_id(CONTOSO)?, subscription_id(PROD)?)]),
                in_use: None,
                named: Vec::new(),
            },
            listed: vec![Tenant {
                id: tenant_id(CONTOSO)?,
                display_name: DisplayName::new("Contoso"),
                domain: None,
            }],
            roles: HashMap::new(),
            login_error: None,
            login_hangs: false,
            failed_login_leaves: None,
            login_finds: None,
            after_interactive_login: None,
            after_service_principal_login: None,
            set_error: None,
            after_move: None,
            listing_error: None,
            listing_stops_after: None,
            listed_in: Vec::new(),
            list_error: None,
            refresh_error: None,
            calls: Vec::new(),
            default: None,
            expires_at: Some(now().saturating_add(Duration::HOUR)),
            locations: HashMap::new(),
            location_gates: VecDeque::new(),
            deleted_early: false,
        })
    }

    /// Ana in Contoso with Prod and Dev, and a guest in Fabrikam with Shared.
    pub(crate) fn two_tenants() -> Result<Self, Box<dyn Error>> {
        let mut world = Self::one_subscription()?;
        world.principals.insert(
            tenant_id(FABRIKAM)?,
            principal(
                "ana@contoso.com",
                "00000000-0000-4000-8000-0000000000b2",
                PrincipalKind::Guest,
                FABRIKAM,
            )?,
        );
        world.accounts.subscriptions.extend([
            subscription(DEV, "Dev", CONTOSO)?,
            subscription(SHARED, "Shared", FABRIKAM)?,
        ]);
        world
            .accounts
            .defaults
            .insert(tenant_id(FABRIKAM)?, subscription_id(SHARED)?);
        world.listed.push(Tenant {
            id: tenant_id(FABRIKAM)?,
            display_name: DisplayName::new("Fabrikam"),
            domain: None,
        });
        Ok(world)
    }

    /// An app in Contoso with Prod and Dev.
    pub(crate) fn service_principal() -> Result<Self, Box<dyn Error>> {
        let mut world = Self::one_subscription()?;
        world.principals.insert(
            tenant_id(CONTOSO)?,
            principal(
                CLIENT,
                "00000000-0000-4000-8000-0000000000c3",
                PrincipalKind::ServicePrincipal,
                CONTOSO,
            )?,
        );
        world
            .accounts
            .subscriptions
            .push(subscription(DEV, "Dev", CONTOSO)?);
        Ok(world)
    }

    pub(crate) fn grant(&mut self, scope: &str, role: &str) {
        self.roles
            .entry(scope.to_owned())
            .or_default()
            .insert(role.to_lowercase());
    }

    fn tenant_of(&self, account: &str) -> Option<&TenantId> {
        self.accounts
            .subscriptions
            .iter()
            .find(|sub| sub.id.as_str() == account)
            .map(|sub| &sub.tenant_id)
            .or_else(|| {
                self.accounts
                    .defaults
                    .iter()
                    .find(|(_, held)| held.as_str() == account)
                    .map(|(tenant, _)| tenant)
            })
            // A tenant-level account's id is its tenant's.
            .or_else(|| {
                self.accounts
                    .defaults
                    .keys()
                    .find(|tenant| tenant.as_str() == account)
            })
    }
}

#[derive(Clone)]
pub(crate) struct FakeAz(Arc<Mutex<World>>);

impl FakeAz {
    pub(crate) fn new(world: World) -> Self {
        Self(Arc::new(Mutex::new(world)))
    }

    /// The world, for a test to read or change between calls.
    pub(crate) fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `reached` holds of the world.
    pub(crate) async fn wait_until(
        &self,
        reached: impl Fn(&World) -> bool + Send + Sync,
    ) -> TestResult {
        let polled = async {
            while !reached(&self.world()) {
                sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        Ok(timeout(WAIT, polled).await?)
    }

    /// Waits until `account` is az's default.
    pub(crate) async fn wait_for_default(&self, account: &str) -> TestResult {
        self.wait_until(|world| world.default.as_deref() == Some(account))
            .await
    }

    /// Records the login, sends the device code, and signs `dir` in unless
    /// the world says the login fails. A login to a tenant clears its refusal
    /// and makes its default account az's, adding a tenant-level account
    /// where it has none.
    fn log_in(
        &self,
        dir: &AzDir,
        how: Interactive,
        tenant: Option<&TenantRef>,
        device_code: oneshot::Sender<DeviceCode>,
    ) -> Result<(), PluginError> {
        let error = {
            let mut world = self.world();
            world.calls.push(Call::Login {
                config: dir.config.clone(),
                how,
                tenant: tenant.map(|t| t.as_str().to_owned()),
            });
            let error = world.login_error.clone();
            match error
                .as_ref()
                .and_then(|_| world.failed_login_leaves.take())
            {
                Some(Left::Default(default)) => world.default = Some(default),
                Some(Left::NoProfile) => fs::remove_file(dir.config.join("azureProfile.json"))
                    .map_err(|e| PluginError::new(ErrorKind::Internal, e.to_string()))?,
                None => {}
            }
            error
        };
        if how == Interactive::DeviceCode {
            let _unread = device_code.send(DeviceCode {
                url: DEVICE_URL.to_owned(),
                code: DEVICE_CODE.to_owned(),
            });
        }
        if let Some(error) = error {
            return Err(error);
        }
        let tenant = match tenant {
            Some(TenantRef::Id(id)) => Some(id.clone()),
            Some(TenantRef::Domain(domain)) => self.world().domains.get(domain).cloned(),
            None => None,
        };
        if let Some(tenant) = &tenant {
            let tenant_level = subscription_id(tenant.as_str())
                .map_err(|e| PluginError::new(ErrorKind::Internal, e.to_string()))?;
            let mut world = self.world();
            world.refusals.remove(tenant);
            let account = world
                .accounts
                .defaults
                .entry(tenant.clone())
                .or_insert(tenant_level)
                .to_string();
            world.default = Some(account);
        }
        write_login(&dir.config)
    }

    /// Records the login. Unless the world says it fails, signs `dir` in and
    /// makes the account the login finds az's default.
    fn log_in_service_principal(
        &self,
        dir: &AzDir,
        principal: &ServicePrincipal,
    ) -> Result<(), PluginError> {
        let error = {
            let mut world = self.world();
            world.calls.push(Call::LoginServicePrincipal {
                config: dir.config.clone(),
                client_id: principal.client_id.to_string(),
                tenant: principal.tenant.as_str().to_owned(),
                credential: principal.credential.clone(),
            });
            let error = world.login_error.clone();
            if error.is_none()
                && let Some(found) = world.login_finds.clone()
            {
                world.default = Some(found);
            }
            error
        };
        if let Some(error) = error {
            return Err(error);
        }
        write_login(&dir.config)
    }

    /// The login's token in `tenant`, or in its home tenant.
    fn token_in(&self, tenant: Option<&TenantRef>) -> Result<Token, TokenError> {
        let world = self.world();
        let id = match tenant {
            None => Some(world.home.clone()),
            Some(TenantRef::Id(id)) => Some(id.clone()),
            Some(TenantRef::Domain(domain)) => world.domains.get(domain).cloned(),
        };
        if let Some(refusal) = id.as_ref().and_then(|id| world.refusals.get(id)) {
            return Err(TokenError {
                refusal: Some(*refusal),
                error: Box::new(PluginError::new(
                    ErrorKind::AccessDenied,
                    format!("az could not get a token for that tenant: {refusal:?}"),
                )),
            });
        }
        let token = id
            .and_then(|id| world.principals.get(&id).cloned())
            .map(|principal| Token {
                principal,
                expires_at: world.expires_at,
            });
        drop(world);
        token.ok_or_else(|| {
            TokenError::from(PluginError::new(
                ErrorKind::AccessDenied,
                "az could not get a token for that tenant",
            ))
        })
    }
}

impl Connect for FakeAz {
    type Az = Self;

    fn connect(
        &self,
        _network: &Network,
    ) -> impl Future<Output = Result<Self, PluginError>> + Send {
        future::ready(Ok(self.clone()))
    }
}

/// Writes the login in `config`, a folder `az` makes anew if it is gone.
fn write_login(config: &Path) -> Result<(), PluginError> {
    fs::create_dir_all(config)
        .and_then(|()| fs::write(config.join("azureProfile.json"), "{}"))
        .map_err(|e| PluginError::new(ErrorKind::Internal, e.to_string()))
}

fn signed_in(dir: &AzDir) -> Result<(), PluginError> {
    if dir.config.join("azureProfile.json").is_file() {
        Ok(())
    } else {
        Err(PluginError::new(
            ErrorKind::NotSignedIn,
            "az account get-access-token failed: Please run 'az login' to setup account.",
        ))
    }
}

/// Waits until the test sends to `gate`, if there is one.
async fn opened(gate: Option<oneshot::Receiver<()>>) -> Result<(), PluginError> {
    match gate {
        None => Ok(()),
        Some(sent) => sent
            .await
            .map_err(|e| PluginError::new(ErrorKind::Internal, e.to_string())),
    }
}

/// The `az` of a location list or a hung token request. Dropped before it
/// has ended, it holds its thread up, as ending a real `az` does, which uses
/// `config` until it is gone. The time is real, and enough for a delete on
/// another thread to show.
struct Running<'a> {
    az: &'a FakeAz,
    config: &'a Path,
    ended: bool,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        for _ in 0..5 {
            thread::sleep(std::time::Duration::from_millis(1));
            if !self.config.is_dir() {
                self.az.world().deleted_early = true;
                return;
            }
        }
    }
}

impl Az for FakeAz {
    fn installed(&self) -> Result<(), PluginError> {
        Ok(())
    }

    fn set_cloud(
        &self,
        dir: &AzDir,
        cloud: Cloud,
    ) -> impl Future<Output = Result<(), PluginError>> + Send {
        self.world().calls.push(Call::SetCloud {
            config: dir.config.clone(),
            cloud,
        });
        future::ready(Ok(()))
    }

    /// The cloud last set in `dir`, or az's default.
    fn cloud(
        &self,
        dir: &AzDir,
    ) -> impl Future<Output = Result<Option<Cloud>, PluginError>> + Send {
        let set = self.world().calls.iter().rev().find_map(|call| {
            if let Call::SetCloud { config, cloud } = call
                && *config == dir.config
            {
                Some(*cloud)
            } else {
                None
            }
        });
        future::ready(Ok(Some(set.unwrap_or(Cloud::Public))))
    }

    fn login(
        &self,
        dir: &AzDir,
        how: Interactive,
        tenant: Option<&TenantRef>,
        device_code: oneshot::Sender<DeviceCode>,
    ) -> impl Future<Output = Result<(), PluginError>> + Send {
        let logged_in = self.log_in(dir, how, tenant, device_code);
        let hangs = self.world().login_hangs;
        async move {
            if hangs {
                future::pending::<()>().await;
            }
            logged_in?;
            let gate = self.world().after_interactive_login.take();
            opened(gate).await?;
            write_login(&dir.config)
        }
    }

    async fn login_service_principal(
        &self,
        dir: &AzDir,
        principal: &ServicePrincipal,
    ) -> Result<(), PluginError> {
        self.log_in_service_principal(dir, principal)?;
        let gate = self.world().after_service_principal_login.take();
        opened(gate).await?;
        write_login(&dir.config)
    }

    async fn token(&self, dir: &AzDir, tenant: Option<&TenantRef>) -> Result<Token, TokenError> {
        {
            let mut world = self.world();
            world.tokens_running += 1;
            world.most_tokens_running = world.most_tokens_running.max(world.tokens_running);
        }
        tokio::task::yield_now().await;
        let hung = matches!(tenant, Some(TenantRef::Id(id)) if self.world().hung.contains(id));
        if hung {
            let _running = Running {
                az: self,
                config: &dir.config,
                ended: false,
            };
            future::pending::<()>().await;
        }
        self.world().tokens_running -= 1;
        signed_in(dir)
            .map_err(TokenError::from)
            .and_then(|()| self.token_in(tenant))
    }

    fn accounts(
        &self,
        dir: &AzDir,
        listing: Listing,
    ) -> impl Future<Output = Result<Accounts, PluginError>> + Send {
        if listing == Listing::Refreshed {
            let mut world = self.world();
            world.calls.push(Call::RefreshAccounts {
                config: dir.config.clone(),
            });
            if let Some(error) = world.refresh_error.clone() {
                return future::ready(Err(error));
            }
        }
        let list_error = self.world().list_error.clone();
        if let Some(error) = list_error {
            return future::ready(Err(error));
        }
        future::ready(signed_in(dir).map(|()| {
            let world = self.world();
            let in_use = world.default.as_deref().and_then(|account| {
                Some(Account {
                    id: SubscriptionId::parse(account)?,
                    tenant_id: world.tenant_of(account)?.clone(),
                })
            });
            Accounts {
                in_use,
                ..world.accounts.clone()
            }
        }))
    }

    fn tenants(
        &self,
        dir: &AzDir,
        cloud: Option<Cloud>,
    ) -> impl Future<Output = Result<TenantList, PluginError>> + Send {
        future::ready(signed_in(dir).and_then(|()| {
            let mut world = self.world();
            world.listed_in.push(cloud);
            if let Some(error) = world.listing_error.clone() {
                return Err(error);
            }
            let listed = world.listed.clone();
            Ok(match world.listing_stops_after {
                Some(count) => TenantList::Partial {
                    tenants: listed.into_iter().take(count).collect(),
                    why: "a later page failed".to_owned(),
                },
                None => TenantList::Complete(listed),
            })
        }))
    }

    async fn set_subscription(
        &self,
        dir: &AzDir,
        subscription: &SubscriptionId,
    ) -> Result<(), PluginError> {
        signed_in(dir)?;
        let after_move = {
            let mut world = self.world();
            world.calls.push(Call::SetSubscription {
                config: dir.config.clone(),
                subscription: subscription.to_string(),
            });
            if let Some(error) = world.set_error.clone() {
                return Err(error);
            }
            world.default = Some(subscription.to_string());
            world.after_move.take()
        };
        match after_move {
            None => Ok(()),
            Some(AfterMove::Fails(error)) => Err(error),
            Some(AfterMove::Waits(sent)) => {
                opened(Some(sent)).await?;
                write_login(&dir.config)
            }
        }
    }

    fn role_names(
        &self,
        dir: &AzDir,
        scope: &str,
        principal: &ObjectId,
        account: Option<&SubscriptionId>,
    ) -> impl Future<Output = Result<BTreeSet<String>, PluginError>> + Send {
        future::ready(signed_in(dir).and_then(|()| {
            let world = self.world();
            // Azure refuses a token from another tenant than the subscription's.
            // At a scope outside a subscription it answers for the token's
            // tenant, where another tenant's principal holds no role.
            let through = account
                .map(SubscriptionId::as_str)
                .or(world.default.as_deref())
                .and_then(|held| world.tenant_of(held));
            let subscription = scope
                .strip_prefix("/subscriptions/")
                .and_then(|rest| rest.split('/').next());
            if subscription.is_some_and(|sub| world.tenant_of(sub) != through) {
                return Err(PluginError::new(
                    ErrorKind::AccessDenied,
                    "the access token is from the wrong issuer",
                ));
            }
            let roles = through
                .and_then(|tenant| world.principals.get(tenant))
                .filter(|held| held.object_id == *principal)
                .and_then(|_| world.roles.get(scope))
                .cloned()
                .unwrap_or_default();
            drop(world);
            Ok(roles)
        }))
    }

    async fn locations(
        &self,
        dir: &AzDir,
        subscription: &SubscriptionId,
    ) -> Result<Vec<Location>, PluginError> {
        let gate = self.world().location_gates.pop_front();
        let mut running = Running {
            az: self,
            config: &dir.config,
            ended: false,
        };
        opened(gate).await?;
        running.ended = true;
        signed_in(dir)?;
        let locations = self.world().locations.get(subscription).cloned();
        Ok(locations.unwrap_or_default())
    }
}

//! One block's sign-in: who, through which method, what it can see, and
//! what is chosen. Building its identity and its env is pure.

use std::collections::{BTreeMap, HashMap};

use runbooks_plugin_protocol::credential::{
    EnvValue, EnvValueKind, EnvValueToItem, Identity, IdentityKind, IdentityWarningsItem,
};
use runbooks_plugin_transport::PluginError;
use time::{Duration, OffsetDateTime};

use crate::az::{AzDir, Subscription, Tenant};
use crate::choose::{Pins, subscription_target, tenant_target};
use crate::claims::{Principal, PrincipalKind};
use crate::cloud::Cloud;
use crate::describe::{SUBSCRIPTION_LEVEL, TENANT_LEVEL};
use crate::ids::{SubscriptionId, TenantId};
use crate::roles::RoleRequirement;
use crate::service_principal::{Credential, FederatedToken, ServicePrincipal};

/// How close to expiry `env`, as envResult's description says, and `choices`
/// renew a credential.
const RENEW_WITHIN: Duration = Duration::minutes(5);

/// A sign-in method: one tab in the auth view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignInMethod {
    /// `az login` in a browser, or the person's own `az` login, detected.
    Cli,
    DeviceCode,
    ServicePrincipal,
}

impl SignInMethod {
    pub(crate) const ALL: [Self; 3] = [Self::Cli, Self::DeviceCode, Self::ServicePrincipal];

    /// Its name in the protocol, and the value of `AZURE_AUTH_TYPE`.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::DeviceCode => "device_code",
            Self::ServicePrincipal => "service_principal",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.name() == name)
    }
}

pub(crate) struct Session {
    pub method: SignInMethod,
    pub dir: AzDir,
    /// The cloud `az` signed in to, if a block can name it.
    pub cloud: Option<Cloud>,
    /// Who signed in, in the tenant `az` signed in to.
    pub home: Principal,
    /// Why `home`'s kind is uncertain, if it is.
    pub home_warning: Option<String>,
    pub tenants: Tenants,
    pub subscriptions: Vec<Subscription>,
    /// Each tenant's account for a bare `az`'s default, as listed at the
    /// sign-in or the last `signInTo` that succeeded.
    pub defaults: BTreeMap<TenantId, SubscriptionId>,
    pub pins: Pins,
    pub roles: Vec<RoleRequirement>,
    pub stage: Stage,
    /// A service principal's credential, for the tools that read it from
    /// the environment rather than from `az`. A certificate is the block's
    /// own copy.
    pub service_principal: Option<ServicePrincipal>,
    /// When `az`'s access token expires, if `az` says.
    pub token_expires_at: Option<OffsetDateTime>,
}

#[derive(Clone)]
pub(crate) struct Tenants {
    pub list: Vec<Tenant>,
    /// Whether `list` came from a tenant list that stopped early.
    pub cut: bool,
}

pub(crate) enum Stage {
    /// The person chooses. `tenant` is set when the pins fixed it.
    Choosing {
        tenant: Option<TenantId>,
    },
    Ready(Box<Chosen>),
}

/// A choice that has been checked: the principal holds the required roles.
pub(crate) struct Chosen {
    pub tenant: Tenant,
    pub subscription: Option<Subscription>,
    /// Who the sign-in is in the chosen tenant: a guest has an object id there.
    pub principal: Principal,
    pub account: ChosenAccount,
    pub az_default: AzDefault,
}

/// The account a bare `az` uses with a choice.
pub(crate) enum ChosenAccount {
    /// The choice's own, which makes the choice az's default.
    Own(SubscriptionId),
    /// The default az had when the choice was made, if any, since the login
    /// held no account for it.
    Kept(Option<SubscriptionId>),
}

impl ChosenAccount {
    /// Its id, or `None` if az had no default to keep.
    pub(crate) const fn id(&self) -> Option<&SubscriptionId> {
        match self {
            Self::Own(account) | Self::Kept(Some(account)) => Some(account),
            Self::Kept(None) => None,
        }
    }
}

/// Whether the plugin may have moved az's default from [`Chosen::account`].
/// An unfinished renewal doesn't count, since the next one sets it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AzDefault {
    Chosen,
    /// An `az` call in the sign-in's directory may have made another account
    /// az's default.
    Moved,
}

impl Session {
    /// Marks a choice held as [`AzDefault::Moved`], so `env` puts az's
    /// default back. Called before an `az` that can move the default, since
    /// that `az` can still fail or be cut off once it has. A renewal needs no
    /// mark: it sets the default itself, and stays due until it has.
    pub(crate) fn mark_default_moved(&mut self) {
        if let Stage::Ready(chosen) = &mut self.stage {
            chosen.az_default = AzDefault::Moved;
        }
    }

    /// Gives a choice held without an account of its own the one `defaults`
    /// has for its tenant, if any. `env` then makes it az's default.
    pub(crate) fn adopt_account(&mut self) {
        if let Stage::Ready(chosen) = &mut self.stage
            && let ChosenAccount::Kept(_) = chosen.account
            && let Some(account) = self.defaults.get(&chosen.tenant.id)
        {
            chosen.account = ChosenAccount::Own(account.clone());
            chosen.az_default = AzDefault::Moved;
        }
    }

    pub(crate) fn identity(&self) -> Identity {
        let mut targets = HashMap::new();
        let (principal, warning) = match &self.stage {
            Stage::Ready(chosen) => {
                targets.insert(TENANT_LEVEL.to_owned(), Some(tenant_target(&chosen.tenant)));
                targets.insert(
                    SUBSCRIPTION_LEVEL.to_owned(),
                    chosen.subscription.as_ref().map(subscription_target),
                );
                (&chosen.principal, None)
            }
            Stage::Choosing { tenant } => {
                if let Some(tenant) = tenant.as_ref().and_then(|id| self.tenant(id)) {
                    targets.insert(TENANT_LEVEL.to_owned(), Some(tenant_target(tenant)));
                }
                (&self.home, self.home_warning.as_ref())
            }
        };
        Identity {
            expires_at: self.expires_at().map(Into::into),
            kind: match principal.kind {
                PrincipalKind::User => IdentityKind::User,
                PrincipalKind::Guest => IdentityKind::Guest,
                PrincipalKind::ServicePrincipal => IdentityKind::ServicePrincipal,
            },
            method: self.method.name().to_owned(),
            principal: principal.name.clone(),
            targets,
            warnings: warning
                .map(|message| IdentityWarningsItem {
                    message: message.clone(),
                })
                .into_iter()
                .collect(),
        }
    }

    pub(crate) fn tenant(&self, id: &TenantId) -> Option<&Tenant> {
        self.tenants.list.iter().find(|tenant| &tenant.id == id)
    }

    pub(crate) fn tenant_name(&self, id: &TenantId) -> Option<String> {
        self.tenant(id)
            .and_then(Tenant::name)
            .map(ToString::to_string)
    }

    /// The account that makes a choice a bare `az`'s default: the chosen
    /// subscription, else the tenant's default account, else none in the
    /// signed-in tenant.
    ///
    /// # Errors
    ///
    /// `interactionRequired` for another tenant that `defaults` has no account
    /// for.
    pub(crate) fn default_account<'a>(
        &'a self,
        tenant: &TenantId,
        subscription: Option<&'a SubscriptionId>,
    ) -> Result<Option<&'a SubscriptionId>, PluginError> {
        match (subscription, self.defaults.get(tenant)) {
            (Some(account), _) | (None, Some(account)) => Ok(Some(account)),
            (None, None) if *tenant == self.home.tenant_id => Ok(None),
            (None, None) => {
                let name = self.tenant_name(tenant);
                let shown = name.clone().unwrap_or_else(|| format!("tenant {tenant}"));
                Err(PluginError::interaction_required(
                    TENANT_LEVEL,
                    tenant.as_str(),
                    name,
                    format!("Sign in to {shown} to use it: this sign-in holds no account there."),
                ))
            }
        }
    }

    /// When a federated sign-in lapses: with its access token, since the
    /// plugin reads no expiry from the federated token itself. `az` renews
    /// every other sign-in itself.
    pub(crate) fn expires_at(&self) -> Option<OffsetDateTime> {
        self.service_principal
            .as_ref()
            .filter(|principal| matches!(principal.credential, Credential::FederatedToken(_)))
            .and(self.token_expires_at)
    }

    /// The service principal that `env` and `choices` sign in again before
    /// they answer at `now`: one whose federated token is in a file or
    /// requested, once its access token is within [`RENEW_WITHIN`] of expiry,
    /// or every time if `az` didn't say when.
    pub(crate) fn renewal(&self, now: OffsetDateTime) -> Option<&ServicePrincipal> {
        self.service_principal.as_ref().filter(|principal| {
            matches!(
                principal.credential,
                Credential::FederatedToken(FederatedToken::File(_) | FederatedToken::Request(_))
            ) && self
                .token_expires_at
                .is_none_or(|at| at - now <= RENEW_WITHIN)
        })
    }

    /// Whether `env`, at `now`, puts az's default back or renews the sign-in
    /// before it answers. Without a choice it does neither.
    pub(crate) fn env_writes(&self, now: OffsetDateTime) -> bool {
        matches!(&self.stage, Stage::Ready(chosen)
            if chosen.az_default == AzDefault::Moved || self.renewal(now).is_some())
    }

    /// What a run gets once `chosen` is ready. `azurerm`, `azuread` and
    /// `azapi` use the sign-in in `AZURE_CONFIG_DIR` through `ARM_USE_CLI`.
    pub(crate) fn env(&self, chosen: &Chosen) -> Vec<EnvValue> {
        let mut values = Values::default();
        values.file("AZURE_CONFIG_DIR", path(&self.dir.config));
        values.both(
            "AZURE_EXTENSION_DIR",
            path(
                &self
                    .dir
                    .extensions
                    .clone()
                    .unwrap_or_else(|| self.dir.config.join("cliextensions")),
            ),
        );
        values.both("AZURE_TENANT_ID", chosen.tenant.id.to_string());
        if let Some(cloud) = self.cloud {
            values.both("ARM_ENVIRONMENT", cloud.name().to_owned());
        }
        if let Some(subscription) = &chosen.subscription {
            values.both("AZURE_SUBSCRIPTION_ID", subscription.id.to_string());
            values.both("ARM_SUBSCRIPTION_ID", subscription.id.to_string());
            values.output("AZURE_SUBSCRIPTION_NAME", subscription.name.clone());
        }
        if let Some(principal) = &self.service_principal {
            values.both("ARM_CLIENT_ID", principal.client_id.to_string());
            values.both("AZURE_CLIENT_ID", principal.client_id.to_string());
        }
        match self.service_principal.as_ref().map(|sp| &sp.credential) {
            Some(Credential::Secret(secret)) => {
                values.secret("ARM_CLIENT_SECRET", secret.expose());
                values.secret("AZURE_CLIENT_SECRET", secret.expose());
                values.both("ARM_TENANT_ID", chosen.tenant.id.to_string());
            }
            through_az @ (Some(Credential::Certificate(_) | Credential::FederatedToken(_))
            | None) => {
                // No ARM_TENANT_ID: the azurerm backend passes it to `az
                // account get-access-token` as --tenant beside --subscription,
                // which the Azure CLI refuses. The sign-in in AZURE_CONFIG_DIR
                // already has the tenant. azurerm reads only PKCS#12
                // certificates, so a PEM one goes through az too, as does a
                // federated token, which az keeps.
                values.both("ARM_USE_CLI", "true".to_owned());
                if let Some(Credential::Certificate(copy)) = through_az {
                    values.file("AZURE_CLIENT_CERTIFICATE_PATH", path(copy));
                }
                // The person's own file, not one under stateDir. A resumed
                // session signs in from it again.
                if let Some(Credential::FederatedToken(FederatedToken::File(file))) = through_az {
                    values.both("AZURE_FEDERATED_TOKEN_FILE", path(file));
                }
            }
        }
        values.both("AZURE_AUTH_TYPE", self.method.name().to_owned());
        values.both("AZURE_PRINCIPAL_NAME", chosen.principal.name.clone());
        values.both(
            "AZURE_PRINCIPAL_OBJECT_ID",
            chosen.principal.object_id.to_string(),
        );
        values.both(
            "AZURE_PRINCIPAL_TYPE",
            chosen.principal.kind.as_str().to_owned(),
        );
        if let Some(name) = chosen.tenant.name() {
            values.output("AZURE_TENANT_NAME", name.to_string());
        }
        values.0
    }
}

/// A path as a variable's value. The state directory's path came in as a
/// JSON string, so the paths under it are UTF-8; one that is not is dropped.
fn path(path: &std::path::Path) -> Option<String> {
    path.to_str().map(str::to_owned)
}

#[derive(Default)]
struct Values(Vec<EnvValue>);

impl Values {
    fn push(
        &mut self,
        name: &str,
        value: Option<String>,
        kind: EnvValueKind,
        to: Vec<EnvValueToItem>,
    ) {
        if let Some(value) = value {
            self.0.push(EnvValue::new(name, value, kind, to));
        }
    }

    fn both(&mut self, name: &str, value: impl Into<Option<String>>) {
        let to = vec![EnvValueToItem::Env, EnvValueToItem::Output];
        self.push(name, value.into(), EnvValueKind::Plain, to);
    }

    fn file(&mut self, name: &str, path: Option<String>) {
        let to = vec![EnvValueToItem::Env, EnvValueToItem::Output];
        self.push(name, path, EnvValueKind::File, to);
    }

    /// A sensitive output: a template that shows it shows `<redacted>`.
    fn secret(&mut self, name: &str, value: &str) {
        let to = vec![EnvValueToItem::Env, EnvValueToItem::Output];
        self.push(name, Some(value.to_owned()), EnvValueKind::Sensitive, to);
    }

    fn output(&mut self, name: &str, value: String) {
        self.push(
            name,
            Some(value),
            EnvValueKind::Plain,
            vec![EnvValueToItem::Output],
        );
    }
}

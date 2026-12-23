//! What the plugin offers, as `configure` answers it.

use runbooks_plugin_protocol::credential::{
    ConfigureResult, ConfigureResultCloud, ErrorKind, Field, Level, LevelChosen, Method,
    MethodUnavailable, RequirementKind,
};
use runbooks_plugin_protocol::{MaxChars, PROTOCOL_VERSION};
use runbooks_plugin_transport::PluginError;

use crate::az::Az;
use crate::session::SignInMethod;

pub(crate) const TENANT_LEVEL: &str = "tenant";
pub(crate) const SUBSCRIPTION_LEVEL: &str = "subscription";

/// The choice list of the chosen subscription's regions.
pub(crate) const LOCATION_LIST: &str = "location";

/// The one detection source the plugin names itself: the person's own `az` login.
pub(crate) const CLI_SOURCE: &str = "cli";

/// The tenant field: optional for an interactive sign-in, required for a
/// service principal.
pub(crate) const TENANT_FIELD: &str = "tenantId";

/// A service principal's fields. It takes a secret, a certificate or a
/// federated token.
pub(crate) const CLIENT_ID_FIELD: &str = "clientId";
pub(crate) const CLIENT_SECRET_FIELD: &str = "clientSecret";
pub(crate) const CERTIFICATE_FIELD: &str = "clientCertificatePath";
pub(crate) const FEDERATED_TOKEN_FIELD: &str = "federatedToken";

/// Every env and output name the plugin may set, and each `ARM_*` and
/// `AZURE_*` variable it reads to find a credential.
pub(crate) const NAMES: [&str; 26] = [
    "AZURE_CONFIG_DIR",
    "AZURE_EXTENSION_DIR",
    "AZURE_TENANT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "ARM_TENANT_ID",
    "ARM_SUBSCRIPTION_ID",
    "ARM_USE_CLI",
    "ARM_ENVIRONMENT",
    "ARM_CLIENT_ID",
    "ARM_CLIENT_SECRET",
    "ARM_CLIENT_CERTIFICATE_PATH",
    "ARM_USE_OIDC",
    "ARM_OIDC_TOKEN",
    "ARM_OIDC_TOKEN_FILE_PATH",
    "ARM_OIDC_REQUEST_URL",
    "ARM_OIDC_REQUEST_TOKEN",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_CERTIFICATE_PATH",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_AUTH_TYPE",
    "AZURE_PRINCIPAL_NAME",
    "AZURE_PRINCIPAL_OBJECT_ID",
    "AZURE_PRINCIPAL_TYPE",
    "AZURE_TENANT_NAME",
    "AZURE_SUBSCRIPTION_NAME",
];

fn field(name: &str, label: &str, required: bool, secret: bool) -> Field {
    Field {
        choices: Vec::new(),
        label: label.to_owned(),
        name: name.to_owned(),
        required,
        secret,
    }
}

pub(crate) fn method(method: SignInMethod, unavailable: Option<&MethodUnavailable>) -> Method {
    let (label, fields, one_of) = match method {
        SignInMethod::Cli => (
            "Azure CLI",
            vec![field(TENANT_FIELD, "Tenant ID", false, false)],
            Vec::new(),
        ),
        SignInMethod::DeviceCode => (
            "Device Code",
            vec![field(TENANT_FIELD, "Tenant ID", false, false)],
            Vec::new(),
        ),
        SignInMethod::ServicePrincipal => (
            "Service Principal",
            vec![
                field(CLIENT_ID_FIELD, "Client ID", true, false),
                field(TENANT_FIELD, "Tenant ID", true, false),
                field(CLIENT_SECRET_FIELD, "Client Secret", false, true),
                field(
                    CERTIFICATE_FIELD,
                    "Certificate (PEM file path)",
                    false,
                    false,
                ),
                field(FEDERATED_TOKEN_FIELD, "Federated Token", false, true),
            ],
            vec![vec![
                CLIENT_SECRET_FIELD.to_owned(),
                CERTIFICATE_FIELD.to_owned(),
                FEDERATED_TOKEN_FIELD.to_owned(),
            ]],
        ),
    };
    Method {
        fields,
        label: label.to_owned(),
        name: method.name().to_owned(),
        one_of,
        unavailable: unavailable.cloned(),
    }
}

fn level(name: &str, label: &str) -> Level {
    Level {
        chosen: LevelChosen::AfterSignIn,
        label: label.to_owned(),
        name: name.to_owned(),
        optional: None,
        reach: None,
        typed: None,
    }
}

/// Every method signs in through `az`, so without it none is available.
///
/// # Errors
///
/// `internal` if [`LOCATION_LIST`] is too long a list name.
pub(crate) fn configure_result(az: &impl Az) -> Result<ConfigureResult, PluginError> {
    let unavailable = az.installed().err().map(|missing| MethodUnavailable {
        kind: missing.kind(),
        message: missing.message().to_owned(),
    });
    let location = MaxChars::try_from(LOCATION_LIST.to_owned()).map_err(|too_long| {
        PluginError::new(
            ErrorKind::Internal,
            format!("list {LOCATION_LIST}: {too_long}"),
        )
    })?;
    Ok(ConfigureResult {
        choice_lists: vec![location],
        cloud: Some(ConfigureResultCloud::Azure),
        driver_version: env!("CARGO_PKG_VERSION").to_owned(),
        levels: vec![
            Level {
                reach: Some(true),
                ..level(TENANT_LEVEL, "Tenant")
            },
            // A tenant-level sign-in has no subscription.
            Level {
                optional: Some(true),
                ..level(SUBSCRIPTION_LEVEL, "Subscription")
            },
        ],
        methods: SignInMethod::ALL
            .into_iter()
            .map(|sign_in| method(sign_in, unavailable.as_ref()))
            .collect(),
        names: NAMES.iter().map(|name| (*name).to_owned()).collect(),
        protocol_version: PROTOCOL_VERSION.to_owned(),
        requirements: vec![RequirementKind::Roles],
        sources: vec![CLI_SOURCE.to_owned()],
    })
}

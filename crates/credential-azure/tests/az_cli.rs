//! The real adapter, [`AzCli`], on every OS CI runs, with no Azure CLI
//! installed: a missing `az`, and a script in its place.

#[path = "common/id_token_proxy.rs"]
mod id_token_proxy;
#[path = "common/scripted_az.rs"]
mod scripted_az;
#[path = "common/warm_up.rs"]
mod warm_up;

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use std::{fs, io};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use runbooks_credential_azure::az::{
    Az, AzCli, AzDir, DeviceCode, Interactive, Listing, MAX_FEDERATED_TOKEN_BYTES, Refusal,
    TenantList,
};
use runbooks_credential_azure::cloud::Cloud;
use runbooks_credential_azure::id_token::{IdTokens, TokenRequest};
use runbooks_credential_azure::ids::{ClientId, ObjectId, SubscriptionId, TenantId, TenantRef};
use runbooks_credential_azure::process_tree::Killer;
use runbooks_credential_azure::service_principal::{
    Credential, FederatedToken, Secret, ServicePrincipal,
};
use runbooks_credential_azure::{Connect, InstalledAz, Network};
use runbooks_plugin_protocol::PROTOCOL_VERSION;
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls_native_certs::CertificateResult;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::timeout;

use id_token_proxy::{HOST, IdTokenProxy};
use scripted_az::{DEVICE_LINE, ScriptedAz, token};

type TestResult = Result<(), Box<dyn Error>>;

/// How long a test waits for one call. Each runs a script in a moment, so
/// a call that never ends fails its test rather than hanging the run.
const WAIT: Duration = Duration::from_secs(10);

/// `call`, or an error once [`WAIT`] has passed. Calls are boxed: each
/// holds a whole `az` run.
async fn bounded<T>(call: impl Future<Output = T>) -> Result<T, Box<dyn Error>> {
    Ok(timeout(WAIT, call).await?)
}

const CONTOSO: &str = "11111111-1111-4111-8111-111111111111";
/// The `expires_on` of the scripted `az account get-access-token`.
const EXPIRES_ON: i64 = 1_800_000_000;
const PROD: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const OBJECT_ID: &str = "00000000-0000-4000-8000-0000000000a1";
const CLIENT: &str = "33333333-3333-4333-8333-333333333333";
/// Letters and digits only, so the Windows script can echo it.
const SECRET: &str = "Sp7SecretValue9";

fn service_principal(credential: Credential) -> Result<ServicePrincipal, Box<dyn Error>> {
    Ok(ServicePrincipal {
        client_id: ClientId::parse(CLIENT).ok_or("client id")?,
        tenant: TenantRef::parse(CONTOSO).ok_or("tenant")?,
        credential,
    })
}

fn ids() -> Result<(TenantId, SubscriptionId, ObjectId), Box<dyn Error>> {
    Ok((
        TenantId::parse(CONTOSO).ok_or("tenant")?,
        SubscriptionId::parse(PROD).ok_or("subscription")?,
        ObjectId::parse(OBJECT_ID).ok_or("object id")?,
    ))
}

fn az_dir(config: &Path, extensions: Option<&Path>) -> AzDir {
    AzDir {
        config: config.to_owned(),
        extensions: extensions.map(Path::to_owned),
    }
}

#[tokio::test]
async fn without_az_every_call_is_tool_missing() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = az_dir(temp.path(), None);
    let (tenant, subscription, object_id) = ids()?;
    let missing = temp.path().join("not-there").join("az");
    for az in [
        AzCli::new(
            None,
            Vec::new(),
            Killer::ChildOnly,
            IdTokens::new(None, None),
            None,
        ),
        AzCli::new(
            Some(missing),
            Vec::new(),
            Killer::ChildOnly,
            IdTokens::new(None, None),
            None,
        ),
    ] {
        let (sender, _receiver) = oneshot::channel();
        let tenant = TenantRef::Id(tenant.clone());
        let principal = service_principal(Credential::Secret(Secret::new(SECRET.to_owned())))?;
        let kinds = [
            az.login(&dir, Interactive::Browser, None, sender)
                .await
                .err(),
            az.login_service_principal(&dir, &principal).await.err(),
            az.token(&dir, Some(&tenant))
                .await
                .err()
                .map(PluginError::from),
            az.accounts(&dir, Listing::Saved).await.err(),
            az.tenants(&dir, None).await.err(),
            az.set_subscription(&dir, &subscription).await.err(),
            az.role_names(&dir, "/", &object_id, None).await.err(),
            az.locations(&dir, &subscription).await.err(),
        ];
        for error in kinds {
            let error = error.ok_or("a call without az succeeded")?;
            assert_eq!(error.kind(), ErrorKind::ToolMissing, "{error}");
            assert!(
                error
                    .message()
                    .starts_with("The Azure CLI (az) isn't installed")
                    && error
                        .message()
                        .contains("https://learn.microsoft.com/cli/azure/install-azure-cli"),
                "{error}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn each_call_runs_az_quietly_in_the_sign_ins_config_dir() -> TestResult {
    let scripted = ScriptedAz::new()?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled"}]).to_string(),
    )?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token(), "expires_on": EXPIRES_ON}).to_string(),
    )?;
    scripted.respond(
        "rest.out",
        &json!({"value": [{"tenantId": CONTOSO, "displayName": "Contoso"}]}).to_string(),
    )?;
    scripted.respond(
        "role-assignment.out",
        &json!([{"roleDefinitionName": "Owner"}, {"roleDefinitionName": "Reader"}]).to_string(),
    )?;
    let (config, extensions) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let dir = az_dir(config.path(), Some(extensions.path()));
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let (tenant, subscription, object_id) = ids()?;

    let accounts = bounded(Box::pin(az.accounts(&dir, Listing::Saved))).await??;
    assert_eq!(accounts.subscriptions.len(), 1);
    let refreshed = bounded(Box::pin(az.accounts(&dir, Listing::Refreshed))).await??;
    assert_eq!(refreshed, accounts);
    let token = bounded(Box::pin(
        az.token(&dir, Some(&TenantRef::Id(tenant.clone()))),
    ))
    .await?
    .map_err(PluginError::from)?;
    assert_eq!(token.principal.name, "ana@contoso.com");
    assert_eq!(token.principal.tenant_id, tenant);
    assert_eq!(
        token.expires_at.map(OffsetDateTime::unix_timestamp),
        Some(EXPIRES_ON - 5 * 60),
        "az serves a token until 5 minutes before its expires_on"
    );
    let TenantList::Complete(tenants) = bounded(Box::pin(az.tenants(&dir, None))).await?? else {
        return Err("the tenant list stopped early".into());
    };
    assert_eq!(
        tenants
            .first()
            .and_then(|t| t.name())
            .map(ToString::to_string)
            .as_deref(),
        Some("Contoso")
    );
    bounded(Box::pin(az.set_subscription(&dir, &subscription))).await??;
    let roles = bounded(Box::pin(az.role_names(
        &dir,
        &format!("/subscriptions/{PROD}"),
        &object_id,
        Some(&subscription),
    )))
    .await??;
    assert_eq!(roles.into_iter().collect::<Vec<_>>(), ["owner", "reader"]);

    let calls = scripted.calls()?;
    assert_eq!(calls.len(), 6, "{calls:?}");
    let config_dir = config.path().to_str().ok_or("not UTF-8")?;
    let extension_dir = extensions.path().to_str().ok_or("not UTF-8")?;
    for call in &calls {
        assert_eq!(call.config_dir, config_dir, "{call:?}");
        assert_eq!(call.extension_dir, extension_dir, "{call:?}");
        assert_eq!(call.only_show_errors, "true", "{call:?}");
        assert!(call.args.contains("--only-show-errors"), "{call:?}");
    }
    let args: Vec<&str> = calls.iter().map(|call| call.args.as_str()).collect();
    assert_eq!(
        args.get(..2),
        Some(
            &[
                "account list --all -o json --only-show-errors",
                "account list --all --refresh -o json --only-show-errors"
            ][..]
        )
    );
    assert!(
        args.iter()
            .any(|a| a.contains(&format!("get-access-token --tenant {CONTOSO}"))),
        "{args:?}"
    );
    assert!(
        args.iter()
            .any(|a| a.contains(&format!("account set --subscription {PROD}"))),
        "{args:?}"
    );
    assert!(
        args.iter().any(|a| a.contains(&format!(
            "--assignee-object-id {OBJECT_ID} --scope /subscriptions/{PROD} --include-inherited --include-groups --fill-principal-name false --subscription {PROD}"
        ))),
        "{args:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_login_names_its_tenants_and_its_subscriptions_cleaned() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let dev = "aaaaaaaa-0000-4000-8000-000000000002";
    scripted.respond(
        "account-list.out",
        &json!([
            {"id": PROD, "name": "\u{1b}[31mProd\n", "tenantId": CONTOSO, "state": "Enabled",
             "tenantDisplayName": "Contoso", "tenantDefaultDomain": "contoso.com"},
            {"id": dev, "name": "\u{1b}", "tenantId": CONTOSO, "state": "Enabled",
             "tenantDisplayName": "Contoso", "tenantDefaultDomain": "contoso.com"},
        ])
        .to_string(),
    )?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let accounts = bounded(Box::pin(
        az.accounts(&az_dir(config.path(), None), Listing::Saved),
    ))
    .await??;
    let subscriptions: Vec<&str> = accounts
        .subscriptions
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(subscriptions, ["[31mProd", dev]);
    let tenants: Vec<_> = accounts
        .named
        .iter()
        .map(|t| {
            (
                t.id.to_string(),
                t.display_name.as_ref().map(ToString::to_string),
                t.domain.as_ref().map(ToString::to_string),
            )
        })
        .collect();
    assert_eq!(
        tenants,
        [(
            CONTOSO.to_owned(),
            Some("Contoso".to_owned()),
            Some("contoso.com".to_owned())
        )]
    );
    Ok(())
}

#[tokio::test]
async fn a_tenant_name_is_cleaned_cut_and_else_its_default_domain() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let hostile = format!("\u{1b}[31mFab\u{85}rikam\t{}", "x".repeat(300));
    scripted.respond(
        "rest.out",
        &json!({"value": [
            {"tenantId": CONTOSO, "displayName": hostile},
            {"tenantId": "44444444-4444-4444-8444-444444444444", "displayName": "\u{1b}\n",
             "defaultDomain": "woodgrove.onmicrosoft.com"},
        ]})
        .to_string(),
    )?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let listed = bounded(Box::pin(az.tenants(&az_dir(config.path(), None), None))).await??;
    let TenantList::Complete(tenants) = listed else {
        return Err("the tenant list stopped early".into());
    };
    let names: Vec<_> = tenants
        .iter()
        .map(|t| t.name().map(ToString::to_string))
        .collect();
    assert_eq!(
        names,
        [
            Some(format!("[31mFabrikam{}…", "x".repeat(243))),
            Some("woodgrove.onmicrosoft.com".to_owned()),
        ]
    );
    Ok(())
}

/// az reads each later page of Azure's tenant list at its link on the
/// cloud's Resource Manager. Here a page links to itself, which ends the
/// list.
#[tokio::test]
async fn az_reads_the_tenant_lists_next_page_at_its_link() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let next = "https://management.azure.com/tenants/page2?api-version=2022-12-01";
    scripted.respond(
        "rest.out",
        &json!({"value": [{"tenantId": CONTOSO}], "nextLink": next}).to_string(),
    )?;
    let config = tempfile::tempdir()?;
    let dir = az_dir(config.path(), None);
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let public = bounded(Box::pin(az.tenants(&dir, Some(Cloud::Public)))).await??;
    assert!(
        matches!(&public, TenantList::Partial { tenants, why }
            if tenants.len() == 2 && why == "a next page links back to one already read"),
        "{public:?}"
    );
    // In US Government, a link to Azure's global cloud isn't followed.
    let government = bounded(Box::pin(az.tenants(&dir, Some(Cloud::UsGovernment)))).await??;
    assert!(
        matches!(&government, TenantList::Partial { tenants, why }
            if tenants.len() == 1 && why == "a next page is not on https://management.usgovcloudapi.net"),
        "{government:?}"
    );
    let urls: Vec<String> = scripted
        .calls()?
        .into_iter()
        .map(|call| call.args)
        .collect();
    let rest = |url: &str| format!("rest --method get --url {url} -o json --only-show-errors");
    assert_eq!(
        urls,
        [
            rest("/tenants?api-version=2022-12-01"),
            rest(next),
            rest("/tenants?api-version=2022-12-01")
        ]
    );
    Ok(())
}

/// "Subscriptions - List Locations" with extended locations, as
/// <https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list-locations?view=rest-resources-2022-12-01>
/// answers it, then in its schema a logical region, a location of a type
/// and region type it does not document, and physical regions missing
/// metadata, with no fit name or display name, and with no fit regional
/// display name.
fn documented_locations() -> Value {
    json!({"value": [
        {
            "name": "eastus",
            "type": "Region",
            "availabilityZoneMappings": [{"logicalZone": "1", "physicalZone": "eastus-az1"}, {"logicalZone": "2", "physicalZone": "eastus-az3"}, {"logicalZone": "3", "physicalZone": "eastus-az2"}],
            "displayName": "East US",
            "id": "/subscriptions/a1ffc958-d2c7-493e-9f1e-125a0477f536/locations/eastus",
            "metadata": {
                "geography": "United States",
                "geographyGroup": "US",
                "latitude": "37.3719",
                "longitude": "-79.8164",
                "pairedRegion": [{"name": "westus", "id": "/subscriptions/a1ffc958-d2c7-493e-9f1e-125a0477f536/locations/westus"}],
                "physicalLocation": "Virginia",
                "regionCategory": "Recommended",
                "regionType": "Physical"
            },
            "regionalDisplayName": "(US) East US"
        },
        {
            "name": "eastus2",
            "type": "Region",
            "availabilityZoneMappings": [{"logicalZone": "1", "physicalZone": "eastus2-az1"}, {"logicalZone": "2", "physicalZone": "eastus2-az3"}, {"logicalZone": "3", "physicalZone": "eastus2-az2"}],
            "displayName": "East US 2",
            "id": "/subscriptions/a1ffc958-d2c7-493e-9f1e-125a0477f536/locations/eastus2",
            "metadata": {
                "geography": "United States",
                "geographyGroup": "US",
                "latitude": "36.6681",
                "longitude": "-78.3889",
                "pairedRegion": [{"name": "centralus", "id": "/subscriptions/a1ffc958-d2c7-493e-9f1e-125a0477f536/locations/centralus"}],
                "physicalLocation": "Virginia",
                "regionCategory": "Recommended",
                "regionType": "Physical"
            },
            "regionalDisplayName": "(US) East US 2"
        },
        {
            "name": "ezecustomerlabboston1",
            "type": "EdgeZone",
            "displayName": "EZE Customer Lab Boston 1",
            "id": "/subscriptions/a1ffc958-d2c7-493e-9f1e-125a0477f536/locations/eastus/edgeZones/ezecustomerlabboston1",
            "metadata": {
                "geography": "United States",
                "geographyGroup": "US",
                "latitude": "42.301218",
                "longitude": "-71.219038",
                "regionCategory": "Extended",
                "regionType": "Physical"
            },
            "regionalDisplayName": "(US) EZE Customer Lab Boston 1"
        },
        {
            "name": "ezecustomerlabhouston1",
            "type": "EdgeZone",
            "displayName": "EZE Customer Lab Houston 1",
            "id": "/subscriptions/a1ffc958-d2c7-493e-9f1e-125a0477f536/locations/southcentralus/edgeZones/ezecustomerlabhouston1",
            "metadata": {
                "geography": "United States",
                "geographyGroup": "US",
                "latitude": "29.9411",
                "longitude": "-95.41452",
                "regionCategory": "Extended",
                "regionType": "Physical"
            },
            "regionalDisplayName": "(US) EZE Customer Lab Houston 1"
        },
        {
            "name": "asia",
            "type": "Region",
            "displayName": "Asia",
            "metadata": {"regionCategory": "Other", "regionType": "Logical"},
            "regionalDisplayName": "Asia"
        },
        {"name": "orbit1", "type": "Orbit", "displayName": "Orbit 1", "metadata": {"regionType": "Orbital"}},
        {"name": "nometadata", "type": "Region", "displayName": "No Metadata"},
        {"name": "north\u{1b}europe", "type": "Region", "displayName": "Escape", "metadata": {"regionType": "Physical"}},
        {"name": "EastUS", "type": "Region", "displayName": "Upper Case", "metadata": {"regionType": "Physical"}},
        {"name": "bell", "type": "Region", "displayName": "\u{7}", "metadata": {"regionType": "Physical"}},
        {
            "name": "westeurope",
            "type": "Region",
            "displayName": "West Europe",
            "metadata": {"regionType": "Physical"},
            "regionalDisplayName": "\u{1b}\n"
        }
    ]})
}

/// az reads the subscription's location list, named in its URL, and keeps
/// each physical region with a fit name and display name.
#[tokio::test]
async fn az_lists_a_subscriptions_physical_regions() -> TestResult {
    let scripted = ScriptedAz::new()?;
    scripted.respond("rest.out", &documented_locations().to_string())?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let (_, subscription, _) = ids()?;
    let locations = bounded(Box::pin(
        az.locations(&az_dir(config.path(), None), &subscription),
    ))
    .await??;
    let shown = |text: &str| Some(text.to_owned());
    let listed: Vec<_> = locations
        .iter()
        .map(|location| {
            (
                location.name.to_string(),
                location.display_name.to_string(),
                location
                    .regional_display_name
                    .as_ref()
                    .map(ToString::to_string),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (
                "eastus".to_owned(),
                "East US".to_owned(),
                shown("(US) East US")
            ),
            (
                "eastus2".to_owned(),
                "East US 2".to_owned(),
                shown("(US) East US 2")
            ),
            ("westeurope".to_owned(), "West Europe".to_owned(), None),
        ]
    );
    let args: Vec<String> = scripted
        .calls()?
        .into_iter()
        .map(|call| call.args)
        .collect();
    assert_eq!(
        args,
        [format!(
            "rest --method get --url /subscriptions/{PROD}/locations?api-version=2022-12-01 -o json --only-show-errors"
        )]
    );
    Ok(())
}

/// A location list Azure forbids, as az 2.93.0 prints the 403, is
/// accessDenied. One without `value` is not the JSON az documents.
#[tokio::test]
async fn a_location_list_az_does_not_give_is_an_error_of_its_kind() -> TestResult {
    let forbidden = format!(
        "ERROR: Forbidden({{\"error\":{{\"code\":\"AuthorizationFailed\",\"message\":\"The client '{OBJECT_ID}' with object id '{OBJECT_ID}' does not have authorization to perform action 'Microsoft.Resources/subscriptions/locations/read' over scope '/subscriptions/{PROD}' or the scope is invalid. If access was recently granted, please refresh your credentials.\"}}}})\n"
    );
    for (responses, kind) in [
        (vec![("rest.out", "{}")], ErrorKind::Internal),
        (
            vec![("rest.err", forbidden.as_str()), ("rest.fail", "")],
            ErrorKind::AccessDenied,
        ),
    ] {
        let scripted = ScriptedAz::new()?;
        for (file, contents) in responses {
            scripted.respond(file, contents)?;
        }
        let config = tempfile::tempdir()?;
        let az = AzCli::new(
            Some(scripted.program()),
            scripted.env(),
            scripted_az::killer(),
            IdTokens::new(None, None),
            None,
        );
        let (_, subscription, _) = ids()?;
        let error = bounded(Box::pin(
            az.locations(&az_dir(config.path(), None), &subscription),
        ))
        .await?
        .err()
        .ok_or("listed")?;
        assert_eq!(error.kind(), kind, "{error}");
    }
    Ok(())
}

/// JSON is UTF-8: a location list that is not is internal, and its bytes
/// are never quoted.
#[tokio::test]
async fn a_location_list_that_is_not_utf8_is_internal() -> TestResult {
    let scripted = ScriptedAz::new()?;
    fs::write(
        scripted.program().with_file_name("rest.out"),
        b"{\"value\": [{\"name\": \"eastus\", \"type\": \"Region\", \"displayName\": \"East\xff US\", \"metadata\": {\"regionType\": \"Physical\"}}]}",
    )?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let (_, subscription, _) = ids()?;
    let error = bounded(Box::pin(
        az.locations(&az_dir(config.path(), None), &subscription),
    ))
    .await?
    .err()
    .ok_or("listed")?;
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert!(!error.message().contains("East"), "{error}");
    Ok(())
}

#[tokio::test]
async fn a_device_code_is_sent_as_soon_as_az_prints_it() -> TestResult {
    let scripted = ScriptedAz::new()?;
    scripted.respond("login.err", &format!("WARNING: starting\n{DEVICE_LINE}\n"))?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let (sender, receiver) = oneshot::channel();
    let tenant = TenantRef::parse("contoso.onmicrosoft.com").ok_or("tenant")?;
    bounded(Box::pin(az.login(
        &az_dir(config.path(), None),
        Interactive::DeviceCode,
        Some(&tenant),
        sender,
    )))
    .await??;
    assert_eq!(
        bounded(receiver).await??,
        DeviceCode {
            url: "https://microsoft.com/devicelogin".to_owned(),
            code: "SCRIPTED1".to_owned()
        }
    );
    let calls = scripted.calls()?;
    let call = calls.first().ok_or("no call")?;
    assert!(
        call.args.starts_with("login --allow-no-subscriptions"),
        "{call:?}"
    );
    assert!(
        call.args
            .contains("--use-device-code --tenant contoso.onmicrosoft.com"),
        "{call:?}"
    );
    assert_eq!(
        call.extension_dir, "",
        "a fresh sign-in keeps az's own extension dir"
    );
    Ok(())
}

#[tokio::test]
async fn a_failure_is_answered_with_its_error_line_and_kind() -> TestResult {
    let scripted = ScriptedAz::new()?;
    scripted.respond("login.fail", "")?;
    scripted.respond(
        "login.err",
        "WARNING: Retrieving tenants.\nERROR: AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication.\n",
    )?;
    scripted.respond("account-list.fail", "")?;
    scripted.respond(
        "account-list.err",
        "ERROR: Please run 'az login' to setup account.\n",
    )?;
    let config = tempfile::tempdir()?;
    let dir = az_dir(config.path(), None);
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );

    let (sender, _receiver) = oneshot::channel();
    let login = bounded(Box::pin(az.login(&dir, Interactive::Browser, None, sender)))
        .await?
        .err()
        .ok_or("login succeeded")?;
    assert_eq!(login.kind(), ErrorKind::AccessDenied);
    assert!(
        login
            .message()
            .starts_with("az login failed: \"AADSTS50076"),
        "{login}"
    );

    let accounts = bounded(Box::pin(az.accounts(&dir, Listing::Saved)))
        .await?
        .err()
        .ok_or("account list succeeded")?;
    assert_eq!(accounts.kind(), ErrorKind::NotSignedIn);
    assert!(
        accounts.message().contains("Please run 'az login'"),
        "{accounts}"
    );
    Ok(())
}

#[tokio::test]
async fn output_that_is_not_what_az_documents_is_never_quoted() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    for answer in [
        "{\"accessToken\": 7, \"x\": \"SECRET-SIGNATURE\"".to_owned(),
        json!({"accessToken": token(), "expires_on": i64::MAX}).to_string(),
    ] {
        scripted.respond("account-get-access-token.out", &answer)?;
        let error = bounded(Box::pin(az.token(&az_dir(config.path(), None), None)))
            .await?
            .err()
            .ok_or_else(|| format!("{answer} was accepted"))?;
        assert_eq!(error.error.kind(), ErrorKind::Internal);
        assert!(!format!("{error:?}").contains("SECRET"), "{error:?}");
    }
    Ok(())
}

/// A token for a named tenant that az can't get without a new sign-in says
/// to sign in with that tenant, and keeps az's own reason and kind. Without
/// a tenant, az's error is passed on as it is. Both say why Azure refused.
#[tokio::test]
async fn a_token_az_cant_get_for_a_tenant_says_to_sign_in_with_it() -> TestResult {
    let scripted = ScriptedAz::new()?;
    scripted.respond("account-get-access-token.fail", "")?;
    scripted.respond(
        "account-get-access-token.err",
        "ERROR: AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication.\n",
    )?;
    let config = tempfile::tempdir()?;
    let dir = az_dir(config.path(), None);
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let (tenant, _, _) = ids()?;

    let error = bounded(Box::pin(az.token(&dir, Some(&TenantRef::Id(tenant)))))
        .await?
        .err()
        .ok_or("a token was got")?;
    assert_eq!(error.refusal, Some(Refusal::NeedsMfa));
    assert_eq!(error.error.kind(), ErrorKind::AccessDenied);
    assert!(
        error.error.message().starts_with(&format!(
            "az could not get a token for tenant {CONTOSO} without signing in again (az account get-access-token failed: \"AADSTS50076"
        )),
        "{}",
        error.error
    );

    let error = bounded(Box::pin(az.token(&dir, None)))
        .await?
        .err()
        .ok_or("a token was got")?;
    assert_eq!(error.refusal, Some(Refusal::NeedsMfa));
    assert_eq!(error.error.kind(), ErrorKind::AccessDenied);
    assert!(
        error
            .error
            .message()
            .starts_with("az account get-access-token failed: \"AADSTS50076"),
        "{}",
        error.error
    );
    Ok(())
}

#[tokio::test]
async fn a_secret_or_federated_token_goes_on_stdin_and_never_into_a_message() -> TestResult {
    for (credential, flag) in [
        (
            Credential::Secret(Secret::new(SECRET.to_owned())),
            "--password=@-",
        ),
        (
            Credential::FederatedToken(FederatedToken::Given(Secret::new(SECRET.to_owned()))),
            "--federated-token=@-",
        ),
    ] {
        let scripted = ScriptedAz::new()?;
        let config = tempfile::tempdir()?;
        let dir = az_dir(config.path(), None);
        let az = AzCli::new(
            Some(scripted.program()),
            scripted.env(),
            scripted_az::killer(),
            IdTokens::new(None, None),
            None,
        );
        let principal = service_principal(credential)?;

        az.login_service_principal(&dir, &principal).await?;
        assert_eq!(scripted.stdin()?, SECRET);
        let calls = scripted.calls()?;
        let call = calls.first().ok_or("no call")?;
        assert!(
            call.args.starts_with(&format!(
                "login --service-principal --username {CLIENT} --tenant {CONTOSO} --allow-no-subscriptions"
            )),
            "{call:?}"
        );
        assert!(call.args.contains(flag), "{call:?}");
        assert_eq!(call.args.matches("=@-").count(), 1, "{call:?}");
        assert!(!call.args.contains(SECRET), "{call:?}");

        // An az that repeats what it read: the message must not.
        scripted.respond("login.fail", "")?;
        scripted.respond(
            "login.err",
            &format!("ERROR: AADSTS7000215: Invalid client secret provided: {SECRET}\n"),
        )?;
        let error = az
            .login_service_principal(&dir, &principal)
            .await
            .err()
            .ok_or("a refused credential signed in")?;
        assert_eq!(error.kind(), ErrorKind::AccessDenied);
        assert!(error.message().contains("AADSTS7000215"), "{error}");
        assert!(!format!("{error:?}").contains(SECRET), "{error:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_federated_token_file_is_read_onto_stdin_up_to_its_cap() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let config = tempfile::tempdir()?;
    let dir = az_dir(config.path(), None);
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let login = |path: &Path| {
        service_principal(Credential::FederatedToken(FederatedToken::File(
            path.to_owned(),
        )))
    };
    let file = config.path().join("token");
    let max = usize::try_from(MAX_FEDERATED_TOKEN_BYTES)?;

    fs::write(&file, format!(" {SECRET}\n"))?;
    az.login_service_principal(&dir, &login(&file)?).await?;
    assert_eq!(scripted.stdin()?, SECRET);
    fs::write(&file, "e".repeat(max))?;
    az.login_service_principal(&dir, &login(&file)?).await?;

    let missing = config.path().join("missing");
    for (contents, path, why) in [
        (
            Some("e".repeat(max + 1).into_bytes()),
            &file,
            "holds more than 65536 bytes",
        ),
        (Some(b" \n".to_vec()), &file, "is empty"),
        (Some(vec![0xff, 0xfe]), &file, "is not UTF-8 text"),
        (None, &missing, "could not be read"),
    ] {
        if let Some(contents) = contents {
            fs::write(path, contents)?;
        }
        let error = az
            .login_service_principal(&dir, &login(path)?)
            .await
            .err()
            .ok_or("an unusable token file signed in")?;
        assert_eq!(error.kind(), ErrorKind::InvalidParams, "{error}");
        assert!(
            error.message().contains(&path.display().to_string()) && error.message().contains(why),
            "{error}"
        );
    }
    assert_eq!(scripted.calls()?.len(), 2, "az runs only with a token");
    Ok(())
}

/// The bearer token of a test's ID token request.
const BEARER: &str = "test-request-bearer";

/// A sign-in whose federated token is requested from [`HOST`].
fn requested() -> Result<ServicePrincipal, Box<dyn Error>> {
    let url = format!("https://{HOST}/idtoken?api-version=2.0");
    let request = TokenRequest::new(&url, Secret::new(BEARER.to_owned())).ok_or("request")?;
    service_principal(Credential::FederatedToken(FederatedToken::Request(request)))
}

/// The largest ID token answer read.
const ANSWER_LIMIT: usize = 64 * 1024;

/// The largest CA bundle read.
const CA_BUNDLE_LIMIT: usize = 1024 * 1024;

/// `text`, padded with newlines to `len` bytes.
fn padded(text: &str, len: usize) -> String {
    format!("{text}{}", "\n".repeat(len.saturating_sub(text.len())))
}

/// A copy of `ca` padded to `len` bytes.
fn padded_ca(ca: &Path, len: usize) -> Result<PathBuf, Box<dyn Error>> {
    let padded_ca = ca.with_extension(format!("{len}.pem"));
    fs::write(&padded_ca, padded(&fs::read_to_string(ca)?, len))?;
    Ok(padded_ca)
}

/// The ID token goes on stdin. It's requested over https through `proxy`,
/// trusting `caBundleFile`'s CA, with azurerm's audience and the request's
/// bearer token. An answer of [`ANSWER_LIMIT`] and a CA bundle of
/// [`CA_BUNDLE_LIMIT`] are read.
#[tokio::test]
async fn a_requested_federated_token_comes_through_the_proxy_onto_stdin() -> TestResult {
    let certs = tempfile::tempdir()?;
    let proxy = IdTokenProxy::start(certs.path())?;
    let answer = json!({"count": 1, "value": SECRET}).to_string();
    proxy.answer("200 OK", padded(&answer, ANSWER_LIMIT));
    let scripted = ScriptedAz::new()?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(
            Some(padded_ca(&proxy.ca, CA_BUNDLE_LIMIT)?),
            Some(proxy.url.clone()),
        ),
        None,
    );

    let dir = az_dir(config.path(), None);
    bounded(Box::pin(az.login_service_principal(&dir, &requested()?))).await??;
    assert_eq!(scripted.stdin()?, SECRET);
    let seen = proxy.seen();
    let [seen] = seen.as_slice() else {
        return Err(format!("{seen:?}").into());
    };
    assert_eq!(seen.connect, format!("CONNECT {HOST}:443 HTTP/1.1"));
    assert_eq!(
        seen.request,
        "GET /idtoken?api-version=2.0&audience=api%3A%2F%2FAzureADTokenExchange HTTP/1.1"
    );
    assert_eq!(
        seen.authorization.as_deref(),
        Some(format!("Bearer {BEARER}").as_str())
    );
    Ok(())
}

/// An ID token request that yields no token is an error, and az never
/// runs. No redirect is followed, though each answer names one. No message
/// quotes the bearer token, the answer or the URL's path.
#[tokio::test]
async fn an_id_token_request_that_yields_no_token_is_an_error() -> TestResult {
    let certs = tempfile::tempdir()?;
    let proxy = IdTokenProxy::start(certs.path())?;
    let scripted = ScriptedAz::new()?;
    let config = tempfile::tempdir()?;
    let dir = az_dir(config.path(), None);
    let echo = format!("{SECRET} {BEARER}");
    let ca = Some(proxy.ca.clone());
    let missing = Some(certs.path().join("missing.pem"));
    let oversized = Some(padded_ca(&proxy.ca, CA_BUNDLE_LIMIT + 1)?);
    let no_certificate = certs.path().join("no-certificate.pem");
    fs::write(&no_certificate, "not a certificate\n")?;
    let no_certificate = Some(no_certificate);
    let answer = json!({"value": SECRET}).to_string();
    for (status, body, ca, kind) in [
        (
            "401 Unauthorized",
            json!({"message": echo}).to_string(),
            &ca,
            ErrorKind::AccessDenied,
        ),
        (
            "503 Service Unavailable",
            echo.clone(),
            &ca,
            ErrorKind::Network,
        ),
        (
            "429 Too Many Requests",
            echo.clone(),
            &ca,
            ErrorKind::Network,
        ),
        ("302 Found", echo.clone(), &ca, ErrorKind::Internal),
        (
            "200 OK",
            json!({"count": 0}).to_string(),
            &ca,
            ErrorKind::Internal,
        ),
        (
            "200 OK",
            json!({"value": " "}).to_string(),
            &ca,
            ErrorKind::Internal,
        ),
        ("200 OK", echo.clone(), &ca, ErrorKind::Internal),
        (
            "200 OK",
            padded(&answer, ANSWER_LIMIT + 1),
            &ca,
            ErrorKind::Internal,
        ),
        ("200 OK", answer.clone(), &None, ErrorKind::TlsError),
        ("200 OK", answer.clone(), &missing, ErrorKind::InvalidParams),
        (
            "200 OK",
            answer.clone(),
            &oversized,
            ErrorKind::InvalidParams,
        ),
        (
            "200 OK",
            answer.clone(),
            &no_certificate,
            ErrorKind::InvalidParams,
        ),
    ] {
        proxy.answer(status, body);
        let seen = proxy.seen().len();
        let az = AzCli::new(
            Some(scripted.program()),
            scripted.env(),
            scripted_az::killer(),
            IdTokens::new(ca.clone(), Some(proxy.url.clone())),
            None,
        );
        let error = bounded(Box::pin(az.login_service_principal(&dir, &requested()?)))
            .await?
            .err()
            .ok_or("a request that yields no token signed in")?;
        assert_eq!(error.kind(), kind, "{status} {ca:?}: {error}");
        assert!(
            proxy.seen().len() <= seen + 1,
            "{status}: {:?}",
            proxy.seen()
        );
        let shown = format!("{error:?}");
        for quoted in [SECRET, BEARER, "/idtoken"] {
            assert!(!shown.contains(quoted), "{shown}");
        }
    }
    assert!(scripted.calls()?.is_empty(), "az runs only with a token");
    Ok(())
}

/// A request whose answer stops partway fails at its deadline.
#[tokio::test]
async fn an_id_token_request_ends_at_its_deadline() -> TestResult {
    let certs = tempfile::tempdir()?;
    let proxy = IdTokenProxy::start(certs.path())?;
    proxy.answer("200 OK", json!({"value": SECRET}).to_string());
    proxy.stall();
    let scripted = ScriptedAz::new()?;
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(Some(proxy.ca.clone()), Some(proxy.url.clone()))
            .timeout(Duration::from_millis(500)),
        None,
    );
    let dir = az_dir(config.path(), None);
    let error = bounded(Box::pin(az.login_service_principal(&dir, &requested()?)))
        .await?
        .err()
        .ok_or("a stalled request signed in")?;
    assert_eq!(error.kind(), ErrorKind::Network, "{error}");
    Ok(())
}

/// The binary, detecting a requested token with `HTTPS_PROXY` set and no
/// `proxy` configured, goes straight to the URL, which `.example` never
/// resolves.
#[tokio::test]
async fn an_id_token_request_never_goes_through_the_environments_proxy() -> TestResult {
    let certs = tempfile::tempdir()?;
    let proxy = IdTokenProxy::start(certs.path())?;
    proxy.answer("200 OK", json!({"value": SECRET}).to_string());
    let scripted = ScriptedAz::new()?;
    let state = tempfile::tempdir()?;
    let binary = Path::new(env!("CARGO_BIN_EXE_runbooks-credential-azure"));
    warm_up::start(binary)?;
    let mut plugin = Command::new(binary)
        .env_clear()
        .envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)))
        .env("PATH", scripted.program().parent().ok_or("no script dir")?)
        .env("HTTPS_PROXY", &proxy.url)
        .envs([
            ("ARM_CLIENT_ID", CLIENT),
            ("ARM_TENANT_ID", CONTOSO),
            ("ARM_USE_OIDC", "true"),
            (
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                &format!("https://{HOST}/idtoken"),
            ),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", BEARER),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = plugin.stdin.take().ok_or("no stdin")?;
    let mut stdout = BufReader::new(plugin.stdout.take().ok_or("no stdout")?).lines();
    let configure = json!({
        "protocolVersion": PROTOCOL_VERSION,
        "caller": "runbooks/0.31.0",
        "stateDir": state.path(),
        "caBundleFile": proxy.ca,
        "callTimeoutsMillis": {"configure": 30_000, "detect": 120_000, "targets": 120_000, "select": 120_000, "env": 120_000, "signOut": 60_000, "signIn": 900_000},
    });
    let detect = json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []});
    let mut answers = Vec::new();
    for (id, (method, params)) in [(1, ("configure", configure)), (2, ("detect", detect))] {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        stdin.write_all(format!("{request}\n").as_bytes()).await?;
        let line = bounded(stdout.next_line()).await??.ok_or("no answer")?;
        answers.push(serde_json::from_str::<Value>(&line)?);
    }
    let kind = answers
        .last()
        .and_then(|detect| detect.pointer("/error/data/kind"));
    assert_eq!(kind, Some(&json!("network")), "{answers:?}");
    assert!(proxy.seen().is_empty(), "{:?}", proxy.seen());
    Ok(())
}

#[tokio::test]
async fn a_service_principal_certificate_is_passed_by_path() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let config = tempfile::tempdir()?;
    let pem = config.path().join("client-certificate.pem");
    let az = AzCli::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        IdTokens::new(None, None),
        None,
    );
    let principal = service_principal(Credential::Certificate(pem.clone()))?;
    az.login_service_principal(&az_dir(config.path(), None), &principal)
        .await?;
    let calls = scripted.calls()?;
    let call = calls.first().ok_or("no call")?;
    let pem = pem.to_str().ok_or("not UTF-8")?;
    assert!(
        call.args.contains(&format!("--certificate {pem}")),
        "{call:?}"
    );
    assert!(!call.args.contains("--password"), "{call:?}");
    assert_eq!(scripted.stdin()?, "", "nothing on stdin");
    Ok(())
}

/// A root the OS store holds, longer than one PEM line. Neither DER is
/// parsed, only copied.
const OS_ROOT: &[u8] = &[b'r'; 100];
/// A CA only `caBundleFile` holds.
const BUNDLE_CA: &[u8] = b"a CA only the bundle holds";

/// The OS store: one root, and a part of the store that could not be read.
fn os_roots() -> CertificateResult {
    let mut roots = CertificateResult::default();
    roots.certs.push(CertificateDer::from(OS_ROOT.to_vec()));
    roots.errors.push(rustls_native_certs::Error {
        context: "a part of the store",
        kind: rustls_native_certs::ErrorKind::Os(Box::new(io::Error::other("unreadable"))),
    });
    roots
}

fn pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(der)
    )
}

/// Calls at once in one sign-in directory all find the whole bundle.
#[tokio::test]
async fn az_trusts_the_os_roots_then_the_ca_bundle() -> TestResult {
    let scripted = ScriptedAz::new()?;
    scripted.respond("rest.out", &json!({"value": []}).to_string())?;
    let (temp, config) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let bundle = temp.path().join("bundle.pem");
    fs::write(&bundle, pem(BUNDLE_CA))?;
    let network = Network {
        ca_bundle_file: Some(bundle),
        proxy: None,
    };
    let az = InstalledAz::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        os_roots,
    )
    .connect(&network)
    .await?;
    let dir = az_dir(config.path(), None);

    let answers: [_; 3] = bounded(async {
        tokio::join!(
            Box::pin(az.tenants(&dir, None)),
            Box::pin(az.tenants(&dir, None)),
            Box::pin(az.tenants(&dir, None))
        )
    })
    .await?
    .into();
    for answer in answers {
        answer?;
    }

    let calls = scripted.calls()?;
    assert_eq!(calls.len(), 3, "{calls:?}");
    let trusted = config.path().join("ca-bundle.pem");
    for call in &calls {
        assert_eq!(Path::new(&call.ca_bundle), trusted, "{call:?}");
    }
    let ders = CertificateDer::pem_file_iter(&trusted)?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(ders, [OS_ROOT, BUNDLE_CA].map(CertificateDer::from));
    let pem = fs::read_to_string(&trusted)?;
    assert!(
        pem.lines().all(|line| line.len() <= 64),
        "RFC 7468's line length: {pem}"
    );
    Ok(())
}

#[tokio::test]
async fn a_ca_bundle_that_cannot_be_written_shows_its_path_escaped() -> TestResult {
    let scripted = ScriptedAz::new()?;
    let temp = tempfile::tempdir()?;
    let bundle = temp.path().join("bundle.pem");
    fs::write(&bundle, pem(BUNDLE_CA))?;
    let network = Network {
        ca_bundle_file: Some(bundle),
        proxy: None,
    };
    let az = InstalledAz::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        os_roots,
    )
    .connect(&network)
    .await?;
    let missing = temp.path().join("\u{1b}[2J").join("config");

    let error = bounded(Box::pin(
        az.accounts(&az_dir(&missing, None), Listing::Saved),
    ))
    .await?
    .err()
    .ok_or("listed accounts")?;
    assert_eq!(error.kind(), ErrorKind::Internal, "{error}");
    assert!(
        error.message().starts_with("az's CA bundle") && error.message().contains("\\u{1b}[2J"),
        "{error}"
    );
    assert!(scripted.calls()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_ca_bundle_az_cannot_use_is_invalid_params() -> TestResult {
    let temp = tempfile::tempdir()?;
    let no_certificate = temp.path().join("no-certificate.pem");
    fs::write(&no_certificate, "not a certificate")?;
    let installed = InstalledAz::new(None, Vec::new(), Killer::ChildOnly, os_roots);
    for (file, why) in [
        (temp.path().join("missing.pem"), "does not exist"),
        (no_certificate, "holds no PEM certificate"),
    ] {
        let network = Network {
            ca_bundle_file: Some(file.clone()),
            proxy: None,
        };
        let refused = installed.connect(&network).await.err().ok_or("connected")?;
        assert_eq!(refused.kind(), ErrorKind::InvalidParams, "{refused}");
        assert!(refused.message().contains(why), "{refused}");
    }
    Ok(())
}

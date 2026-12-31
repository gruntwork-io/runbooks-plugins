//! The protocol's methods, run on the fake `az`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use runbooks_credential_azure::az::{Interactive, Location, Refusal};
use runbooks_credential_azure::cloud::Cloud;
use runbooks_credential_azure::ids::LocationName;
use runbooks_credential_azure::{AzurePlugin, REACH_WITHIN};
use runbooks_plugin_protocol::credential::{ConfigureResult, ErrorKind};
use runbooks_plugin_transport::DisplayName;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio::task::spawn_blocking;

use crate::fake_az::{
    AfterMove, CLIENT, CONTOSO, Call, DEV, DEVICE_CODE, DEVICE_URL, FABRIKAM, FakeAz, Left, PROD,
    SHARED, World, subscription_id, tenant_id,
};
use crate::support::{
    App, TestResult, assert_valid, at, configure_params, detect_params, env_value, error_kind,
    error_message, host, now, runbooks_limits, sign_in_dirs, sign_in_params,
};

struct Fixture {
    app: App,
    az: FakeAz,
    state: TempDir,
    /// The person's home directory, with `.azure` in it once they log in.
    home: TempDir,
}

impl Fixture {
    async fn new(world: World) -> Result<Self, Box<dyn Error>> {
        Self::with_env(world, &[], REACH_WITHIN).await
    }

    /// The plugin started with `vars` in its environment, beside the
    /// person's own `az` config directory, and `reach_within` as `reach`'s
    /// deadline.
    async fn with_env(
        world: World,
        vars: &[(&str, &str)],
        reach_within: Duration,
    ) -> Result<Self, Box<dyn Error>> {
        let (state, home) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let mut env = vec![(
            "AZURE_CONFIG_DIR".into(),
            home.path().join(".azure").into_os_string(),
        )];
        env.extend(
            vars.iter()
                .map(|(name, value)| ((*name).into(), (*value).into())),
        );
        let az = FakeAz::new(world);
        let host = host(env);
        let mut app =
            App::start(AzurePlugin::new(host, az.clone(), now).reach_within(reach_within))?;
        app.configure(state.path()).await?;
        Ok(Self {
            app,
            az,
            state,
            home,
        })
    }

    fn local_dir(&self) -> PathBuf {
        self.home.path().join(".azure")
    }

    /// The person runs `az login` on their own.
    fn log_in_locally(&self) -> TestResult {
        let dir = self.local_dir();
        fs::create_dir_all(dir.join("cliextensions"))?;
        fs::write(dir.join("azureProfile.json"), "{}")?;
        fs::write(dir.join("msal_token_cache.json"), "the person's tokens")?;
        Ok(())
    }

    /// `az login` on a machine with no extensions: no `cliextensions`.
    fn log_in_locally_without_extensions(&self) -> TestResult {
        let dir = self.local_dir();
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("azureProfile.json"), "{}")?;
        Ok(())
    }

    fn calls(&self) -> Vec<Call> {
        self.az.world().calls.clone()
    }

    async fn env(&mut self) -> Result<Value, Box<dyn Error>> {
        let env = self.app.result("env", json!({})).await?;
        assert_valid("envResult", &env)?;
        Ok(env)
    }
}

fn cli_detect() -> Value {
    detect_params(
        &json!([{"kind": "named", "name": "cli"}]),
        &json!({}),
        &json!([]),
    )
}

fn is_under(path: Option<&str>, dir: &Path) -> bool {
    path.is_some_and(|path| Path::new(path).starts_with(dir))
}

#[tokio::test]
async fn configure_offers_the_methods_levels_and_every_name() -> TestResult {
    let state = tempfile::tempdir()?;
    let mut app = App::start(AzurePlugin::new(
        host([]),
        FakeAz::new(World::one_subscription()?),
        now,
    ))?;
    let result = app.configure(state.path()).await?;
    let methods: Vec<&Value> = result
        .pointer("/methods")
        .and_then(Value::as_array)
        .ok_or("methods")?
        .iter()
        .map(|m| &m["name"])
        .collect();
    assert_eq!(methods, ["cli", "device_code", "service_principal"]);
    let secret_fields: Vec<&Value> = result
        .pointer("/methods/2/fields")
        .and_then(Value::as_array)
        .ok_or("fields")?
        .iter()
        .filter(|field| field["secret"] == true)
        .map(|field| &field["name"])
        .collect();
    assert_eq!(secret_fields, ["clientSecret", "federatedToken"]);
    let levels: Vec<&Value> = result
        .pointer("/levels")
        .and_then(Value::as_array)
        .ok_or("levels")?
        .iter()
        .map(|l| &l["name"])
        .collect();
    assert_eq!(levels, ["tenant", "subscription"]);
    assert_eq!(at(&result, "/levels/0/optional"), Value::Null);
    assert_eq!(at(&result, "/levels/0/reach"), true);
    assert_eq!(at(&result, "/levels/1/reach"), Value::Null);
    assert_eq!(
        at(&result, "/levels/1/optional"),
        true,
        "a tenant-level sign-in"
    );
    assert_eq!(at(&result, "/sources"), json!(["cli"]));
    assert_eq!(at(&result, "/choiceLists"), json!(["location"]));
    assert_eq!(at(&result, "/requirements"), json!(["roles"]));
    assert_eq!(at(&result, "/cloud"), "azure");
    for name in [
        "AZURE_CONFIG_DIR",
        "ARM_USE_CLI",
        "ARM_CLIENT_SECRET",
        "AZURE_SUBSCRIPTION_NAME",
        "ARM_USE_OIDC",
        "ARM_OIDC_TOKEN",
        "ARM_OIDC_TOKEN_FILE_PATH",
        "AZURE_FEDERATED_TOKEN_FILE",
    ] {
        assert!(
            result
                .pointer("/names")
                .and_then(Value::as_array)
                .is_some_and(|n| n.contains(&json!(name))),
            "{name}"
        );
    }
    Ok(())
}

/// The schema can't say a group names only its own method's fields.
#[tokio::test]
async fn a_service_principal_takes_one_of_a_secret_a_certificate_and_a_federated_token()
-> TestResult {
    let state = tempfile::tempdir()?;
    let mut app = App::start(AzurePlugin::new(
        host([]),
        FakeAz::new(World::one_subscription()?),
        now,
    ))?;
    let result: ConfigureResult = serde_json::from_value(app.configure(state.path()).await?)?;
    for method in &result.methods {
        for name in method.one_of.iter().flatten() {
            assert!(
                method.fields.iter().any(|field| &field.name == name),
                "{name} is not a field of {}",
                method.name
            );
        }
    }
    let groups: Vec<(&str, &[Vec<String>])> = result
        .methods
        .iter()
        .map(|method| (method.name.as_str(), method.one_of.as_slice()))
        .collect();
    let credential = [vec![
        "clientSecret".to_owned(),
        "clientCertificatePath".to_owned(),
        "federatedToken".to_owned(),
    ]];
    assert_eq!(
        groups,
        [
            ("cli", &[][..]),
            ("device_code", &[][..]),
            ("service_principal", &credential[..]),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn detect_goes_on_with_the_saved_subscriptions_when_a_refresh_fails() -> TestResult {
    let mut world = World::one_subscription()?;
    world.refresh_error = Some(runbooks_plugin_transport::PluginError::new(
        ErrorKind::Network,
        "az account list --all --refresh failed: Max retries exceeded.",
    ));
    let mut fixture = Fixture::new(world).await?;
    fixture.log_in_locally()?;
    let detected = fixture.app.result("detect", cli_detect()).await?;
    assert_eq!(at(&detected, "/found"), true, "{detected}");
    assert_eq!(
        at(&detected, "/identity/targets/subscription"),
        json!({"id": PROD, "name": "Prod"})
    );
    Ok(())
}

#[tokio::test]
async fn detect_uses_a_copy_of_the_local_login_and_its_only_subscription() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    fixture.log_in_locally()?;
    let detected = fixture.app.result("detect", cli_detect()).await?;
    assert_valid("detectResult", &detected)?;
    assert_eq!(at(&detected, "/found"), true);
    assert_eq!(at(&detected, "/source"), "cli");
    let identity = at(&detected, "/identity");
    assert_eq!(at(&identity, "/principal"), "ana@contoso.com");
    assert_eq!(at(&identity, "/kind"), "user");
    assert_eq!(at(&identity, "/method"), "cli");
    assert_eq!(
        at(&identity, "/targets/tenant"),
        json!({"id": CONTOSO, "name": "Contoso"})
    );
    assert_eq!(
        at(&identity, "/targets/subscription"),
        json!({"id": PROD, "name": "Prod"})
    );

    let env = fixture.env().await?;
    let config = env_value(&env, "AZURE_CONFIG_DIR");
    assert!(is_under(config, fixture.state.path()), "{config:?}");
    let config = PathBuf::from(config.ok_or("no AZURE_CONFIG_DIR")?);
    assert_eq!(
        fs::read_to_string(config.join("msal_token_cache.json"))?,
        "the person's tokens"
    );
    assert_eq!(
        env_value(&env, "AZURE_EXTENSION_DIR").map(PathBuf::from),
        Some(fixture.local_dir().join("cliextensions"))
    );
    assert_eq!(
        fixture.calls(),
        [
            Call::RefreshAccounts {
                config: config.clone()
            },
            Call::SetSubscription {
                config,
                subscription: PROD.to_owned()
            }
        ],
        "the copy's subscriptions are fetched again, and only its default changes"
    );
    for (name, value) in [
        ("AZURE_TENANT_ID", CONTOSO),
        ("AZURE_SUBSCRIPTION_ID", PROD),
        ("ARM_SUBSCRIPTION_ID", PROD),
        ("ARM_USE_CLI", "true"),
        ("AZURE_AUTH_TYPE", "cli"),
        ("AZURE_PRINCIPAL_NAME", "ana@contoso.com"),
        ("AZURE_PRINCIPAL_TYPE", "user"),
        ("AZURE_TENANT_NAME", "Contoso"),
        ("AZURE_SUBSCRIPTION_NAME", "Prod"),
    ] {
        assert_eq!(env_value(&env, name), Some(value), "{name}");
    }
    assert_eq!(env_value(&env, "ARM_TENANT_ID"), None);
    Ok(())
}

#[tokio::test]
async fn every_env_value_is_a_declared_name_and_only_names_go_to_outputs() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    let configured = fixture.app.configure(fixture.state.path()).await?;
    fixture.log_in_locally()?;
    fixture.app.result("detect", cli_detect()).await?;
    let env = fixture.env().await?;
    for value in env
        .pointer("/values")
        .and_then(Value::as_array)
        .ok_or("values")?
    {
        assert!(
            configured
                .pointer("/names")
                .and_then(Value::as_array)
                .is_some_and(|n| n.contains(&value["name"])),
            "{value} is not declared"
        );
        assert_eq!(value["sensitive"], false, "{value}");
        let to =
            if value["name"] == "AZURE_TENANT_NAME" || value["name"] == "AZURE_SUBSCRIPTION_NAME" {
                json!(["output"])
            } else {
                json!(["env", "output"])
            };
        assert_eq!(value["to"], to, "{value}");
    }
    Ok(())
}

/// An error quotes only the start of a value it refuses: the app, a block's
/// author or a template may have put anything there.
#[tokio::test]
async fn an_error_quotes_only_the_start_of_a_long_value() -> TestResult {
    let long = "é".repeat(100_000);
    let az = FakeAz::new(World::one_subscription()?);
    let mut unconfigured = App::start(AzurePlugin::new(host([]), az, now))?;
    let settings = configure_params(Path::new("/abs/path"), &many_keys(70_000))?;
    let response = unconfigured.call("configure", settings).await?;
    assert_eq!(error_kind(&response), Some("invalidParams"), "configure");
    let mut messages = vec![error_message(&response).unwrap_or_default().to_owned()];

    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    fixture.log_in_locally()?;
    fixture.app.result("detect", cli_detect()).await?;
    let cli = json!([{"kind": "named", "name": "cli"}]);
    let calls = [
        (
            "detect",
            detect_params(&cli, &json!({"tenant": long}), &json!([])),
        ),
        (
            "detect",
            detect_params(
                &json!([{"kind": "named", "name": long}]),
                &json!({}),
                &json!([]),
            ),
        ),
        (
            "detect",
            detect_params(
                &json!([{"kind": "env", "prefix": long}]),
                &json!({}),
                &json!([]),
            ),
        ),
        (
            "select",
            json!({"targets": {"tenant": long, "subscription": null}}),
        ),
        (
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": long}}),
        ),
        ("targets", json!({"level": "subscription", "parent": long})),
        (
            "signIn",
            sign_in_params(
                "service_principal",
                &json!({"tenantId": CONTOSO, "clientId": CLIENT, "clientSecret": "s"}),
                &json!({"subscription": long}),
            ),
        ),
        (
            "detect",
            detect_params(&cli, &json!({}), &roles(&long, "/")),
        ),
        (
            "detect",
            detect_params(&cli, &json!({}), &roles("Owner", &long)),
        ),
        (
            "detect",
            detect_params(&cli, &json!({}), &roles("\u{1b}[2J\nOwner\u{202e}", "/")),
        ),
        (
            "detect",
            detect_params(&cli, &json!({}), &nameless_roles(60_000)),
        ),
    ];
    for (method, params) in calls {
        let response = fixture.app.call(method, params).await?;
        // The transport answers internal in place of a line past its limit.
        assert_ne!(error_kind(&response), Some("internal"), "{method}");
        messages.push(error_message(&response).unwrap_or_default().to_owned());
    }
    for message in messages {
        assert!(
            !message.is_empty()
                && message.len() < 2048
                && !message.contains(['\u{1b}', '\n', '\u{202e}']),
            "{} bytes: {}",
            message.len(),
            message.chars().take(200).collect::<String>()
        );
    }
    Ok(())
}

/// A requirement of `role` at `scope`.
fn roles(role: &str, scope: &str) -> Value {
    json!([{"kind": "roles", "roles": [{"role": role, "scope": scope}]}])
}

/// `count` required roles with no name.
fn nameless_roles(count: usize) -> Value {
    json!([{"kind": "roles", "roles": vec![json!({"role": ""}); count]}])
}

/// An object with `count` keys that name no setting.
fn many_keys(count: usize) -> Value {
    (0..count)
        .map(|n| (format!("k{n}"), json!("x")))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

#[tokio::test]
async fn detect_finds_nothing_without_a_local_login() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    let detected = fixture.app.result("detect", cli_detect()).await?;
    assert_eq!(detected, json!({"found": false}));
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());
    Ok(())
}

/// A login the pins rule out answers why, naming its account and the pin,
/// and leaves no copy.
#[tokio::test]
async fn detect_answers_pin_mismatch_for_a_login_the_pins_rule_out_and_leaves_no_copy() -> TestResult
{
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    fixture.log_in_locally()?;
    for (pins, pinned) in [
        (json!({"tenant": FABRIKAM}), FABRIKAM),
        (json!({"subscription": "Staging"}), "Staging"),
    ] {
        let params = detect_params(
            &json!([{"kind": "named", "name": "cli"}]),
            &pins,
            &json!([]),
        );
        let response = fixture.app.call("detect", params).await?;
        assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
        let message = error_message(&response).unwrap_or_default();
        assert!(
            message.contains("ana@contoso.com") && message.contains(pinned),
            "{message}"
        );
    }
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());
    Ok(())
}

/// detect answers the failure of the first source that fails, whichever
/// order the sources come in, unless a later one matches. A missing role
/// wins over any other failure.
#[tokio::test]
async fn detect_answers_the_first_failure_unless_a_source_matches() -> TestResult {
    let vars = [
        ("ARM_CLIENT_ID", CLIENT),
        ("ARM_TENANT_ID", FABRIKAM),
        ("ARM_CLIENT_SECRET", "s"),
    ];
    let mut fixture = Fixture::with_env(World::one_subscription()?, &vars, REACH_WITHIN).await?;
    fixture.log_in_locally()?;
    fixture.az.world().login_error = Some(runbooks_plugin_transport::PluginError::new(
        ErrorKind::AccessDenied,
        "AADSTS7000215: Invalid client secret provided.",
    ));
    let (cli, env) = (
        json!({"kind": "named", "name": "cli"}),
        json!({"kind": "env"}),
    );
    let owner = json!([{"kind": "roles", "roles": [{"role": "Owner", "scope": "/"}]}]);
    // The login can't see Fabrikam, and az refuses the principal there.
    let refused = (json!({"tenant": FABRIKAM}), json!([]));
    // The principal is in another tenant, and the login lacks a role.
    let unmet = (json!({"tenant": CONTOSO}), owner);
    for ((pins, requirements), cli_first, env_first) in [
        (refused, "pinMismatch", "accessDenied"),
        (unmet, "requirementNotMet", "requirementNotMet"),
    ] {
        for (sources, kind) in [
            (json!([cli, env]), cli_first),
            (json!([env, cli]), env_first),
        ] {
            let params = detect_params(&sources, &pins, &requirements);
            let response = fixture.app.call("detect", params).await?;
            assert_eq!(error_kind(&response), Some(kind), "{sources} {pins}");
        }
    }
    for sources in [json!([cli, env]), json!([env, cli])] {
        let params = detect_params(&sources, &json!({"tenant": CONTOSO}), &json!([]));
        let detected = fixture.app.result("detect", params).await?;
        assert_eq!(at(&detected, "/source"), "cli", "{sources}");
    }
    Ok(())
}

#[tokio::test]
async fn detect_reports_a_login_that_lacks_a_required_role() -> TestResult {
    let mut world = World::one_subscription()?;
    world.grant(&format!("/subscriptions/{PROD}"), "Reader");
    let mut fixture = Fixture::new(world).await?;
    fixture.log_in_locally()?;
    let params = detect_params(
        &json!([{"kind": "named", "name": "cli"}]),
        &json!({}),
        &json!([{"kind": "roles", "roles": [{"role": "reader"}, {"role": "Owner", "scope": "/"}]}]),
    );
    let response = fixture.app.call("detect", params).await?;
    assert_eq!(
        error_kind(&response),
        Some("requirementNotMet"),
        "{response}"
    );
    assert_valid("requirementNotMetData", &at(&response, "/error/data"))?;
    assert_eq!(
        at(&response, "/error/data/unmet"),
        json!([{"kind": "roles", "roles": [{"role": "Owner", "scope": "/"}]}])
    );
    Ok(())
}

#[tokio::test]
async fn a_device_code_sign_in_prompts_with_the_url_and_code_first() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    let id = fixture
        .app
        .request(
            "signIn",
            sign_in_params(
                "device_code",
                &json!({}),
                &json!({"tenant": "contoso.onmicrosoft.com"}),
            ),
        )
        .await?;
    let prompt = fixture.app.receive().await?;
    assert_eq!(at(&prompt, "/method"), "signIn.prompt", "{prompt}");
    assert_valid("signInPrompt", &at(&prompt, "/params"))?;
    assert_eq!(
        at(&prompt, "/params"),
        json!({"request": id, "kind": "openUrl", "url": DEVICE_URL, "code": DEVICE_CODE})
    );
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert_valid("signInResult", &at(&response, "/result"))?;
    assert_eq!(at(&response, "/result/method"), "device_code");
    assert_eq!(at(&response, "/result/targets/tenant/id"), CONTOSO);

    let dirs = sign_in_dirs(fixture.state.path())?;
    assert_eq!(dirs.len(), 1);
    assert!(matches!(
        fixture.calls().first(),
        Some(Call::Login { how: Interactive::DeviceCode, tenant: Some(tenant), config })
            if tenant == "contoso.onmicrosoft.com" && config.starts_with(fixture.state.path())
    ));
    assert_eq!(
        env_value(&fixture.env().await?, "AZURE_AUTH_TYPE"),
        Some("device_code")
    );
    Ok(())
}

#[tokio::test]
async fn a_browser_sign_in_says_it_is_waiting() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    let id = fixture
        .app
        .request(
            "signIn",
            sign_in_params("cli", &json!({"tenantId": CONTOSO}), &json!({})),
        )
        .await?;
    let prompt = fixture.app.receive().await?;
    assert_eq!(
        at(&prompt, "/params"),
        json!({"request": id, "kind": "waiting"})
    );
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/result/method"), "cli", "{response}");
    assert!(matches!(
        fixture.calls().first(),
        Some(Call::Login { how: Interactive::Browser, tenant: Some(tenant), .. }) if tenant == CONTOSO
    ));
    assert!(
        !fixture
            .calls()
            .iter()
            .any(|call| matches!(call, Call::RefreshAccounts { .. })),
        "a sign-in's own list is fresh"
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_sign_in_keeps_its_kind_and_leaves_no_directory() -> TestResult {
    let mut world = World::one_subscription()?;
    world.login_error = Some(runbooks_plugin_transport::PluginError::new(
        ErrorKind::Cancelled,
        "az login failed: User canceled authentication.",
    ));
    let mut fixture = Fixture::new(world).await?;
    let id = fixture
        .app
        .request("signIn", sign_in_params("cli", &json!({}), &json!({})))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert_eq!(error_kind(&response), Some("cancelled"), "{response}");
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());
    let env = fixture.app.call("env", json!({})).await?;
    assert_eq!(error_kind(&env), Some("notSignedIn"));
    Ok(())
}

async fn sign_in(fixture: &mut Fixture, pins: &Value) -> Result<Value, Box<dyn Error>> {
    let id = fixture
        .app
        .request("signIn", sign_in_params("device_code", &json!({}), pins))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    response
        .get("result")
        .cloned()
        .ok_or_else(|| format!("signIn failed: {response}").into())
}

#[tokio::test]
async fn several_tenants_are_chosen_through_targets_and_select() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let identity = sign_in(&mut fixture, &json!({})).await?;
    assert_eq!(at(&identity, "/targets"), json!({}));
    let env = fixture.app.call("env", json!({})).await?;
    assert_eq!(error_kind(&env), Some("notSignedIn"), "env before a choice");

    let tenants = fixture
        .app
        .result("targets", json!({"level": "tenant"}))
        .await?;
    assert_valid("targetsResult", &tenants)?;
    assert_eq!(
        at(&tenants, "/targets"),
        json!([{"id": CONTOSO, "name": "Contoso"}, {"id": FABRIKAM, "name": "Fabrikam"}])
    );
    let subs = fixture
        .app
        .result(
            "targets",
            json!({"level": "subscription", "parent": FABRIKAM}),
        )
        .await?;
    assert_eq!(
        at(&subs, "/targets"),
        json!([{"id": SHARED, "name": "Shared"}])
    );

    let selected = fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}}),
        )
        .await?;
    assert_valid("selectResult", &selected)?;
    assert_eq!(at(&selected, "/kind"), "guest");
    assert_eq!(at(&selected, "/targets/subscription/name"), "Shared");
    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(FABRIKAM));
    assert_eq!(
        env_value(&env, "AZURE_PRINCIPAL_OBJECT_ID"),
        Some("00000000-0000-4000-8000-0000000000b2")
    );
    assert_eq!(env_value(&env, "AZURE_PRINCIPAL_TYPE"), Some("guest"));
    assert!(fixture.calls().iter().any(
        |call| matches!(call, Call::SetSubscription { subscription, .. } if subscription == SHARED)
    ));
    Ok(())
}

#[tokio::test]
async fn a_pinned_tenant_leaves_only_its_subscriptions_to_choose() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let identity = sign_in(&mut fixture, &json!({"tenant": CONTOSO})).await?;
    assert_eq!(
        at(&identity, "/targets"),
        json!({"tenant": {"id": CONTOSO, "name": "Contoso"}})
    );
    let tenants = fixture
        .app
        .result("targets", json!({"level": "tenant"}))
        .await?;
    assert_eq!(
        at(&tenants, "/targets"),
        json!([{"id": CONTOSO, "name": "Contoso"}])
    );
    let subs = fixture
        .app
        .result(
            "targets",
            json!({"level": "subscription", "parent": CONTOSO}),
        )
        .await?;
    assert_eq!(
        subs.pointer("/targets")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );

    let response = fixture
        .app
        .call(
            "select",
            json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}}),
        )
        .await?;
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": DEV}}),
        )
        .await?;
    assert_eq!(
        env_value(&fixture.env().await?, "AZURE_SUBSCRIPTION_ID"),
        Some(DEV)
    );
    Ok(())
}

#[tokio::test]
async fn a_pinned_subscription_by_name_is_chosen_with_its_tenant() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let identity = sign_in(&mut fixture, &json!({"subscription": "shared"})).await?;
    assert_eq!(at(&identity, "/targets/tenant/id"), FABRIKAM);
    assert_eq!(at(&identity, "/targets/subscription/id"), SHARED);
    Ok(())
}

#[tokio::test]
async fn a_pinned_subscription_the_login_cannot_use_is_a_pin_mismatch() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let id = fixture
        .app
        .request(
            "signIn",
            sign_in_params(
                "device_code",
                &json!({}),
                &json!({"subscription": "Staging"}),
            ),
        )
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    let message = error_message(&response).unwrap_or_default();
    assert!(message.contains("Staging"), "{message}");
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_missing_role_fails_select_and_another_subscription_can_be_chosen() -> TestResult {
    let mut world = World::two_tenants()?;
    world.grant(&format!("/subscriptions/{DEV}"), "Owner");
    let mut fixture = Fixture::new(world).await?;
    let params = json!({"method": "device_code", "fields": {}, "pins": {"tenant": CONTOSO},
                        "requirements": [{"kind": "roles", "roles": [{"role": "owner"}]}]});
    fixture.app.request("signIn", params).await?;
    fixture.app.receive().await?;
    fixture.app.receive().await?;

    let response = fixture
        .app
        .call(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": PROD}}),
        )
        .await?;
    assert_eq!(
        error_kind(&response),
        Some("requirementNotMet"),
        "{response}"
    );
    let message = error_message(&response).unwrap_or_default();
    assert!(
        message.contains(&format!("\"owner\" at \"/subscriptions/{PROD}\"")),
        "{message}"
    );
    let env = fixture.app.call("env", json!({})).await?;
    assert_eq!(
        error_kind(&env),
        Some("notSignedIn"),
        "a refused choice is not kept"
    );

    fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": DEV}}),
        )
        .await?;
    assert_eq!(
        env_value(&fixture.env().await?, "AZURE_SUBSCRIPTION_ID"),
        Some(DEV)
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_select_leaves_the_choice_and_az_default_as_they_were() -> TestResult {
    let mut world = World::two_tenants()?;
    world.grant(&format!("/subscriptions/{DEV}"), "Owner");
    let mut fixture = Fixture::new(world).await?;
    let params = json!({"method": "device_code", "fields": {}, "pins": {"tenant": CONTOSO},
                        "requirements": [{"kind": "roles", "roles": [{"role": "owner"}]}]});
    fixture.app.request("signIn", params).await?;
    fixture.app.receive().await?;
    fixture.app.receive().await?;
    let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    fixture.app.result("select", dev).await?;

    let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
    let response = fixture.app.call("select", prod).await?;
    assert_eq!(
        error_kind(&response),
        Some("requirementNotMet"),
        "{response}"
    );
    assert_eq!(
        env_value(&fixture.env().await?, "AZURE_SUBSCRIPTION_ID"),
        Some(DEV)
    );
    assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
    Ok(())
}

fn az_account_set_failed() -> runbooks_plugin_transport::PluginError {
    runbooks_plugin_transport::PluginError::new(ErrorKind::Internal, "az account set failed")
}

/// Dev, chosen in a plugin that cuts `method` off after 100 ms.
async fn chose_dev_with_limit(state: &Path, method: &str) -> Result<(App, FakeAz), Box<dyn Error>> {
    let az = FakeAz::new(World::two_tenants()?);
    let mut app = App::start(AzurePlugin::new(host([]), az.clone(), now))?;
    app.configure_with_limit(state, method, 1_100).await?;
    let device_code = sign_in_params("device_code", &json!({}), &json!({}));
    app.request("signIn", device_code).await?;
    app.receive().await?;
    app.receive().await?;
    let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    app.result("select", dev).await?;
    Ok((app, az))
}

/// az can move its default before it fails or is cut off.
#[tokio::test(start_paused = true)]
async fn after_a_select_that_answers_an_error_env_and_azs_default_are_the_held_choice() -> TestResult
{
    let (_unsent, sent) = oneshot::channel();
    for (after_move, kind) in [
        (AfterMove::Fails(az_account_set_failed()), "internal"),
        (AfterMove::Waits(sent), "timedOut"),
    ] {
        let state = tempfile::tempdir()?;
        let (mut app, az) = chose_dev_with_limit(state.path(), "select").await?;

        az.world().after_move = Some(after_move);
        let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
        let response = app.call("select", prod).await?;
        assert_eq!(error_kind(&response), Some(kind), "{response}");
        assert_eq!(az.world().default.as_deref(), Some(PROD), "{kind}");

        let env = app.result("env", json!({})).await?;
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
        assert_eq!(az.world().default.as_deref(), Some(DEV), "{kind}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn after_an_env_cut_off_while_it_puts_azs_default_back_the_next_env_puts_it_back()
-> TestResult {
    let state = tempfile::tempdir()?;
    let (mut app, az) = chose_dev_with_limit(state.path(), "env").await?;
    az.world().after_move = Some(AfterMove::Fails(az_account_set_failed()));
    let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
    let response = app.call("select", prod).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");

    let (_unsent, sent) = oneshot::channel();
    az.world().after_move = Some(AfterMove::Waits(sent));
    let cut_off = app.call("env", json!({})).await?;
    assert_eq!(error_kind(&cut_off), Some("timedOut"), "{cut_off}");
    // As if az was cut off before it moved the default.
    az.world().default = Some(PROD.to_owned());

    let env = app.result("env", json!({})).await?;
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
    assert_eq!(az.world().default.as_deref(), Some(DEV));
    Ok(())
}

#[tokio::test]
async fn env_answers_an_error_while_azs_default_cannot_be_put_back() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    fixture.app.result("select", dev).await?;

    fixture.az.world().after_move = Some(AfterMove::Fails(az_account_set_failed()));
    let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
    let response = fixture.app.call("select", prod).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");

    fixture.az.world().set_error = Some(az_account_set_failed());
    let refused = fixture.app.call("env", json!({})).await?;
    assert_eq!(error_kind(&refused), Some("internal"), "{refused}");
    assert_eq!(refused.get("result"), None, "{refused}");

    fixture.az.world().set_error = None;
    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
    assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
    Ok(())
}

#[tokio::test]
async fn a_failed_select_with_no_choice_held_leaves_envs_answer_as_it_was() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let before = fixture.app.call("env", json!({})).await?;
    assert_eq!(error_kind(&before), Some("notSignedIn"), "{before}");

    fixture.az.world().after_move = Some(AfterMove::Fails(az_account_set_failed()));
    let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
    let response = fixture.app.call("select", prod).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");

    let after = fixture.app.call("env", json!({})).await?;
    assert_eq!(at(&after, "/error"), at(&before, "/error"));
    assert_eq!(after.get("result"), None, "{after}");
    Ok(())
}

/// The signed-in tenant can be chosen while the login lists no account
/// there. az's default is then an account of another tenant, here Prod.
pub(crate) fn home_without_an_account() -> Result<World, Box<dyn Error>> {
    let mut world = World::two_tenants()?;
    for subscription in &mut world.accounts.subscriptions {
        subscription.tenant_id = tenant_id(FABRIKAM)?;
    }
    world.accounts.defaults.remove(&tenant_id(CONTOSO)?);
    world.default = Some(PROD.to_owned());
    Ok(world)
}

async fn chose_a_tenant_without_an_account() -> Result<Fixture, Box<dyn Error>> {
    let world = home_without_an_account()?;
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let contoso = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
    fixture.app.result("select", contoso).await?;
    Ok(fixture)
}

#[tokio::test]
async fn after_a_failed_select_a_choice_without_an_account_has_the_default_it_had() -> TestResult {
    let mut fixture = chose_a_tenant_without_an_account().await?;
    for chosen_again in [true, false] {
        fixture.az.world().after_move = Some(AfterMove::Fails(az_account_set_failed()));
        let dev = json!({"targets": {"tenant": FABRIKAM, "subscription": DEV}});
        let response = fixture.app.call("select", dev).await?;
        assert_eq!(error_kind(&response), Some("internal"), "{response}");
        if chosen_again {
            let contoso = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
            fixture.app.result("select", contoso).await?;
        }

        let env = fixture.env().await?;
        assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), None);
        let default = fixture.az.world().default.clone();
        assert_eq!(default.as_deref(), Some(PROD), "{chosen_again}");
    }
    Ok(())
}

#[tokio::test]
async fn a_tenant_without_an_account_is_refused_while_azs_default_cannot_be_put_back() -> TestResult
{
    let mut fixture = chose_a_tenant_without_an_account().await?;
    fixture.az.world().after_move = Some(AfterMove::Fails(az_account_set_failed()));
    let dev = json!({"targets": {"tenant": FABRIKAM, "subscription": DEV}});
    let response = fixture.app.call("select", dev).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");

    fixture.az.world().set_error = Some(az_account_set_failed());
    let contoso = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
    let refused = fixture.app.call("select", contoso).await?;
    assert_eq!(error_kind(&refused), Some("internal"), "{refused}");

    fixture.az.world().set_error = None;
    fixture.env().await?;
    assert_eq!(fixture.az.world().default.as_deref(), Some(PROD));
    Ok(())
}

/// A signInTo to another tenant adds none for the choice, and az's default
/// is again the one from when the choice was made.
#[tokio::test]
async fn a_choice_without_an_account_has_the_one_a_sign_in_to_adds() -> TestResult {
    for (signed_in_to, default) in [(CONTOSO, CONTOSO), (FABRIKAM, PROD)] {
        let mut fixture = chose_a_tenant_without_an_account().await?;
        let params = json!({"level": "tenant", "id": signed_in_to});
        fixture.app.request("signInTo", params).await?;
        fixture.app.receive().await?;
        let response = fixture.app.receive().await?;
        assert_eq!(at(&response, "/result"), json!({}), "{response}");

        let env = fixture.env().await?;
        assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), None);
        assert_eq!(fixture.az.world().default.as_deref(), Some(default));
    }
    Ok(())
}

fn az_account_list_failed() -> runbooks_plugin_transport::PluginError {
    runbooks_plugin_transport::PluginError::new(ErrorKind::Internal, "az account list failed")
}

/// A signInTo Contoso that adds its account and then answers an error.
async fn fail_a_sign_in_to_contoso(fixture: &mut Fixture) -> TestResult {
    fixture.az.world().list_error = Some(az_account_list_failed());
    let params = json!({"level": "tenant", "id": CONTOSO});
    fixture.app.request("signInTo", params).await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");

    fixture.az.world().list_error = None;
    Ok(())
}

async fn choose_contoso_after_a_failed_sign_in_to_it(fixture: &mut Fixture) -> TestResult {
    fail_a_sign_in_to_contoso(fixture).await?;
    let contoso = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
    fixture.app.result("select", contoso).await?;
    Ok(())
}

#[tokio::test]
async fn a_tenant_chosen_after_a_failed_sign_in_to_it_has_the_account_it_added() -> TestResult {
    let mut fixture = chose_a_tenant_without_an_account().await?;
    choose_contoso_after_a_failed_sign_in_to_it(&mut fixture).await?;
    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
    assert_eq!(fixture.az.world().default.as_deref(), Some(CONTOSO));
    Ok(())
}

/// Given no account, az asks for the roles at `/` in its default's tenant,
/// here Fabrikam.
#[tokio::test]
async fn a_tenant_chosen_after_a_failed_sign_in_to_it_has_its_roles_checked_there() -> TestResult {
    let mut world = home_without_an_account()?;
    world.grant("/", "Reader");
    let mut fixture = Fixture::new(world).await?;
    let params = json!({"method": "device_code", "fields": {}, "pins": {},
                        "requirements": roles("Reader", "/")});
    fixture.app.request("signIn", params).await?;
    fixture.app.receive().await?;
    fixture.app.receive().await?;
    let dev = json!({"targets": {"tenant": FABRIKAM, "subscription": DEV}});
    fixture.app.result("select", dev).await?;

    choose_contoso_after_a_failed_sign_in_to_it(&mut fixture).await
}

#[tokio::test]
async fn after_a_failed_select_of_an_account_a_sign_in_to_added_env_answers_the_held_choice()
-> TestResult {
    let mut fixture = chose_a_tenant_without_an_account().await?;
    let dev = json!({"targets": {"tenant": FABRIKAM, "subscription": DEV}});
    fixture.app.result("select", dev).await?;
    fail_a_sign_in_to_contoso(&mut fixture).await?;

    fixture.az.world().after_move = Some(AfterMove::Fails(az_account_set_failed()));
    let contoso = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
    let response = fixture.app.call("select", contoso).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");
    assert_eq!(fixture.az.world().default.as_deref(), Some(CONTOSO));

    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
    assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
    Ok(())
}

#[tokio::test]
async fn a_select_that_cannot_list_azs_accounts_answers_an_error_and_keeps_the_choice() -> TestResult
{
    let mut fixture = chose_a_tenant_without_an_account().await?;
    let dev = json!({"targets": {"tenant": FABRIKAM, "subscription": DEV}});
    fixture.app.result("select", dev).await?;
    let before = fixture.env().await?;

    fixture.az.world().list_error = Some(az_account_list_failed());
    let contoso = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
    let response = fixture.app.call("select", contoso).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");

    assert_eq!(fixture.env().await?, before);
    Ok(())
}

#[tokio::test]
async fn a_null_subscription_is_a_tenant_level_choice_that_can_be_changed() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let selected = fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": null}}),
        )
        .await?;
    assert_valid("selectResult", &selected)?;
    assert_eq!(
        at(&selected, "/targets"),
        json!({"tenant": {"id": CONTOSO, "name": "Contoso"}, "subscription": null})
    );
    assert_eq!(
        fixture.az.world().default.as_deref(),
        Some(PROD),
        "a bare az uses Contoso's default account"
    );
    let env = fixture.env().await?;
    for name in [
        "AZURE_SUBSCRIPTION_ID",
        "ARM_SUBSCRIPTION_ID",
        "AZURE_SUBSCRIPTION_NAME",
    ] {
        assert_eq!(env_value(&env, name), None, "{name}");
    }

    let selected = fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": DEV}}),
        )
        .await?;
    assert_eq!(at(&selected, "/targets/subscription/id"), DEV);
    assert_eq!(
        env_value(&fixture.env().await?, "AZURE_SUBSCRIPTION_ID"),
        Some(DEV)
    );
    assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
    Ok(())
}

fn location(name: &str, label: &str, detail: Option<&str>) -> Result<Location, Box<dyn Error>> {
    Ok(Location {
        name: LocationName::parse(name).ok_or(name)?,
        display_name: DisplayName::new(label).ok_or(label)?,
        regional_display_name: detail.and_then(DisplayName::new),
    })
}

#[tokio::test]
async fn choices_lists_the_chosen_subscriptions_regions_by_label() -> TestResult {
    let mut world = World::two_tenants()?;
    world.locations.insert(
        subscription_id(DEV)?,
        vec![
            location("westeurope", "West Europe", None)?,
            location("eastus2", "East US 2", Some("(US) East US 2"))?,
            location("eastus", "East US", Some("(US) East US"))?,
        ],
    );
    world.locations.insert(
        subscription_id(PROD)?,
        vec![location("westus", "West US", None)?],
    );
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    fixture.app.result("select", dev).await?;

    let listed = fixture
        .app
        .result("choices", json!({"list": "location"}))
        .await?;
    assert_valid("choicesResult", &listed)?;
    assert_eq!(
        listed,
        json!({"choices": [
            {"value": "eastus", "label": "East US", "detail": "(US) East US"},
            {"value": "eastus2", "label": "East US 2", "detail": "(US) East US 2"},
            {"value": "westeurope", "label": "West Europe"},
        ]})
    );
    Ok(())
}

/// A location list needs a sign-in ready with a subscription, and takes no
/// parent.
#[tokio::test]
async fn choices_needs_a_chosen_subscription_and_no_parent() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let list = json!({"list": "location"});
    let signed_out = fixture.app.call("choices", list.clone()).await?;
    assert_eq!(error_kind(&signed_out), Some("notSignedIn"), "{signed_out}");

    sign_in(&mut fixture, &json!({})).await?;
    let choosing = fixture.app.call("choices", list.clone()).await?;
    assert_eq!(error_kind(&choosing), Some("notSignedIn"), "{choosing}");
    assert_eq!(
        error_message(&choosing),
        Some("Choose a tenant and subscription first.")
    );

    let tenant_level = json!({"targets": {"tenant": CONTOSO, "subscription": null}});
    fixture.app.result("select", tenant_level).await?;
    let no_subscription = fixture.app.call("choices", list).await?;
    assert_eq!(
        error_kind(&no_subscription),
        Some("invalidParams"),
        "{no_subscription}"
    );

    let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    fixture.app.result("select", dev).await?;
    let parent = json!({"list": "location", "parent": "eastus"});
    let with_parent = fixture.app.call("choices", parent).await?;
    assert_eq!(
        error_kind(&with_parent),
        Some("invalidParams"),
        "{with_parent}"
    );
    Ok(())
}

/// Lists asked together, with an env between them, are each answered.
#[tokio::test]
async fn location_lists_asked_together_are_each_answered() -> TestResult {
    let mut world = World::two_tenants()?;
    world.locations.insert(
        subscription_id(DEV)?,
        vec![location("eastus", "East US", None)?],
    );
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    fixture.app.result("select", dev).await?;
    let list = json!({"list": "location"});
    let first = fixture.app.request("choices", list.clone()).await?;
    let env = fixture.app.request("env", json!({})).await?;
    let second = fixture.app.request("choices", list).await?;
    let mut answers = Vec::new();
    for _ in 0..3 {
        answers.push(fixture.app.receive().await?);
    }
    let answer = |id: i64| {
        answers
            .iter()
            .find(|answer| at(answer, "/id") == id)
            .ok_or_else(|| format!("{id} unanswered"))
    };
    for id in [first, second] {
        assert_eq!(
            at(answer(id)?, "/result"),
            json!({"choices": [{"value": "eastus", "label": "East US"}]})
        );
    }
    assert!(answer(env)?.get("result").is_some(), "{answers:?}");
    Ok(())
}

/// A pinned tenant the login holds no account in needs a sign-in to it:
/// detect says so, and signIn signs in to it.
#[tokio::test]
async fn a_pinned_tenant_missing_from_the_profile_needs_a_sign_in_to_it() -> TestResult {
    let mut world = World::two_tenants()?;
    let fabrikam = tenant_id(FABRIKAM)?;
    world.accounts.defaults.remove(&fabrikam);
    world
        .accounts
        .subscriptions
        .retain(|subscription| subscription.tenant_id != fabrikam);
    let mut fixture = Fixture::new(world).await?;
    fixture.log_in_locally()?;
    let pins = json!({"tenant": FABRIKAM});
    let cli = json!([{"kind": "named", "name": "cli"}]);
    let detected = fixture
        .app
        .call("detect", detect_params(&cli, &pins, &json!([])))
        .await?;
    assert_eq!(
        error_kind(&detected),
        Some("interactionRequired"),
        "{detected}"
    );
    fixture
        .app
        .request("signIn", sign_in_params("device_code", &json!({}), &pins))
        .await?;
    fixture.app.receive().await?;
    let signed_in = fixture.app.receive().await?;
    assert_eq!(
        at(&signed_in, "/result/targets/tenant/id"),
        FABRIKAM,
        "{signed_in}"
    );
    let calls = fixture.az.world().calls.clone();
    assert!(
        calls.iter().any(|call| matches!(
            call,
            Call::Login { tenant: Some(t), .. } if t == FABRIKAM
        )),
        "{calls:?}"
    );
    Ok(())
}

/// A detected login no tenant gives a token for, because its default tenant
/// or a pinned one wants MFA, needs a sign-in to that tenant, named where
/// the login names it.
#[tokio::test]
async fn a_detected_login_needs_a_sign_in_to_the_tenant_that_wants_mfa() -> TestResult {
    const DOMAIN: &str = "fabrikam.onmicrosoft.com";
    let cli = json!([{"kind": "named", "name": "cli"}]);
    let contoso =
        json!({"kind": "interactionRequired", "level": "tenant", "id": CONTOSO, "name": "Contoso"});
    let domain = json!({"kind": "interactionRequired", "level": "tenant", "id": DOMAIN});
    for (refused, pins, needs) in [
        (&[CONTOSO, FABRIKAM][..], json!({}), contoso),
        (&[FABRIKAM][..], json!({"tenant": DOMAIN}), domain),
    ] {
        let mut world = World::two_tenants()?;
        world.default = Some(PROD.to_owned());
        world.accounts.named = world.listed.clone();
        world
            .domains
            .insert(DOMAIN.to_owned(), tenant_id(FABRIKAM)?);
        for tenant in refused {
            world.refusals.insert(tenant_id(tenant)?, Refusal::NeedsMfa);
        }
        let mut fixture = Fixture::new(world).await?;
        fixture.log_in_locally()?;
        let detected = fixture
            .app
            .call("detect", detect_params(&cli, &pins, &json!([])))
            .await?;
        let data = at(&detected, "/error/data");
        assert_valid("interactionRequiredData", &data)?;
        assert_eq!(data, needs, "{detected}");
    }
    Ok(())
}

/// A tenant the login lists but holds no account in can't list its
/// subscriptions or be az's default until the person signs in to it with
/// signInTo.
#[tokio::test]
async fn a_tenant_missing_from_the_profile_needs_a_sign_in_to_it() -> TestResult {
    let mut world = World::two_tenants()?;
    let fabrikam = tenant_id(FABRIKAM)?;
    world.accounts.defaults.remove(&fabrikam);
    world
        .accounts
        .subscriptions
        .retain(|subscription| subscription.tenant_id != fabrikam);
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let needs_sign_in = json!({"kind": "interactionRequired", "level": "tenant", "id": FABRIKAM, "name": "Fabrikam"});
    let listed = fixture
        .app
        .call(
            "targets",
            json!({"level": "subscription", "parent": FABRIKAM}),
        )
        .await?;
    assert_eq!(at(&listed, "/error/data"), needs_sign_in, "{listed}");
    let response = fixture
        .app
        .call(
            "select",
            json!({"targets": {"tenant": FABRIKAM, "subscription": null}}),
        )
        .await?;
    assert_eq!(
        error_kind(&response),
        Some("interactionRequired"),
        "{response}"
    );
    let data = at(&response, "/error/data");
    assert_valid("interactionRequiredData", &data)?;
    assert_eq!(data, needs_sign_in);
    assert_eq!(fixture.az.world().default, None);

    let id = fixture
        .app
        .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert_eq!(at(&response, "/result"), json!({}), "{response}");
    let fabrikam = json!({"targets": {"tenant": FABRIKAM, "subscription": null}});
    fixture.app.result("select", fabrikam).await?;
    assert_eq!(fixture.az.world().default.as_deref(), Some(FABRIKAM));
    Ok(())
}

/// reach answers for each tenant asked, in order, with names from the
/// sign-in's list, and changes nothing.
#[tokio::test]
async fn reach_says_whether_each_tenant_gives_a_token() -> TestResult {
    const UNLISTED: &str = "44444444-4444-4444-8444-444444444444";
    const DENIED: &str = "55555555-5555-4555-8555-555555555555";
    let mut world = World::two_tenants()?;
    world
        .refusals
        .insert(tenant_id(FABRIKAM)?, Refusal::NeedsMfa);
    world.refusals.insert(tenant_id(DENIED)?, Refusal::NoAccess);
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let (calls, default) = {
        let world = fixture.az.world();
        (world.calls.len(), world.default.clone())
    };

    let ids = [FABRIKAM, CONTOSO, UNLISTED, DENIED];
    let targets = at(&reach(&mut fixture, json!(ids)).await?, "/targets");
    let answers: Vec<(Value, Value, Value, bool)> = targets
        .as_array()
        .ok_or("targets")?
        .iter()
        .map(|t| {
            let has_message = at(t, "/message").as_str().is_some_and(|m| !m.is_empty());
            (at(t, "/id"), at(t, "/status"), at(t, "/name"), has_message)
        })
        .collect();
    assert_eq!(
        answers,
        [
            (json!(FABRIKAM), json!("needsMfa"), json!("Fabrikam"), true),
            (json!(CONTOSO), json!("reachable"), json!("Contoso"), false),
            (json!(UNLISTED), json!("unknown"), Value::Null, true),
            (json!(DENIED), json!("noAccess"), Value::Null, true),
        ]
    );
    let world = fixture.az.world();
    assert_eq!((world.calls.len(), world.default.clone()), (calls, default));
    Ok(())
}

#[tokio::test]
async fn reach_asks_for_four_tokens_at_once() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    sign_in(&mut fixture, &json!({})).await?;
    fixture.az.world().most_tokens_running = 0;
    let ids: Vec<String> = (0..9)
        .map(|n| format!("00000000-0000-4000-8000-{n:012}"))
        .collect();
    reach(&mut fixture, json!(ids)).await?;
    assert_eq!(fixture.az.world().most_tokens_running, 4);
    Ok(())
}

/// reach answers each id exactly as asked, and an id that isn't a tenant's
/// in its own row, by its index.
#[tokio::test]
async fn reach_answers_each_id_as_asked() -> TestResult {
    const LETTERED: &str = "abcdef00-1234-4abc-8def-1234567890ab";
    let mut world = World::two_tenants()?;
    let ana = world
        .principals
        .get(&tenant_id(CONTOSO)?)
        .cloned()
        .ok_or("Contoso's principal")?;
    world.principals.insert(tenant_id(LETTERED)?, ana);
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let upper = LETTERED.to_uppercase();
    let ids = json!([upper, "not a tenant", FABRIKAM]);
    assert_eq!(
        at(&reach(&mut fixture, ids).await?, "/targets"),
        json!([
            {"id": upper, "status": "reachable"},
            {"id": "not a tenant", "status": "unknown", "message": "ids[1] is neither a tenant id nor a domain"},
            {"id": FABRIKAM, "status": "reachable", "name": "Fabrikam"},
        ])
    );
    Ok(())
}

/// A tenant with no answer by reach's deadline is unknown, as is one still
/// waiting its turn behind hung ones, and the rest are answered.
#[tokio::test]
async fn reach_answers_what_it_has_by_its_deadline() -> TestResult {
    const HUNG: [&str; 3] = [
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000003",
    ];
    let mut world = World::two_tenants()?;
    for tenant in std::iter::once(&FABRIKAM).chain(&HUNG) {
        world.hung.insert(tenant_id(tenant)?);
    }
    let within = Duration::from_millis(200);
    let mut fixture = Fixture::with_env(world, &[], within).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let ids = json!([CONTOSO, FABRIKAM, HUNG[0], HUNG[1], HUNG[2], CONTOSO]);
    let late = "no answer within 200ms";
    assert_eq!(
        at(&reach(&mut fixture, ids).await?, "/targets"),
        json!([
            {"id": CONTOSO, "status": "reachable", "name": "Contoso"},
            {"id": FABRIKAM, "status": "unknown", "name": "Fabrikam", "message": late},
            {"id": HUNG[0], "status": "unknown", "message": late},
            {"id": HUNG[1], "status": "unknown", "message": late},
            {"id": HUNG[2], "status": "unknown", "message": late},
            {"id": CONTOSO, "status": "unknown", "name": "Contoso", "message": late},
        ])
    );
    Ok(())
}

/// Read in a tenant they are a guest in, a person whose default tenant wants
/// MFA is a user, with a warning that their kind there is unknown until a
/// tenant is chosen. Read in their default tenant, they are as read there.
#[tokio::test]
async fn an_identity_read_in_another_tenant_says_so() -> TestResult {
    let mut world = World::two_tenants()?;
    world.home = tenant_id(FABRIKAM)?;
    let mut fixture = Fixture::new(world).await?;
    let identity = sign_in(&mut fixture, &json!({})).await?;
    assert_eq!(at(&identity, "/kind"), "guest", "{identity}");
    assert_eq!(at(&identity, "/warnings"), Value::Null, "{identity}");

    let mut world = World::two_tenants()?;
    world
        .refusals
        .insert(tenant_id(CONTOSO)?, Refusal::NeedsMfa);
    let mut fixture = Fixture::new(world).await?;
    let identity = sign_in(&mut fixture, &json!({})).await?;
    assert_eq!(at(&identity, "/kind"), "user", "{identity}");
    assert_eq!(
        at(&identity, "/warnings"),
        json!([{"message": "Who you are was read in Fabrikam: your default tenant wants multi-factor authentication, so whether you are a guest there is unknown."}])
    );

    let chosen = json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}});
    let selected = fixture.app.result("select", chosen).await?;
    assert_eq!(at(&selected, "/kind"), "guest", "{selected}");
    assert_eq!(at(&selected, "/warnings"), Value::Null, "{selected}");
    Ok(())
}

/// A sign-in whose default tenant wants MFA takes who it is from another
/// tenant. With none to take it from, or a default tenant that wants a new
/// sign-in, it fails as az does.
#[tokio::test]
async fn a_sign_in_whose_default_tenant_wants_mfa_uses_another() -> TestResult {
    let mfa = Refusal::NeedsMfa;
    for (refused, signs_in) in [
        (&[(CONTOSO, mfa)][..], true),
        (&[(CONTOSO, mfa), (FABRIKAM, mfa)][..], false),
        (&[(CONTOSO, Refusal::NeedsSignIn)][..], false),
    ] {
        let mut world = World::two_tenants()?;
        for (tenant, refusal) in refused {
            world.refusals.insert(tenant_id(tenant)?, *refusal);
        }
        let mut fixture = Fixture::new(world).await?;
        let id = fixture
            .app
            .request(
                "signIn",
                sign_in_params("device_code", &json!({}), &json!({})),
            )
            .await?;
        fixture.app.receive().await?;
        let response = fixture.app.receive().await?;
        assert_eq!(at(&response, "/id"), id);
        if signs_in {
            assert!(response.get("result").is_some(), "{response}");
        } else {
            assert_eq!(error_kind(&response), Some("accessDenied"), "{response}");
        }
    }
    Ok(())
}

/// Looking for another tenant, a sign-in takes the first token it gets and
/// waits for no other tenant.
#[tokio::test]
async fn a_sign_in_whose_default_tenant_wants_mfa_stops_at_the_first_token() -> TestResult {
    const SLOW: &str = "99999999-9999-4999-8999-999999999999";
    let mut world = World::two_tenants()?;
    world
        .refusals
        .insert(tenant_id(CONTOSO)?, Refusal::NeedsMfa);
    world
        .accounts
        .defaults
        .insert(tenant_id(SLOW)?, subscription_id(SLOW)?);
    world.hung.insert(tenant_id(SLOW)?);
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    Ok(())
}

/// signInTo signs in to the tenant through the sign-in's own prompts, and
/// keeps the chosen account az's default, whether or not it succeeds.
#[tokio::test]
async fn sign_in_to_signs_in_to_a_tenant_and_keeps_the_choice() -> TestResult {
    for fails in [false, true] {
        let mut world = World::two_tenants()?;
        world
            .refusals
            .insert(tenant_id(FABRIKAM)?, Refusal::NeedsMfa);
        let mut fixture = Fixture::new(world).await?;
        sign_in(&mut fixture, &json!({})).await?;
        let chosen = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
        fixture.app.result("select", chosen).await?;
        if fails {
            fixture.az.world().login_error = Some(runbooks_plugin_transport::PluginError::new(
                ErrorKind::AccessDenied,
                "AADSTS50126: Error validating credentials.",
            ));
        }

        let id = fixture
            .app
            .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
            .await?;
        if !fails {
            let prompt = fixture.app.receive().await?;
            assert_eq!(at(&prompt, "/method"), "signIn.prompt", "{prompt}");
            assert_eq!(
                at(&prompt, "/params"),
                json!({"request": id, "kind": "openUrl", "url": DEVICE_URL, "code": DEVICE_CODE})
            );
        }
        let response = fixture.app.receive().await?;
        assert_eq!(at(&response, "/id"), id);
        assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
        fixture.env().await?;
        let status = at(
            &reach(&mut fixture, json!([FABRIKAM])).await?,
            "/targets/0/status",
        );
        if fails {
            assert_eq!(error_kind(&response), Some("accessDenied"), "{response}");
            assert_eq!(status, "needsMfa");
        } else {
            assert_eq!(at(&response, "/result"), json!({}), "{response}");
            assert_eq!(status, "reachable");
        }
        let calls = fixture.az.world().calls.clone();
        assert!(
            calls.iter().any(|call| matches!(
                call,
                Call::Login { how: Interactive::DeviceCode, tenant: Some(t), .. } if t == FABRIKAM
            )),
            "{calls:?}"
        );
    }
    Ok(())
}

/// signInTo keeps the tenant list from before when the new one stops early,
/// and both are read in the cloud az is in.
#[tokio::test]
async fn sign_in_to_keeps_the_earlier_tenant_list_over_a_partial_one() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    fixture.az.world().accounts.defaults.clear();
    sign_in(&mut fixture, &json!({})).await?;
    fixture.az.world().listing_stops_after = Some(1);
    let id = fixture
        .app
        .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert_eq!(at(&response, "/result"), json!({}), "{response}");

    let tenants = fixture
        .app
        .result("targets", json!({"level": "tenant"}))
        .await?;
    assert_eq!(
        at(&tenants, "/targets"),
        json!([{"id": CONTOSO, "name": "Contoso"}, {"id": FABRIKAM, "name": "Fabrikam"}])
    );
    assert_eq!(tenants.get("more"), None, "the earlier list was whole");
    assert_eq!(fixture.az.world().listed_in, [Some(Cloud::Public); 2]);
    Ok(())
}

/// targets says it cut the tenant list while Azure's stopped early, until a
/// signInTo reads it whole: one that stops early or fails keeps saying so.
/// It never cuts subscriptions.
#[tokio::test]
async fn targets_says_the_tenant_list_was_cut_until_one_is_read_whole() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    fixture.az.world().listing_stops_after = Some(1);
    sign_in(&mut fixture, &json!({})).await?;
    let tenants = fixture
        .app
        .result("targets", json!({"level": "tenant"}))
        .await?;
    assert_valid("targetsResult", &tenants)?;
    assert_eq!(tenants.get("more"), Some(&json!(true)));
    let subs = fixture
        .app
        .result(
            "targets",
            json!({"level": "subscription", "parent": FABRIKAM}),
        )
        .await?;
    assert_eq!(subs.get("more"), None);

    let failed = runbooks_plugin_transport::PluginError::new(
        ErrorKind::Network,
        "Azure could not be reached",
    );
    for (stops_after, error, more) in [
        (Some(1), None, Some(json!(true))),
        (None, Some(failed), Some(json!(true))),
        (None, None, None),
    ] {
        {
            let mut world = fixture.az.world();
            world.listing_stops_after = stops_after;
            world.listing_error = error;
        }
        fixture
            .app
            .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
            .await?;
        fixture.app.receive().await?;
        let signed_in = fixture.app.receive().await?;
        assert_eq!(at(&signed_in, "/result"), json!({}), "{signed_in}");
        let tenants = fixture
            .app
            .result("targets", json!({"level": "tenant"}))
            .await?;
        assert_eq!(tenants.get("more"), more.as_ref(), "{stops_after:?}");
    }
    Ok(())
}

/// A sign-in that could not read Azure's tenant list says nothing was cut.
#[tokio::test]
async fn targets_cuts_nothing_without_a_tenant_list() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    fixture.az.world().listing_error = Some(runbooks_plugin_transport::PluginError::new(
        ErrorKind::Network,
        "Azure could not be reached",
    ));
    sign_in(&mut fixture, &json!({})).await?;
    let tenants = fixture
        .app
        .result("targets", json!({"level": "tenant"}))
        .await?;
    assert_eq!(tenants.get("more"), None, "{tenants}");
    Ok(())
}

/// Under a tenant pin, targets cuts nothing: the sign-in sees the pinned
/// tenant even past where Azure's list stopped.
#[tokio::test]
async fn targets_cuts_nothing_under_a_tenant_pin() -> TestResult {
    for pinned in [CONTOSO, FABRIKAM] {
        let mut fixture = Fixture::new(World::two_tenants()?).await?;
        fixture.az.world().listing_stops_after = Some(1);
        sign_in(&mut fixture, &json!({"tenant": pinned})).await?;
        let tenants = fixture
            .app
            .result("targets", json!({"level": "tenant"}))
            .await?;
        assert_eq!(at(&tenants, "/targets/0/id"), pinned, "{tenants}");
        assert_eq!(tenants.get("more"), None, "{tenants}");
    }
    Ok(())
}

/// signInTo keeps the choice when az had no default before it, and when
/// setting the default back fails: env sets it before a run, and fails
/// while it can't.
#[tokio::test]
async fn sign_in_to_keeps_the_choice_with_no_default_or_a_failed_put_back() -> TestResult {
    for set_fails in [true, false] {
        let mut fixture = Fixture::new(World::two_tenants()?).await?;
        sign_in(&mut fixture, &json!({})).await?;
        let chosen = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
        fixture.app.result("select", chosen).await?;
        if set_fails {
            fixture.az.world().set_error = Some(runbooks_plugin_transport::PluginError::new(
                ErrorKind::Internal,
                "az account set failed",
            ));
        } else {
            fixture.az.world().default = None;
        }

        let id = fixture
            .app
            .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
            .await?;
        fixture.app.receive().await?;
        let response = fixture.app.receive().await?;
        assert_eq!(at(&response, "/id"), id);
        assert_eq!(at(&response, "/result"), json!({}), "{response}");
        if set_fails {
            let env = fixture.app.call("env", json!({})).await?;
            assert_eq!(error_kind(&env), Some("internal"), "{env}");
            fixture.az.world().set_error = None;
        }
        let env = fixture.env().await?;
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
        assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
    }
    Ok(())
}

/// A choice sets az's default, and a signInTo that moves it puts it back.
/// env sets it only when it may have moved since.
#[tokio::test]
async fn env_sets_azs_default_only_when_it_may_have_moved() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let sets = |fixture: &Fixture| {
        let world = fixture.az.world();
        let set = |call: &&Call| matches!(call, Call::SetSubscription { .. });
        world.calls.iter().filter(set).count()
    };
    let chosen = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    fixture.app.result("select", chosen).await?;
    let after_select = sets(&fixture);
    fixture.env().await?;
    assert_eq!(sets(&fixture), after_select, "env after a choice");

    let id = fixture
        .app
        .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert_eq!(sets(&fixture), after_select + 1, "signInTo puts it back");
    fixture.env().await?;
    fixture.env().await?;
    assert_eq!(sets(&fixture), after_select + 1, "env after a put-back");
    Ok(())
}

/// A signInTo the app stops waiting for, here at its time limit, keeps the
/// choice: env puts back the default its login moved.
#[tokio::test]
async fn a_dropped_sign_in_to_keeps_the_choice() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let mut app = App::start(AzurePlugin::new(host([]), az.clone(), now))?;
    let mut limits = runbooks_limits();
    // The transport answers timedOut a second before the limit.
    limits
        .as_object_mut()
        .ok_or("limits")?
        .insert("signInTo".to_owned(), json!(1_100));
    let state_dir = state.path().to_str().ok_or("not UTF-8")?;
    app.result(
        "configure",
        json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": state_dir, "callTimeoutsMillis": limits, "settings": {}}),
    )
    .await?;
    app.request(
        "signIn",
        sign_in_params("device_code", &json!({}), &json!({})),
    )
    .await?;
    app.receive().await?;
    app.receive().await?;
    let chosen = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
    app.result("select", chosen).await?;

    az.world().login_hangs = true;
    app.request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
        .await?;
    app.receive().await?;
    let dropped = app.receive().await?;
    assert_eq!(error_kind(&dropped), Some("timedOut"), "{dropped}");
    assert_eq!(az.world().default.as_deref(), Some(SHARED));
    let env = app.result("env", json!({})).await?;
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
    assert_eq!(az.world().default.as_deref(), Some(DEV));
    Ok(())
}

/// A failed signInTo keeps the choice, and puts back a default its login
/// moved. env fails with the reason while the default can't be put back.
#[tokio::test]
async fn a_failed_sign_in_to_puts_back_a_default_its_login_moved() -> TestResult {
    let moved = || Left::Default(FABRIKAM.to_owned());
    let set_error =
        runbooks_plugin_transport::PluginError::new(ErrorKind::Internal, "az account set failed");
    for (left, set_error, default_before, refused) in [
        (moved(), None, Some(DEV), None),
        (moved(), Some(set_error), Some(DEV), Some("internal")),
        (moved(), None, None, None),
        (Left::NoProfile, None, Some(DEV), Some("notSignedIn")),
    ] {
        let mut fixture = Fixture::new(World::two_tenants()?).await?;
        sign_in(&mut fixture, &json!({})).await?;
        let chosen = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
        fixture.app.result("select", chosen).await?;
        {
            let mut world = fixture.az.world();
            world.login_error = Some(runbooks_plugin_transport::PluginError::new(
                ErrorKind::AccessDenied,
                "AADSTS50126: Error validating credentials.",
            ));
            world.failed_login_leaves = Some(left);
            world.set_error = set_error;
            world.default = default_before.map(str::to_owned);
        }

        let signed_in_to = json!({"level": "tenant", "id": FABRIKAM});
        let response = fixture.app.call("signInTo", signed_in_to).await?;
        assert_eq!(error_kind(&response), Some("accessDenied"), "{response}");
        if refused.is_none() {
            assert_eq!(fixture.az.world().default.as_deref(), Some(DEV));
        }
        let env = fixture.app.call("env", json!({})).await?;
        if let Some(kind) = refused {
            assert_eq!(error_kind(&env), Some(kind), "{env}");
        } else {
            assert_eq!(
                env_value(&at(&env, "/result"), "AZURE_SUBSCRIPTION_ID"),
                Some(DEV)
            );
        }
    }
    Ok(())
}

/// signInTo reads the sign-in's tenants and subscriptions afresh, and keeps
/// the tenant list it had when Azure's fails.
#[tokio::test]
async fn sign_in_to_reads_tenants_and_subscriptions_afresh() -> TestResult {
    for listing_fails in [false, true] {
        let mut world = World::two_tenants()?;
        let fabrikam = tenant_id(FABRIKAM)?;
        let (theirs, ours) = world
            .accounts
            .subscriptions
            .drain(..)
            .partition(|subscription| subscription.tenant_id == fabrikam);
        world.accounts.subscriptions = ours;
        world.accounts.defaults.remove(&fabrikam);
        let listed = world.listed.clone();
        world.listed.retain(|tenant| tenant.id != fabrikam);
        let mut fixture = Fixture::new(world).await?;
        sign_in(&mut fixture, &json!({})).await?;
        let listing_error = listing_fails.then(|| {
            runbooks_plugin_transport::PluginError::new(
                ErrorKind::Network,
                "Azure could not be reached",
            )
        });
        {
            let mut world = fixture.az.world();
            world.accounts.subscriptions.extend::<Vec<_>>(theirs);
            world.listed = listed;
            world.listing_error = listing_error;
        }

        fixture
            .app
            .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
            .await?;
        fixture.app.receive().await?;
        let signed_in = fixture.app.receive().await?;
        assert_eq!(at(&signed_in, "/result"), json!({}), "{signed_in}");
        let tenants = fixture
            .app
            .result("targets", json!({"level": "tenant"}))
            .await?;
        let name = if listing_fails { FABRIKAM } else { "Fabrikam" };
        assert_eq!(
            at(&tenants, "/targets"),
            json!([{"id": CONTOSO, "name": "Contoso"}, {"id": FABRIKAM, "name": name}])
        );
        let chosen = json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}});
        fixture.app.result("select", chosen).await?;
    }
    Ok(())
}

/// A browser sign-in signs in to another tenant through the browser too.
#[tokio::test]
async fn sign_in_to_follows_the_sign_ins_method() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    fixture
        .app
        .request("signIn", sign_in_params("cli", &json!({}), &json!({})))
        .await?;
    fixture.app.receive().await?;
    fixture.app.receive().await?;
    let id = fixture
        .app
        .request("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/result"), json!({}), "{response}");
    assert_eq!(at(&response, "/id"), id);
    let calls = fixture.az.world().calls.clone();
    assert!(
        calls.iter().any(|call| matches!(
            call,
            Call::Login { how: Interactive::Browser, tenant: Some(t), .. } if t == FABRIKAM
        )),
        "{calls:?}"
    );
    Ok(())
}

#[tokio::test]
async fn sign_in_to_refuses_what_it_cannot_sign_in_to() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let fabrikam = json!({"level": "tenant", "id": FABRIKAM});
    let response = fixture.app.call("signInTo", fabrikam).await?;
    assert_eq!(error_kind(&response), Some("notSignedIn"), "{response}");
    sign_in(&mut fixture, &json!({})).await?;
    for params in [
        json!({"level": "subscription", "id": SHARED}),
        json!({"level": "tenant", "id": "not a tenant"}),
    ] {
        let response = fixture.app.call("signInTo", params.clone()).await?;
        assert_eq!(error_kind(&response), Some("invalidParams"), "{params}");
    }
    Ok(())
}

#[tokio::test]
async fn reach_and_sign_in_to_take_a_tenant_domain() -> TestResult {
    const DOMAIN: &str = "fabrikam.onmicrosoft.com";
    let mut world = World::two_tenants()?;
    world
        .domains
        .insert(DOMAIN.to_owned(), tenant_id(FABRIKAM)?);
    world
        .refusals
        .insert(tenant_id(FABRIKAM)?, Refusal::NeedsMfa);
    let mut fixture = Fixture::new(world).await?;
    sign_in(&mut fixture, &json!({})).await?;
    let first = |reached: &Value| {
        ["/id", "/name", "/status"].map(|field| at(reached, &format!("/targets/0{field}")))
    };
    assert_eq!(
        first(&reach(&mut fixture, json!([DOMAIN])).await?),
        [json!(DOMAIN), Value::Null, json!("needsMfa")]
    );

    let id = fixture
        .app
        .request("signInTo", json!({"level": "tenant", "id": DOMAIN}))
        .await?;
    fixture.app.receive().await?;
    let response = fixture.app.receive().await?;
    assert_eq!(at(&response, "/id"), id);
    assert!(response.get("result").is_some(), "{response}");
    assert_eq!(
        first(&reach(&mut fixture, json!([DOMAIN])).await?),
        [json!(DOMAIN), json!("Fabrikam"), json!("reachable")]
    );
    Ok(())
}

async fn reach(fixture: &mut Fixture, ids: Value) -> Result<Value, Box<dyn Error>> {
    let params = json!({"level": "tenant", "ids": ids});
    let result = fixture.app.result("reach", params).await?;
    assert_valid("reachResult", &result)?;
    Ok(result)
}

#[tokio::test]
async fn reach_refuses_what_it_cannot_check() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    let tenant = json!({"level": "tenant", "ids": [CONTOSO]});
    let response = fixture.app.call("reach", tenant.clone()).await?;
    assert_eq!(error_kind(&response), Some("notSignedIn"), "{response}");
    sign_in(&mut fixture, &json!({})).await?;
    // The schema's reachParams allow at most 100 ids of 256 characters.
    for params in [
        json!({"level": "subscription", "ids": [PROD]}),
        json!({"level": "tenant", "ids": vec![CONTOSO; 101]}),
        json!({"level": "tenant", "ids": [CONTOSO, "a".repeat(257)]}),
    ] {
        let response = fixture.app.call("reach", params.clone()).await?;
        assert_eq!(error_kind(&response), Some("invalidParams"), "{params}");
    }
    reach(&mut fixture, json!(vec![CONTOSO; 100])).await?;
    reach(&mut fixture, json!([CONTOSO, "é".repeat(256)])).await?;
    Ok(())
}

/// A tenant that wants MFA or a new sign-in needs a sign-in to it. One the
/// person can't use is denied.
#[tokio::test]
async fn a_tenant_that_refuses_a_token_says_whether_a_sign_in_fixes_it() -> TestResult {
    for (refusal, kind) in [
        (Refusal::NeedsMfa, "interactionRequired"),
        (Refusal::NeedsSignIn, "interactionRequired"),
        (Refusal::NoAccess, "accessDenied"),
    ] {
        let mut world = World::two_tenants()?;
        world.refusals.insert(tenant_id(FABRIKAM)?, refusal);
        let mut fixture = Fixture::new(world).await?;
        sign_in(&mut fixture, &json!({})).await?;
        let response = fixture
            .app
            .call(
                "select",
                json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}}),
            )
            .await?;
        assert_eq!(error_kind(&response), Some(kind), "{refusal:?}: {response}");
        if kind == "interactionRequired" {
            assert_eq!(
                at(&response, "/error/data"),
                json!({"kind": kind, "level": "tenant", "id": FABRIKAM, "name": "Fabrikam"})
            );
        }
    }
    Ok(())
}

/// A tenant-level sign-in has nothing to choose: it is ready with no
/// subscription, and a bare az uses the tenant-level account.
#[tokio::test]
async fn a_tenant_with_no_subscription_signs_in_with_none() -> TestResult {
    let mut world = World::one_subscription()?;
    world.accounts.subscriptions.clear();
    world
        .accounts
        .defaults
        .insert(tenant_id(CONTOSO)?, subscription_id(CONTOSO)?);
    let mut fixture = Fixture::new(world).await?;
    let identity = sign_in(&mut fixture, &json!({})).await?;
    assert_valid("signInResult", &identity)?;
    assert_eq!(
        at(&identity, "/targets"),
        json!({"tenant": {"id": CONTOSO, "name": "Contoso"}, "subscription": null})
    );
    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), None);
    assert_eq!(fixture.az.world().default.as_deref(), Some(CONTOSO));
    Ok(())
}

/// The tenant the sign-in's token is for needs no account in the profile.
#[tokio::test]
async fn the_signed_in_tenant_needs_no_account_in_the_profile() -> TestResult {
    let mut world = World::one_subscription()?;
    world.accounts.subscriptions.clear();
    world.accounts.defaults.clear();
    let mut fixture = Fixture::new(world).await?;
    let identity = sign_in(&mut fixture, &json!({})).await?;
    assert_eq!(
        at(&identity, "/targets"),
        json!({"tenant": {"id": CONTOSO, "name": "Contoso"}, "subscription": null})
    );
    assert_eq!(fixture.az.world().default, None);
    Ok(())
}

/// A subscription-scope role holds nowhere when no subscription is chosen,
/// whichever account az defaults to.
#[tokio::test]
async fn a_tenant_level_choice_holds_no_subscription_role() -> TestResult {
    let mut world = World::one_subscription()?;
    world.grant(&format!("/subscriptions/{PROD}"), "Reader");
    let mut fixture = Fixture::new(world).await?;
    let params = json!({"method": "device_code", "fields": {}, "pins": {},
                        "requirements": [{"kind": "roles", "roles": [{"role": "reader"}]}]});
    fixture.app.request("signIn", params).await?;
    fixture.app.receive().await?;
    fixture.app.receive().await?;
    let response = fixture
        .app
        .call(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": null}}),
        )
        .await?;
    assert_eq!(
        error_kind(&response),
        Some("requirementNotMet"),
        "{response}"
    );
    Ok(())
}

#[tokio::test]
async fn select_and_targets_refuse_what_the_sign_in_cannot_see() -> TestResult {
    let mut fixture = Fixture::new(World::two_tenants()?).await?;
    for (method, params) in [
        ("targets", json!({"level": "tenant"})),
        ("select", json!({"targets": {"tenant": "none-chosen"}})),
        (
            "select",
            json!({"targets": {"subscription": "none-chosen"}}),
        ),
    ] {
        let before = fixture.app.call(method, params.clone()).await?;
        assert_eq!(
            error_kind(&before),
            Some("notSignedIn"),
            "{method} {params}: {before}"
        );
    }
    sign_in(&mut fixture, &json!({})).await?;
    for (method, params) in [
        (
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": SHARED}}),
        ),
        ("select", json!({"targets": {"subscription": PROD}})),
        ("select", json!({"targets": {"tenant": CONTOSO}})),
        (
            "select",
            json!({"targets": {"tenant": CONTOSO, "role": "dev"}}),
        ),
        ("targets", json!({"level": "subscription"})),
        ("targets", json!({"level": "account"})),
    ] {
        let response = fixture.app.call(method, params.clone()).await?;
        assert_eq!(
            error_kind(&response),
            Some("invalidParams"),
            "{method} {params}: {response}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_new_sign_in_replaces_the_last_and_sign_out_clears_everything() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    fixture.log_in_locally()?;
    fixture.app.result("detect", cli_detect()).await?;
    let first = sign_in_dirs(fixture.state.path())?;
    sign_in(&mut fixture, &json!({})).await?;
    let second = sign_in_dirs(fixture.state.path())?;
    assert_eq!(second.len(), 1);
    assert_ne!(first, second);

    for _ in 0..2 {
        let signed_out = fixture.app.result("signOut", json!({})).await?;
        assert_eq!(signed_out, json!({}));
    }
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());
    assert!(fixture.local_dir().join("msal_token_cache.json").exists());
    let env = fixture.app.call("env", json!({})).await?;
    assert_eq!(error_kind(&env), Some("notSignedIn"));
    Ok(())
}

/// A call that signs in: its method and params.
type SignInCall = (&'static str, Value);

/// A login with Dev chosen, then one with Prod: by signIn then detect, and
/// by detect then signIn.
fn dev_then_prod_logins() -> [[SignInCall; 2]; 2] {
    let detect = |subscription| {
        let cli = json!([{"kind": "named", "name": "cli"}]);
        let pins = json!({"subscription": subscription});
        ("detect", detect_params(&cli, &pins, &json!([])))
    };
    let sign_in = |subscription| {
        let fields = json!({"clientId": CLIENT, "tenantId": CONTOSO, "clientSecret": "fake"});
        let pins = json!({"subscription": subscription});
        (
            "signIn",
            sign_in_params("service_principal", &fields, &pins),
        )
    };
    [[sign_in(DEV), detect(PROD)], [detect(DEV), sign_in(PROD)]]
}

#[tokio::test]
async fn a_new_login_replaces_one_whose_folder_cannot_be_deleted() -> TestResult {
    let [_, [held, _]] = dev_then_prod_logins();
    let pins = json!({"subscription": PROD});
    let device_code = ("signIn", sign_in_params("device_code", &json!({}), &pins));
    for [(held, held_params), (method, params)] in dev_then_prod_logins()
        .into_iter()
        .chain([[held, device_code]])
    {
        let mut fixture = Fixture::new(World::service_principal()?).await?;
        fixture.log_in_locally()?;
        fixture.app.result(held, held_params).await?;
        let before = fixture.env().await?;
        let folder = env_value(&before, "AZURE_CONFIG_DIR").ok_or("no AZURE_CONFIG_DIR")?;
        // On every system, and for root too, deleting a folder fails on a file.
        fs::remove_dir_all(folder)?;
        fs::write(folder, "")?;

        let id = fixture.app.request(method, params).await?;
        let mut response = fixture.app.receive().await?;
        if at(&response, "/id").is_null() {
            response = fixture.app.receive().await?;
        }
        assert_eq!(at(&response, "/id"), id, "{response}");
        assert_eq!(error_kind(&response), None, "{response}");
        let after = fixture.env().await?;
        assert_eq!(
            env_value(&after, "AZURE_SUBSCRIPTION_ID"),
            Some(PROD),
            "{method}"
        );
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn env_answers_the_held_login_while_a_detect_in_a_new_folder_runs_az() -> TestResult {
    let vars = [
        ("ARM_CLIENT_ID", CLIENT),
        ("ARM_TENANT_ID", CONTOSO),
        ("ARM_CLIENT_SECRET", "fake"),
    ];
    let [[(held, held_params), copied_login], _] = dev_then_prod_logins();
    let (env, pins) = (json!([{"kind": "env"}]), json!({"subscription": PROD}));
    let service_principal = ("detect", detect_params(&env, &pins, &json!([])));
    for (method, params) in [copied_login, service_principal] {
        let world = World::service_principal()?;
        let mut fixture = Fixture::with_env(world, &vars, REACH_WITHIN).await?;
        fixture.log_in_locally()?;
        fixture.app.result(held, held_params.clone()).await?;

        let (go_on, sent) = oneshot::channel();
        fixture.az.world().after_move = Some(AfterMove::Waits(sent));
        let detect = fixture.app.request(method, params).await?;
        fixture.az.wait_for_default(PROD).await?;
        let env = fixture.env().await?;
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));

        go_on.send(()).map_err(|()| "the detect was not waiting")?;
        let found = fixture.app.receive().await?;
        assert_eq!(at(&found, "/id"), detect, "{found}");
        let env = fixture.env().await?;
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(PROD));
    }
    Ok(())
}

/// The runtime has one thread for file operations, so the delete waits for
/// as long as the test keeps that thread.
#[test]
fn a_call_cut_off_while_it_deletes_the_old_folder_leaves_no_login() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()?;
    runtime.block_on(async {
        for [(held, held_params), (method, params)] in dev_then_prod_logins() {
            let (state, home) = (tempfile::tempdir()?, tempfile::tempdir()?);
            fs::write(home.path().join("azureProfile.json"), "{}")?;
            let az = FakeAz::new(World::service_principal()?);
            let host = host([("AZURE_CONFIG_DIR".into(), home.path().into())]);
            let mut app = App::start(AzurePlugin::new(host, az.clone(), now))?;
            app.configure_with_limit(state.path(), method, 3_000)
                .await?;
            app.result(held, held_params).await?;

            let (finish, finished) = oneshot::channel();
            az.world().after_move = Some(AfterMove::Waits(finished));
            app.request(method, params).await?;
            az.wait_for_default(PROD).await?;
            // The thread is free again once `_keep` drops.
            let (_keep, kept) = mpsc::channel::<()>();
            let _thread = spawn_blocking(move || kept.recv());
            finish
                .send(())
                .map_err(|()| format!("{method} was cut off before the delete"))?;

            let response = app.receive().await?;
            assert_eq!(error_kind(&response), Some("timedOut"), "{response}");
            let env = app.call("env", json!({})).await?;
            assert_eq!(error_kind(&env), Some("notSignedIn"), "{method}: {env}");
        }
        Ok(())
    })
}

#[tokio::test]
async fn bad_params_are_refused_before_anything_runs() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    for (method, params, kind, mentions) in [
        (
            "signIn",
            sign_in_params("password", &json!({}), &json!({})),
            "invalidParams",
            "method password",
        ),
        (
            "signIn",
            sign_in_params("cli", &json!({"tenantId": "-x"}), &json!({})),
            "invalidParams",
            "fields.tenantId",
        ),
        (
            "signIn",
            sign_in_params("device_code", &json!({"noSuchField": "x"}), &json!({})),
            "invalidParams",
            "noSuchField",
        ),
        (
            "signIn",
            sign_in_params("device_code", &json!({"SENTINEL VALUE": "x"}), &json!({})),
            "invalidParams",
            "(a name that is not an identifier)",
        ),
        (
            "signIn",
            sign_in_params(
                "service_principal",
                &json!({"clientId": "00000000-0000-0000-0000-000000000001",
                    "tenantId": CONTOSO, "clientSecret": "s", "noSuchField": "x"}),
                &json!({}),
            ),
            "invalidParams",
            "noSuchField",
        ),
        (
            "signIn",
            sign_in_params(
                "cli",
                &json!({"tenantId": FABRIKAM}),
                &json!({"tenant": CONTOSO}),
            ),
            "pinMismatch",
            FABRIKAM,
        ),
        (
            "detect",
            detect_params(&json!([]), &json!({"account": "1"}), &json!([])),
            "invalidParams",
            "no level account",
        ),
        (
            "detect",
            detect_params(
                &json!([{"kind": "named", "name": "adc"}]),
                &json!({}),
                &json!([]),
            ),
            "invalidParams",
            "adc",
        ),
    ] {
        let response = fixture.app.call(method, params).await?;
        assert_eq!(error_kind(&response), Some(kind), "{response}");
        let message = error_message(&response).unwrap_or_default();
        assert!(message.contains(mentions), "{mentions} in {message}");
        assert!(!message.contains("SENTINEL"), "{message}");
    }
    assert_eq!(fixture.calls(), Vec::<Call>::new());
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());
    Ok(())
}

/// Without the person's extension directory, the copy uses its own, not a
/// directory that isn't there.
#[tokio::test]
async fn detect_without_local_extensions_gives_the_copy_its_own() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    fixture.log_in_locally_without_extensions()?;
    let detected = fixture.app.result("detect", cli_detect()).await?;
    assert_eq!(at(&detected, "/found"), true, "{detected}");
    let env = fixture.env().await?;
    let config = PathBuf::from(env_value(&env, "AZURE_CONFIG_DIR").ok_or("no config dir")?);
    assert_eq!(
        env_value(&env, "AZURE_EXTENSION_DIR").map(PathBuf::from),
        Some(config.join("cliextensions"))
    );
    Ok(())
}

/// Neither shows a proxy password; the plugin shows only whether it is
/// configured.
#[test]
fn debug_shows_no_proxy_password_and_only_whether_configured() -> TestResult {
    let network = runbooks_credential_azure::Network {
        ca_bundle_file: Some(PathBuf::from("/etc/ca.pem")),
        proxy: Some("http://user:hunter2@proxy.example:8080".to_owned()),
    };
    assert_eq!(
        format!("{network:?}"),
        r#"Network { ca_bundle_file: Some("/etc/ca.pem"), proxy: Some("<set>") }"#
    );
    let plugin = AzurePlugin::new(host([]), FakeAz::new(World::one_subscription()?), now);
    assert_eq!(
        format!("{plugin:?}"),
        "AzurePlugin { configured: false, .. }"
    );
    Ok(())
}

#[tokio::test]
async fn configure_again_with_another_state_dir_is_refused() -> TestResult {
    let mut fixture = Fixture::new(World::one_subscription()?).await?;
    fixture.app.configure(fixture.state.path()).await?;
    let other = tempfile::tempdir()?;
    let other = other.path().to_str().ok_or("not UTF-8")?;
    let response = fixture
        .app
        .call(
            "configure",
            json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": other, "callTimeoutsMillis": runbooks_limits()}),
        )
        .await?;
    assert_eq!(error_kind(&response), Some("invalidParams"), "{response}");
    let relative = fixture
        .app
        .call(
            "configure",
            json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": "state", "callTimeoutsMillis": runbooks_limits()}),
        )
        .await?;
    assert_eq!(error_kind(&relative), Some("invalidParams"), "{relative}");
    Ok(())
}

#[tokio::test]
async fn configure_takes_only_a_cloud_azure_names() -> TestResult {
    let state = tempfile::tempdir()?;
    let mut app = App::start(AzurePlugin::new(
        host([]),
        FakeAz::new(World::one_subscription()?),
        now,
    ))?;
    for settings in [
        json!({"defaultRegion": "eastus"}),
        json!({"cloud": "china"}),
        json!({"cloud": "AzureUSGovernment"}),
        json!({"cloud": ""}),
    ] {
        let response = app
            .call("configure", configure_params(state.path(), &settings)?)
            .await?;
        assert_eq!(error_kind(&response), Some("invalidParams"), "{response}");
        assert!(
            error_message(&response).is_some_and(|message| message.contains("cloud")),
            "{response}"
        );
    }
    let detect = app.call("detect", cli_detect()).await?;
    assert_eq!(error_kind(&detect), Some("notConfigured"), "{detect}");

    let government = configure_params(state.path(), &json!({"cloud": "usgovernment"}))?;
    app.result("configure", government.clone()).await?;
    app.result("configure", government).await?;
    for other in [json!({}), json!({"cloud": "public"})] {
        let again = app
            .call("configure", configure_params(state.path(), &other)?)
            .await?;
        assert_eq!(error_kind(&again), Some("invalidParams"), "{again}");
    }
    Ok(())
}

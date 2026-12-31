//! A resumed session: after the app restarts, a new plugin process with the
//! block's own stateDir detects from the values its `env` gave before, from
//! the block's own id.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::Duration;

use runbooks_credential_azure::AzurePlugin;
use runbooks_credential_azure::az::Tenant;
use runbooks_credential_azure::service_principal::{Credential, FederatedToken, Secret};
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::DisplayName;
use runbooks_plugin_transport::PluginError;
use serde_json::{Map, Value, json};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout};

use crate::fake_az::{
    AfterMove, CLIENT, CONTOSO, Call, DEV, FABRIKAM, FakeAz, PROD, SHARED, World, tenant_id,
};
use crate::protocol::home_without_an_account;
use crate::service_principal::{FEDERATED_TOKEN, OIDC_FILE};
use crate::support::{
    App, SETTLED, TestResult, at, configure_params, detect_params, env_value, error_kind, host,
    now, sign_in_dirs, sign_in_params,
};

const BLOCK: &str = "azure-auth";

async fn start(az: &FakeAz, state: &Path) -> Result<App, Box<dyn Error>> {
    let mut app = App::start(AzurePlugin::new(host([]), az.clone(), now))?;
    app.configure(state).await?;
    Ok(app)
}

/// `env`'s values by name, as the engine saves them.
fn saved(env: &Value) -> Result<Map<String, Value>, Box<dyn Error>> {
    let mut values = Map::new();
    for value in env["values"].as_array().ok_or("no values")? {
        let name = value["name"].as_str().ok_or("no name")?;
        values.insert(name.to_owned(), value["value"].clone());
    }
    Ok(values)
}

fn own_values(values: &Map<String, Value>, pins: &Value) -> Value {
    detect_params(
        &json!([{"kind": "values", "from": BLOCK, "values": values}]),
        pins,
        &json!([]),
    )
}

/// `env`'s values after a browser sign-in and `select` of `targets`.
async fn chose(
    az: &FakeAz,
    state: &Path,
    targets: Value,
) -> Result<Map<String, Value>, Box<dyn Error>> {
    let mut app = start(az, state).await?;
    app.request("signIn", sign_in_params("cli", &json!({}), &json!({})))
        .await?;
    app.receive().await?;
    app.receive().await?;
    app.result("select", json!({"targets": targets})).await?;
    let values = saved(&app.result("env", json!({})).await?)?;
    app.close().await?;
    Ok(values)
}

/// The params of two detects from the block's own values: one for its
/// choice of Dev, and one for Shared instead.
async fn own_dev_and_shared(az: &FakeAz, state: &Path) -> Result<(Value, Value), Box<dyn Error>> {
    let targets = json!({"tenant": CONTOSO, "subscription": DEV});
    let dev = chose(az, state, targets).await?;
    let mut shared = dev.clone();
    shared.insert("AZURE_TENANT_ID".to_owned(), json!(FABRIKAM));
    shared.insert("AZURE_SUBSCRIPTION_ID".to_owned(), json!(SHARED));
    let pins = json!({});
    Ok((own_values(&dev, &pins), own_values(&shared, &pins)))
}

/// Asserts an `env` response is wholly Dev or wholly Shared, whichever is
/// az's default.
fn assert_names_azs_default(response: &Value, az: &FakeAz) {
    let env = at(response, "/result");
    let tenant = env_value(&env, "AZURE_TENANT_ID");
    let subscription = env_value(&env, "AZURE_SUBSCRIPTION_ID");
    assert!(
        matches!(
            (tenant, subscription),
            (Some(CONTOSO), Some(DEV)) | (Some(FABRIKAM), Some(SHARED))
        ),
        "{response}"
    );
    assert_eq!(
        subscription,
        az.world().default.as_deref(),
        "env's subscription and az's default"
    );
}

/// A sign-in that stopped with az's default on another tenant, as a
/// signInTo stopped after its login, resumes with the chosen account az's
/// default in the folder its runs use.
#[tokio::test]
async fn a_resumed_choice_is_azs_default_again() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": CONTOSO, "subscription": DEV}),
    )
    .await?;
    az.world().default = Some(SHARED.to_owned());

    let mut resumed = start(&az, state.path()).await?;
    resumed
        .result("detect", own_values(&values, &json!({})))
        .await?;
    let env = saved(&resumed.result("env", json!({})).await?)?;
    let runs_use = env
        .get("AZURE_CONFIG_DIR")
        .and_then(Value::as_str)
        .ok_or("no AZURE_CONFIG_DIR")?;
    let (default, last_set) = {
        let world = az.world();
        let last_set = world
            .calls
            .iter()
            .rev()
            .find(|call| matches!(call, Call::SetSubscription { .. }))
            .cloned();
        (world.default.clone(), last_set)
    };
    assert_eq!(default.as_deref(), Some(DEV));
    assert!(
        matches!(
            &last_set,
            Some(Call::SetSubscription { config, subscription })
                if config == Path::new(runs_use) && subscription == DEV
        ),
        "{last_set:?}"
    );
    Ok(())
}

/// A resumed choice is the person's, so they may choose again.
#[tokio::test]
async fn a_resumed_choice_can_be_changed() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": CONTOSO, "subscription": PROD}),
    )
    .await?;

    let mut resumed = start(&az, state.path()).await?;
    let found = resumed
        .result("detect", own_values(&values, &json!({})))
        .await?;
    assert_eq!(at(&found, "/identity/targets/subscription/id"), PROD);
    let tenants = resumed
        .result("targets", json!({"level": "tenant"}))
        .await?;
    assert_eq!(
        at(&tenants, "/targets"),
        json!([{"id": CONTOSO, "name": "Contoso"}, {"id": FABRIKAM, "name": "Fabrikam"}])
    );
    let selected = resumed
        .result(
            "select",
            json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}}),
        )
        .await?;
    assert_eq!(at(&selected, "/targets/subscription/id"), SHARED);
    Ok(())
}

#[tokio::test]
async fn a_resumed_tenant_level_choice_keeps_no_subscription() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::one_subscription()?);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": CONTOSO, "subscription": null}),
    )
    .await?;

    let mut resumed = start(&az, state.path()).await?;
    let found = resumed
        .result("detect", own_values(&values, &json!({})))
        .await?;
    assert_eq!(
        at(&found, "/identity/targets"),
        json!({"tenant": {"id": CONTOSO, "name": "Contoso"}, "subscription": null})
    );
    Ok(())
}

/// A saved choice that can't be made again, a tenant the profile holds no
/// account in or a subscription that isn't an id, leaves the choice open.
#[tokio::test]
async fn a_resumed_choice_that_cannot_be_made_gives_way() -> TestResult {
    let state = tempfile::tempdir()?;
    let mut world = World::one_subscription()?;
    world.listed.push(Tenant {
        id: tenant_id(FABRIKAM)?,
        display_name: DisplayName::new("Fabrikam"),
        domain: None,
    });
    let az = FakeAz::new(world);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": CONTOSO, "subscription": PROD}),
    )
    .await?;

    for (tenant, subscription) in [(FABRIKAM, None), (CONTOSO, Some("not-an-id"))] {
        let mut changed = values.clone();
        changed.insert("AZURE_TENANT_ID".to_owned(), json!(tenant));
        changed.remove("AZURE_SUBSCRIPTION_ID");
        if let Some(id) = subscription {
            changed.insert("AZURE_SUBSCRIPTION_ID".to_owned(), json!(id));
        }
        let mut resumed = start(&az, state.path()).await?;
        let found = resumed
            .call("detect", own_values(&changed, &json!({})))
            .await?;
        assert_eq!(
            at(&found, "/result/identity/targets"),
            json!({}),
            "{tenant} {subscription:?}: {found}"
        );
        resumed.close().await?;
    }
    Ok(())
}

/// A saved choice the block's pins rule out gives way to what they choose.
#[tokio::test]
async fn a_resumed_choice_outside_the_pins_gives_way_to_them() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": FABRIKAM, "subscription": SHARED}),
    )
    .await?;

    let mut resumed = start(&az, state.path()).await?;
    let found = resumed
        .result("detect", own_values(&values, &json!({"subscription": DEV})))
        .await?;
    assert_eq!(at(&found, "/identity/targets/tenant/id"), CONTOSO);
    assert_eq!(at(&found, "/identity/targets/subscription/id"), DEV);
    Ok(())
}

#[tokio::test]
async fn a_block_pin_still_binds_a_resumed_session() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": CONTOSO, "subscription": PROD}),
    )
    .await?;

    let mut resumed = start(&az, state.path()).await?;
    resumed
        .result("detect", own_values(&values, &json!({"tenant": CONTOSO})))
        .await?;
    let response = resumed
        .call(
            "select",
            json!({"targets": {"tenant": FABRIKAM, "subscription": SHARED}}),
        )
        .await?;
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    Ok(())
}

/// Runbooks keeps a saved login a resume could not use, so the block's
/// directory stays for the next resume.
#[tokio::test]
async fn a_resume_that_fails_leaves_the_login_for_the_next() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::one_subscription()?);
    let values = chose(
        &az,
        state.path(),
        json!({"tenant": CONTOSO, "subscription": PROD}),
    )
    .await?;
    let mut resumed = start(&az, state.path()).await?;
    let pinned = own_values(&values, &json!({"tenant": FABRIKAM}));
    let response = resumed.call("detect", pinned).await?;
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    resumed.close().await?;

    let mut resumed = start(&az, state.path()).await?;
    let detected = resumed
        .result("detect", own_values(&values, &json!({})))
        .await?;
    assert_eq!(at(&detected, "/found"), true, "{detected}");
    resumed.close().await?;
    Ok(())
}

/// The browser sign-in's `az` config directory is under stateDir, which the
/// new process keeps.
#[tokio::test]
async fn a_new_process_takes_back_the_blocks_own_login() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::one_subscription()?);
    let mut app = start(&az, state.path()).await?;
    app.request("signIn", sign_in_params("cli", &json!({}), &json!({})))
        .await?;
    app.receive().await?;
    let response = app.receive().await?;
    let identity = response.get("result").ok_or("signIn failed")?.clone();
    let given = app.result("env", json!({})).await?;
    app.close().await?;

    let mut resumed = start(&az, state.path()).await?;
    let found = resumed
        .result("detect", own_values(&saved(&given)?, &json!({})))
        .await?;
    assert_eq!(at(&found, "/source"), BLOCK);
    for field in ["/principal", "/kind", "/method", "/targets"] {
        assert_eq!(
            at(&found, &format!("/identity{field}")),
            at(&identity, field),
            "{field}"
        );
    }
    let (mut before, mut after) = (
        saved(&given)?,
        saved(&resumed.result("env", json!({})).await?)?,
    );
    for dir in ["AZURE_CONFIG_DIR", "AZURE_EXTENSION_DIR"] {
        before.remove(dir);
        let path = after.remove(dir).ok_or(dir)?;
        let path = path.as_str().ok_or(dir)?;
        assert!(Path::new(path).starts_with(state.path()), "{dir}: {path}");
    }
    assert_eq!(after, before);
    assert_eq!(sign_in_dirs(state.path())?.len(), 1);

    let again = resumed
        .result("detect", own_values(&saved(&given)?, &json!({})))
        .await?;
    assert_eq!(at(&again, "/source"), BLOCK);
    assert_eq!(sign_in_dirs(state.path())?.len(), 1);
    Ok(())
}

/// Paused time stands still unless a call waits.
#[tokio::test(start_paused = true)]
async fn a_sign_out_right_after_configure_in_a_new_process_empties_the_state_folder_at_once()
-> TestResult {
    let state = tempfile::tempdir()?;
    let earlier = FakeAz::new(World::one_subscription()?);
    let targets = json!({"tenant": CONTOSO, "subscription": PROD});
    chose(&earlier, state.path(), targets).await?;
    assert_eq!(sign_in_dirs(state.path())?.len(), 1);

    let az = FakeAz::new(World::one_subscription()?);
    let mut app = start(&az, state.path()).await?;
    let sent = Instant::now();
    app.result("signOut", json!({})).await?;
    assert_eq!(sent.elapsed(), Duration::ZERO);
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    assert_eq!(az.world().calls, Vec::new());
    assert_eq!(az.world().most_tokens_running, 0);
    Ok(())
}

/// az can move its default before it fails or is cut off.
#[tokio::test(start_paused = true)]
async fn after_a_detect_from_own_values_that_answers_an_error_env_and_azs_default_are_the_held_choice()
-> TestResult {
    let failed = PluginError::new(ErrorKind::Internal, "az account set failed");
    let (_unsent, sent) = oneshot::channel();
    for (after_move, kind) in [
        (AfterMove::Fails(failed), "internal"),
        (AfterMove::Waits(sent), "timedOut"),
    ] {
        let state = tempfile::tempdir()?;
        let az = FakeAz::new(World::two_tenants()?);
        let (dev, shared) = own_dev_and_shared(&az, state.path()).await?;
        let mut app = App::start(AzurePlugin::new(host([]), az.clone(), now))?;
        app.configure_with_limit(state.path(), "detect", 1_100)
            .await?;
        app.result("detect", dev).await?;

        az.world().after_move = Some(after_move);
        let response = app.call("detect", shared).await?;
        assert_eq!(error_kind(&response), Some(kind), "{response}");
        assert_eq!(az.world().default.as_deref(), Some(SHARED), "{kind}");

        let env = app.result("env", json!({})).await?;
        assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
        assert_eq!(az.world().default.as_deref(), Some(DEV), "{kind}");
    }
    Ok(())
}

#[tokio::test]
async fn after_a_failed_detect_from_own_values_a_choice_without_an_account_has_the_default_it_had()
-> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(home_without_an_account()?);
    let targets = json!({"tenant": CONTOSO, "subscription": null});
    let home = chose(&az, state.path(), targets).await?;
    let mut dev = home.clone();
    dev.insert("AZURE_TENANT_ID".to_owned(), json!(FABRIKAM));
    dev.insert("AZURE_SUBSCRIPTION_ID".to_owned(), json!(DEV));
    let mut app = start(&az, state.path()).await?;
    app.result("detect", own_values(&home, &json!({}))).await?;

    let failed = PluginError::new(ErrorKind::Internal, "az account set failed");
    az.world().after_move = Some(AfterMove::Fails(failed));
    let response = app.call("detect", own_values(&dev, &json!({}))).await?;
    assert_eq!(error_kind(&response), Some("internal"), "{response}");
    assert_eq!(az.world().default.as_deref(), Some(DEV));

    let env = app.result("env", json!({})).await?;
    assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), None);
    assert_eq!(az.world().default.as_deref(), Some(PROD));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn after_two_detects_of_one_folder_at_once_in_a_new_process_env_names_azs_default()
-> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let (dev, shared) = own_dev_and_shared(&az, state.path()).await?;
    let mut app = start(&az, state.path()).await?;

    let (go_on, sent) = oneshot::channel();
    az.world().after_move = Some(AfterMove::Waits(sent));
    app.request("detect", shared).await?;
    az.wait_for_default(SHARED).await?;
    app.request("detect", dev).await?;
    sleep(SETTLED).await;
    go_on.send(()).map_err(|()| "the detect was not waiting")?;
    for _ in 0..2 {
        let response = app.receive().await?;
        assert_eq!(at(&response, "/result/found"), true, "{response}");
    }
    assert_names_azs_default(&app.call("env", json!({})).await?, &az);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_env_sent_during_a_detect_from_own_values_answers_one_choice_and_it_is_azs_default()
-> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let (dev, shared) = own_dev_and_shared(&az, state.path()).await?;
    let mut app = start(&az, state.path()).await?;
    app.result("detect", dev).await?;

    let (go_on, sent) = oneshot::channel();
    az.world().after_move = Some(AfterMove::Waits(sent));
    app.request("detect", shared).await?;
    az.wait_for_default(SHARED).await?;
    let env = app.request("env", json!({})).await?;
    let mut unanswered = 2;
    if let Ok(early) = timeout(SETTLED, app.receive()).await {
        assert_names_azs_default(&early?, &az);
        unanswered -= 1;
    }
    go_on.send(()).map_err(|()| "the detect was not waiting")?;
    for _ in 0..unanswered {
        let response = app.receive().await?;
        if at(&response, "/id") == env {
            assert_names_azs_default(&response, &az);
        } else {
            assert_eq!(at(&response, "/result/found"), true, "{response}");
        }
    }
    assert_names_azs_default(&app.call("env", json!({})).await?, &az);
    Ok(())
}

/// The block names a cloud, so a detect in the folder first sets it there.
#[tokio::test(start_paused = true)]
async fn a_detect_from_own_values_sent_after_a_sign_out_finds_nothing_and_leaves_its_folder_alone()
-> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::two_tenants()?);
    let (dev, shared) = own_dev_and_shared(&az, state.path()).await?;
    let mut app = App::start(AzurePlugin::new(host([]), az.clone(), now))?;
    let in_cloud = configure_params(state.path(), &json!({"cloud": "public"}))?;
    app.result("configure", in_cloud).await?;
    app.result("detect", dev.clone()).await?;

    let (go_on, sent) = oneshot::channel();
    az.world().after_move = Some(AfterMove::Waits(sent));
    app.request("detect", shared).await?;
    az.wait_for_default(SHARED).await?;
    let calls = az.world().calls.len();
    app.request("signOut", json!({})).await?;
    let second = app.request("detect", dev).await?;
    sleep(SETTLED).await;
    go_on.send(()).map_err(|()| "the detect was not waiting")?;
    for _ in 0..3 {
        let response = app.receive().await?;
        assert_eq!(error_kind(&response), None, "{response}");
        if at(&response, "/id") == second {
            assert_eq!(at(&response, "/result"), json!({"found": false}));
        }
    }
    assert_eq!(sign_in_dirs(state.path())?, Vec::<String>::new());
    assert_eq!(az.world().calls.split_off(calls), Vec::new());
    let env = app.call("env", json!({})).await?;
    assert_eq!(error_kind(&env), Some("notSignedIn"), "{env}");
    Ok(())
}

/// A federated sign-in from a token file signs in from the file again. One
/// whose token was given has no file, so it takes back the `az` directory.
#[tokio::test]
async fn a_federated_sign_in_resumes_from_its_token_file() -> TestResult {
    let file = [("ARM_OIDC_TOKEN_FILE_PATH", OIDC_FILE)];
    let token = [("ARM_OIDC_TOKEN", FEDERATED_TOKEN)];
    let from_file = Credential::FederatedToken(FederatedToken::File(OIDC_FILE.into()));
    for (credential, method, login) in [
        (&file[..], "service_principal", Some(from_file)),
        (&token[..], "cli", None),
    ] {
        let state = tempfile::tempdir()?;
        let az = FakeAz::new(World::service_principal()?);
        let vars = [
            ("ARM_USE_OIDC", "true"),
            ("ARM_CLIENT_ID", CLIENT),
            ("ARM_TENANT_ID", CONTOSO),
            ("ARM_SUBSCRIPTION_ID", PROD),
        ];
        let vars = vars.iter().chain(credential);
        let host = host(vars.map(|(name, value)| ((*name).into(), (*value).into())));
        let mut app = App::start(AzurePlugin::new(host, az.clone(), now))?;
        app.configure(state.path()).await?;
        let env = json!([{"kind": "env"}]);
        app.result("detect", detect_params(&env, &json!({}), &json!([])))
            .await?;
        let values = saved(&app.result("env", json!({})).await?)?;
        app.close().await?;
        let signed_in = az.world().calls.len();

        let mut resumed = start(&az, state.path()).await?;
        let found = resumed
            .result("detect", own_values(&values, &json!({})))
            .await?;
        assert_eq!(at(&found, "/identity/method"), method, "{credential:?}");
        let logins: Vec<_> = az
            .world()
            .calls
            .iter()
            .skip(signed_in)
            .filter_map(|call| match call {
                Call::LoginServicePrincipal { credential, .. } => Some(credential.clone()),
                Call::SetCloud { .. }
                | Call::Login { .. }
                | Call::SetSubscription { .. }
                | Call::RefreshAccounts { .. } => None,
            })
            .collect();
        assert_eq!(logins, Vec::from_iter(login), "{credential:?}");
    }
    Ok(())
}

#[tokio::test]
async fn another_clouds_values_or_a_changed_secret_are_no_login() -> TestResult {
    let state = tempfile::tempdir()?;
    let az = FakeAz::new(World::service_principal()?);
    let mut app = start(&az, state.path()).await?;
    let aws = Map::from_iter([
        ("AWS_ACCESS_KEY_ID".to_owned(), json!("AKIATESTKEY")),
        (
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            json!("test-secret-access-key"),
        ),
        ("AWS_REGION".to_owned(), json!("eu-west-1")),
    ]);
    assert_eq!(
        app.result("detect", own_values(&aws, &json!({}))).await?,
        json!({"found": false})
    );

    let fields =
        json!({"clientId": CLIENT, "tenantId": CONTOSO, "clientSecret": "test-client-secret"});
    app.result(
        "signIn",
        sign_in_params("service_principal", &fields, &json!({})),
    )
    .await?;
    app.result(
        "select",
        json!({"targets": {"tenant": CONTOSO, "subscription": PROD}}),
    )
    .await?;
    let mut values = saved(&app.result("env", json!({})).await?)?;
    app.close().await?;
    let changed = "test-changed-client-secret";
    for name in ["ARM_CLIENT_SECRET", "AZURE_CLIENT_SECRET"] {
        values.insert(name.to_owned(), json!(changed));
    }

    az.world().login_error = Some(PluginError::new(
        ErrorKind::AccessDenied,
        "az login --service-principal failed: AADSTS7000215: Invalid client secret provided.",
    ));
    let mut resumed = start(&az, state.path()).await?;
    let response = resumed
        .call("detect", own_values(&values, &json!({})))
        .await?;
    assert_eq!(error_kind(&response), Some("accessDenied"), "{response}");
    let last_login = az.world().calls.iter().rev().find_map(|call| match call {
        Call::LoginServicePrincipal { credential, .. } => Some(credential.clone()),
        Call::SetCloud { .. }
        | Call::Login { .. }
        | Call::SetSubscription { .. }
        | Call::RefreshAccounts { .. } => None,
    });
    assert_eq!(
        last_login,
        Some(Credential::Secret(Secret::new(changed.to_owned()))),
        "az checks the changed secret"
    );
    let env = resumed.call("env", json!({})).await?;
    assert_eq!(error_kind(&env), Some("notSignedIn"), "{env}");
    for line in resumed.close().await? {
        assert!(!line.contains(changed), "{line}");
    }
    Ok(())
}

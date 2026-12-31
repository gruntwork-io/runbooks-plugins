//! Calls that end while their token requests still run, on the fake `az`.

use std::error::Error;
use std::fs;
use std::time::Duration;

use runbooks_credential_azure::az::Refusal;
use runbooks_credential_azure::{AzurePlugin, REACH_WITHIN};
use runbooks_plugin_transport::serve;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::time::{advance, sleep};

use crate::fake_az::{CONTOSO, FABRIKAM, FakeAz, PROD, World, tenant_id};
use crate::real_az::answer;
use crate::support::{
    App, SETTLED, TestResult, at, configure_params, error_kind, host, now, sign_in_params,
};

#[tokio::test(start_paused = true)]
async fn after_a_sign_in_failed_its_folder_is_deleted_once_no_az_runs() -> TestResult {
    let mut world = World::two_tenants()?;
    world.default = Some(PROD.to_owned());
    world
        .refusals
        .insert(tenant_id(CONTOSO)?, Refusal::NeedsMfa);
    world.hung.insert(tenant_id(FABRIKAM)?);
    let (az, state) = (FakeAz::new(world), tempfile::tempdir()?);
    let mut app = App::start(AzurePlugin::new(host([]), az.clone(), now))?;
    app.configure(state.path()).await?;
    let browser = sign_in_params("cli", &json!({}), &json!({}));
    app.request("signIn", browser).await?;
    let _waiting = app.receive().await?;
    sleep(SETTLED).await;
    assert_eq!(az.world().tokens_running, 1);

    advance(REACH_WITHIN).await;
    let signed_in = app.receive().await?;
    assert_eq!(
        error_kind(&signed_in),
        Some("interactionRequired"),
        "{signed_in}"
    );
    assert!(!az.world().deleted_early, "az ran as its folder went");
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    Ok(())
}

/// When the shorter limit of each test cuts `reach`.
const CUT_AFTER: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn a_sign_out_as_reach_hits_its_limit_deletes_the_folder_once_no_az_runs() -> TestResult {
    assert_deleted_once_no_az_runs(CUT_AFTER, 30_000).await
}

/// The transport cuts a call a second before the app's limit.
#[tokio::test(start_paused = true)]
async fn a_sign_out_as_reach_hits_the_apps_limit_deletes_the_folder_once_no_az_runs() -> TestResult
{
    assert_deleted_once_no_az_runs(REACH_WITHIN, 2_000).await
}

/// `serve` shares the test's task, as [`App`]'s does not, so it reads the
/// signOut in the same turn in which `reach` is cut.
async fn assert_deleted_once_no_az_runs(within: Duration, app_limit_millis: u64) -> TestResult {
    let mut world = World::two_tenants()?;
    world.hung.insert(tenant_id(FABRIKAM)?);
    let (az, state) = (FakeAz::new(world), tempfile::tempdir()?);
    let plugin = AzurePlugin::new(host([]), az.clone(), now).reach_within(within);
    let (mut input, plugin_input) = duplex(64 * 1024);
    let (plugin_output, output) = duplex(64 * 1024);
    let mut output = BufReader::new(output).lines();
    let line = |id: i64, method: &str, params: Value| {
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        )
    };
    let mut configure = configure_params(state.path(), &json!({}))?;
    configure
        .pointer_mut("/callTimeoutsMillis")
        .and_then(Value::as_object_mut)
        .ok_or("no limits")?
        .insert("reach".to_owned(), json!(app_limit_millis));
    let browser = sign_in_params("cli", &json!({}), &json!({}));
    let reach = json!({"level": "tenant", "ids": [FABRIKAM]});

    let asking = async {
        for (id, method, params) in [(1, "configure", configure), (2, "signIn", browser)] {
            input.write_all(line(id, method, params).as_bytes()).await?;
            let answered = answer(&mut output, id).await?;
            assert_eq!(at(&answered, "/error"), Value::Null, "{answered}");
        }
        input.write_all(line(3, "reach", reach).as_bytes()).await?;
        az.wait_until(|world| world.tokens_running == 1).await?;
        let sign_out = line(4, "signOut", json!({}));
        advance(CUT_AFTER).await;
        input.write_all(sign_out.as_bytes()).await?;
        answer(&mut output, 4).await
    };
    let signed_out: Result<Value, Box<dyn Error>> = tokio::select! {
        biased;
        answered = asking => answered,
        ended = serve(plugin, plugin_input, plugin_output) => Err(format!("serve ended: {ended:?}").into()),
    };
    let signed_out = signed_out?;
    assert_eq!(at(&signed_out, "/error"), Value::Null, "{signed_out}");
    assert!(!az.world().deleted_early, "az ran as its folder went");
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    Ok(())
}

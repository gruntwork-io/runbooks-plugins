//! The plugin on the real adapter, as `main` builds it, on every OS CI
//! runs, with no Azure CLI installed: a missing `az`, and a script in its
//! place.

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::iter;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use runbooks_credential_azure::REACH_WITHIN;
use runbooks_credential_azure::process_tree::Killer;
use runbooks_credential_azure::{AzurePlugin, InstalledAz};
use runbooks_plugin_protocol::PROTOCOL_VERSION;
use rustls_native_certs::CertificateResult;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;

use crate::fake_az::{CLIENT, CONTOSO, FABRIKAM, PROD};
#[cfg(unix)]
use crate::hanging_az::running;
use crate::hanging_az::{self, HangingAz};
use crate::scripted_az::{self, DEVICE_LINE, ScriptedAz, token};
use crate::support::{
    App, TestResult, WAIT, assert_valid, at, configure_params, detect_params, env_value,
    error_kind, error_message, host, now, runbooks_limits, sign_in_dirs, sign_in_params,
};
use crate::warm_up;

fn installed(scripted: &ScriptedAz) -> InstalledAz {
    InstalledAz::new(
        Some(scripted.program()),
        scripted.env(),
        scripted_az::killer(),
        CertificateResult::default,
    )
}

async fn start(az: InstalledAz, state: &Path) -> Result<App, Box<dyn Error>> {
    let mut app = App::start(AzurePlugin::new(host([]), az, now))?;
    app.configure(state).await?;
    Ok(app)
}

/// Starts the binary as the app does, with `env` and the script `program`
/// first on `PATH`.
fn spawn_binary(program: &Path, env: Vec<(OsString, OsString)>) -> Result<Child, Box<dyn Error>> {
    let dir = program.parent().ok_or("the script has no directory")?;
    let path = env::var_os("PATH").unwrap_or_default();
    let path = env::join_paths(iter::once(dir.to_owned()).chain(env::split_paths(&path)))?;
    let binary = Path::new(env!("CARGO_BIN_EXE_runbooks-credential-azure"));
    warm_up::start(binary)?;
    Ok(Command::new(binary)
        .env_clear()
        .envs(env)
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?)
}

/// The plugin's answer to request `id`, past any notifications.
pub(crate) async fn answer(
    output: &mut Lines<BufReader<impl AsyncRead + Unpin>>,
    id: i64,
) -> Result<Value, Box<dyn Error>> {
    loop {
        let line = timeout(WAIT, output.next_line())
            .await??
            .ok_or("the plugin's output ended")?;
        let message: Value = serde_json::from_str(&line)?;
        if at(&message, "/id") == id {
            return Ok(message);
        }
    }
}

/// Sends request `id` to the binary and returns its answer.
async fn ask(
    plugin: &mut Child,
    output: &mut Lines<BufReader<ChildStdout>>,
    (id, method, params): (i64, &str, Value),
) -> Result<Value, Box<dyn Error>> {
    let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let input = plugin
        .stdin
        .as_mut()
        .ok_or("the plugin's input is closed")?;
    input.write_all(format!("{request}\n").as_bytes()).await?;
    match answer(output, id).await.map_err(|error| error.to_string()) {
        Ok(message) => Ok(message),
        Err(error) => {
            plugin.start_kill()?;
            let mut log = String::new();
            if let Some(mut stderr) = plugin.stderr.take() {
                timeout(WAIT, stderr.read_to_string(&mut log)).await??;
            }
            Err(format!("{error}. The plugin logged: {log}").into())
        }
    }
}

#[tokio::test]
async fn the_binary_logs_a_tenant_list_az_refuses_and_signs_in_without_it() -> TestResult {
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    scripted.respond("login.err", &format!("{DEVICE_LINE}\n"))?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token(), "tokenType": "Bearer"}).to_string(),
    )?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled", "isDefault": true}]).to_string(),
    )?;
    scripted.respond("rest.fail", "")?;
    scripted.respond(
        "rest.err",
        "ERROR: Insufficient privileges to complete the operation.\n",
    )?;
    let mut plugin = spawn_binary(&scripted.program(), scripted.env())?;
    let mut output =
        BufReader::new(plugin.stdout.take().ok_or("the plugin has no output")?).lines();
    let state_dir = state
        .path()
        .to_str()
        .ok_or("the state directory is not UTF-8")?;

    let configured = ask(
        &mut plugin,
        &mut output,
        (
            1,
            "configure",
            json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": state_dir, "callTimeoutsMillis": runbooks_limits()}),
        ),
    )
    .await?;
    assert_eq!(at(&configured, "/error"), Value::Null, "{configured}");
    let signed_in = ask(
        &mut plugin,
        &mut output,
        (
            2,
            "signIn",
            sign_in_params("device_code", &json!({}), &json!({})),
        ),
    )
    .await?;
    assert_eq!(
        at(&signed_in, "/result/targets/tenant/id"),
        CONTOSO,
        "{signed_in}"
    );

    drop(plugin.stdin.take());
    let ended = timeout(WAIT, plugin.wait_with_output()).await??;
    assert!(ended.status.success(), "{:?}", ended.status);
    let log = String::from_utf8(ended.stderr)?;
    assert!(
        log.contains(
            "signing in without Azure's tenant list: internal: az rest /tenants failed: \"Insufficient privileges to complete the operation\"."
        ),
        "{log}"
    );
    Ok(())
}

/// The app cancels a sign-in by closing the plugin's input, and the plugin
/// exits.
#[tokio::test]
async fn closing_the_input_during_a_sign_in_ends_az_and_what_it_started() -> TestResult {
    let (hanging, state) = (HangingAz::new()?, tempfile::tempdir()?);
    let mut plugin = spawn_binary(&hanging.program(), hanging.env())?;
    let mut output =
        BufReader::new(plugin.stdout.take().ok_or("the plugin has no output")?).lines();
    let state_dir = state
        .path()
        .to_str()
        .ok_or("the state directory is not UTF-8")?;
    let configured = ask(
        &mut plugin,
        &mut output,
        (
            1,
            "configure",
            json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": state_dir, "callTimeoutsMillis": runbooks_limits()}),
        ),
    )
    .await?;
    assert_eq!(at(&configured, "/error"), Value::Null, "{configured}");
    let request = json!({"jsonrpc": "2.0", "id": 2, "method": "signIn", "params": sign_in_params("cli", &json!({}), &json!({}))});
    plugin
        .stdin
        .as_mut()
        .ok_or("the plugin's input is closed")?
        .write_all(format!("{request}\n").as_bytes())
        .await?;
    let pids = hanging.started().await?;

    drop(plugin.stdin.take());
    let ended = timeout(WAIT, plugin.wait()).await??;
    assert!(ended.success(), "{ended:?}");
    let running = HangingAz::still_running(&pids).await;
    assert!(
        running.is_empty(),
        "{running:?} of {pids:?} outlived the plugin by {:?}",
        hanging_az::GONE
    );
    Ok(())
}

/// An `az` whose children keep writing in the login's directory, made again
/// when it is gone. Each ends by itself within about a minute. On macOS a
/// read of `/dev/urandom` holds off a kill until it is done, and every read
/// on the machine takes turns: four short ones outlast a kill, and still end
/// within the limit of its wait while other tests read.
#[cfg(unix)]
const WRITING_AZ: &str = r#"#!/bin/sh
dir="${0%/*}"
echo $$ > "$dir/az.pid"
children=
for child in 1 2 3 4; do
  (
    left=400
    while [ "$left" -gt 0 ]; do
      [ -d "$AZURE_CONFIG_DIR" ] || mkdir -p "$AZURE_CONFIG_DIR"
      dd if=/dev/urandom of="$AZURE_CONFIG_DIR/child-$child" bs=4194304 count=1 2> /dev/null
      left=$((left - 1))
    done
  ) &
  children="$children $!"
done
echo "$children" > "$dir/children"
mv "$dir/children" "$dir/child.pid"
wait
"#;

/// Makes each later `az rest` of `scripted` a [`WRITING_AZ`].
#[cfg(unix)]
fn hang_in_rest(scripted: &ScriptedAz) -> Result<HangingAz, Box<dyn Error>> {
    let hanging = HangingAz::with_script(WRITING_AZ)?;
    let program = hanging.program();
    scripted.respond("rest.exec", program.to_str().ok_or("not UTF-8")?)?;
    Ok(hanging)
}

/// The binary on `scripted`, configured with `state`, and its output.
#[cfg(unix)]
async fn configured_binary(
    scripted: &ScriptedAz,
    state: &Path,
) -> Result<(Child, Lines<BufReader<ChildStdout>>), Box<dyn Error>> {
    let mut plugin = spawn_binary(&scripted.program(), scripted.env())?;
    let mut output =
        BufReader::new(plugin.stdout.take().ok_or("the plugin has no output")?).lines();
    let params = configure_params(state, &json!({}))?;
    let configured = ask(&mut plugin, &mut output, (1, "configure", params)).await?;
    assert_eq!(at(&configured, "/error"), Value::Null, "{configured}");
    Ok((plugin, output))
}

/// The app signs a detecting block out by closing the plugin's input and
/// asking a new process.
#[cfg(unix)]
#[tokio::test]
async fn closing_the_input_during_a_detect_leaves_no_az_and_a_new_process_no_folder() -> TestResult
{
    let (scripted, state) = (signs_in_to("AzureCloud\n")?, tempfile::tempdir()?);
    let (mut plugin, mut output) = configured_binary(&scripted, state.path()).await?;
    let device_code = sign_in_params("device_code", &json!({}), &json!({}));
    let signed_in = ask(&mut plugin, &mut output, (2, "signIn", device_code)).await?;
    assert_eq!(
        at(&signed_in, "/result/targets/subscription/id"),
        PROD,
        "{signed_in}"
    );
    let env = at(
        &ask(&mut plugin, &mut output, (3, "env", json!({}))).await?,
        "/result",
    );
    let config = env_value(&env, "AZURE_CONFIG_DIR").ok_or("no AZURE_CONFIG_DIR")?;
    fs::write(Path::new(config).join("azureProfile.json"), "{}")?;
    let hanging = hang_in_rest(&scripted)?;
    let own =
        json!([{"kind": "values", "from": "azure-auth", "values": {"AZURE_CONFIG_DIR": config}}]);
    let request = json!({"jsonrpc": "2.0", "id": 4, "method": "detect", "params": detect_params(&own, &json!({}), &json!([]))});
    plugin
        .stdin
        .as_mut()
        .ok_or("the plugin's input is closed")?
        .write_all(format!("{request}\n").as_bytes())
        .await?;
    let pids = hanging.started().await?;
    let calls = scripted.calls()?;
    assert!(
        calls.last().is_some_and(|call| call.config_dir == config),
        "not in the block's own folder: {calls:?}"
    );

    drop(plugin.stdin.take());
    let ended = timeout(WAIT, plugin.wait()).await??;
    let left = running(&pids)?;
    assert!(left.is_empty(), "{left:?} of {pids:?} outlived the plugin");
    assert!(ended.success(), "{ended:?}");

    let (mut plugin, mut output) = configured_binary(&scripted, state.path()).await?;
    let signed_out = ask(&mut plugin, &mut output, (2, "signOut", json!({}))).await?;
    assert_eq!(at(&signed_out, "/error"), Value::Null, "{signed_out}");
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    Ok(())
}

/// The app's limit for a listing.
#[cfg(unix)]
const LISTING_MILLIS: u64 = 30_000;

/// A block signed in to `state` whose listing of locations waits for an `az`
/// that hangs, and that `az`'s pids.
#[cfg(unix)]
async fn hanging_listing(state: &Path) -> Result<(App, HangingAz, Vec<u32>), Box<dyn Error>> {
    let scripted = signs_in_to("AzureCloud\n")?;
    let mut app = App::start(AzurePlugin::new(host([]), installed(&scripted), now))?;
    app.configure_with_limit(state, "choices", LISTING_MILLIS)
        .await?;
    app.result("signIn", sign_in_service_principal()).await?;
    let hanging = hang_in_rest(&scripted)?;
    app.request("choices", json!({"list": "location"})).await?;
    let pids = hanging.started().await?;
    Ok((app, hanging, pids))
}

#[cfg(unix)]
#[tokio::test]
async fn a_sign_out_during_a_listing_leaves_no_az_and_no_folder() -> TestResult {
    let state = tempfile::tempdir()?;
    let (mut app, _hanging, pids) = hanging_listing(state.path()).await?;

    let sign_out = app.request("signOut", json!({})).await?;
    let mut answers = [app.receive().await?, app.receive().await?];
    let left = running(&pids)?;
    assert!(left.is_empty(), "{left:?} of {pids:?} outlived the signOut");
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    answers.sort_by_key(|answer| at(answer, "/id") == sign_out);
    let [listed, signed_out] = answers;
    assert_eq!(error_kind(&listed), Some("cancelled"), "{listed}");
    assert_eq!(at(&signed_out, "/error"), Value::Null, "{signed_out}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_sign_out_after_a_listing_timed_out_leaves_no_az_and_no_folder() -> TestResult {
    let state = tempfile::tempdir()?;
    let (mut app, _hanging, pids) = hanging_listing(state.path()).await?;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(LISTING_MILLIS)).await;
    let listed = app.receive().await?;
    assert_eq!(error_kind(&listed), Some("timedOut"), "{listed}");

    app.result("signOut", json!({})).await?;
    let left = running(&pids)?;
    assert!(left.is_empty(), "{left:?} of {pids:?} outlived the signOut");
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    Ok(())
}

/// The default tenant wants MFA, and `az` hangs in the other.
#[cfg(unix)]
#[tokio::test]
async fn after_a_sign_in_failed_no_az_runs_and_its_folder_stays_gone() -> TestResult {
    let (scripted, state) = (signs_in_to("AzureCloud\n")?, tempfile::tempdir()?);
    scripted.respond("account-get-access-token.fail", "")?;
    scripted.respond(
        "account-get-access-token.err",
        "ERROR: AADSTS50076: You must use multi-factor authentication.\n",
    )?;
    scripted.respond(
        "account-list.out",
        &json!([
            {"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled", "isDefault": true},
            {"id": FABRIKAM, "name": "N/A", "tenantId": FABRIKAM, "state": "Enabled"},
        ])
        .to_string(),
    )?;
    let hanging = HangingAz::with_script(WRITING_AZ)?;
    scripted.respond(
        &format!("account-get-access-token-{FABRIKAM}.exec"),
        hanging.program().to_str().ok_or("not UTF-8")?,
    )?;
    let mut app = start(installed(&scripted), state.path()).await?;
    let browser = sign_in_params("cli", &json!({}), &json!({}));
    app.request("signIn", browser).await?;
    let _waiting = app.receive().await?;
    let pids = hanging.started().await?;

    tokio::time::pause();
    tokio::time::advance(REACH_WITHIN).await;
    tokio::time::resume();
    let signed_in = app.receive().await?;
    let left = running(&pids)?;
    assert!(left.is_empty(), "{left:?} of {pids:?} outlived the signIn");
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    assert_eq!(
        error_kind(&signed_in),
        Some("interactionRequired"),
        "{signed_in}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fs::read_dir(state.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn with_no_az_on_path_a_sign_in_is_tool_missing() -> TestResult {
    let state = tempfile::tempdir()?;
    let missing = state.path().join("not-there").join("az");
    for az in [
        InstalledAz::new(
            None,
            Vec::new(),
            Killer::ChildOnly,
            CertificateResult::default,
        ),
        InstalledAz::new(
            Some(missing),
            Vec::new(),
            Killer::ChildOnly,
            CertificateResult::default,
        ),
    ] {
        let mut app = start(az, state.path()).await?;
        let response = app
            .call(
                "signIn",
                sign_in_params("device_code", &json!({}), &json!({})),
            )
            .await?;
        assert_eq!(error_kind(&response), Some("toolMissing"), "{response}");
        assert_valid("toolMissingData", &at(&response, "/error/data"))?;
        assert_eq!(at(&response, "/error/data/tool"), "az");
        let message = error_message(&response).unwrap_or_default();
        assert!(message.contains("Install it from https://"), "{message}");
        assert_eq!(sign_in_dirs(state.path())?, Vec::<String>::new());
    }
    Ok(())
}

/// A source that holds a credential needs `az` to use it. One that holds
/// nothing is not found.
#[tokio::test]
async fn with_no_az_on_path_detecting_a_credential_is_tool_missing() -> TestResult {
    let (state, earlier) = (tempfile::tempdir()?, tempfile::tempdir()?);
    fs::write(earlier.path().join("azureProfile.json"), "{}")?;
    let az = InstalledAz::new(
        None,
        Vec::new(),
        Killer::ChildOnly,
        CertificateResult::default,
    );
    let mut app = start(az, state.path()).await?;
    let copy = json!({"AZURE_CONFIG_DIR": earlier.path().to_str().ok_or("not UTF-8")?});
    let principal = json!({
        "AZURE_CLIENT_ID": CLIENT,
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_CLIENT_SECRET": "a-secret",
    });
    for values in [copy, principal] {
        let sources = json!([{"kind": "values", "from": "earlier", "values": values}]);
        let response = app
            .call("detect", detect_params(&sources, &json!({}), &json!([])))
            .await?;
        assert_eq!(error_kind(&response), Some("toolMissing"), "{response}");
        assert_valid("toolMissingData", &at(&response, "/error/data"))?;
        assert_eq!(sign_in_dirs(state.path())?, Vec::<String>::new());
    }
    let nothing = json!([{"kind": "values", "from": "earlier", "values": {}}]);
    let detected = app
        .result("detect", detect_params(&nothing, &json!({}), &json!([])))
        .await?;
    assert_eq!(detected, json!({"found": false}));

    let local = host([(
        "AZURE_CONFIG_DIR".into(),
        earlier.path().as_os_str().to_owned(),
    )]);
    let missing = InstalledAz::new(
        None,
        Vec::new(),
        Killer::ChildOnly,
        CertificateResult::default,
    );
    let mut app = App::start(AzurePlugin::new(local, missing, now))?;
    app.configure(state.path()).await?;
    let cli = json!([{"kind": "named", "name": "cli"}]);
    let response = app
        .call("detect", detect_params(&cli, &json!({}), &json!([])))
        .await?;
    assert_eq!(error_kind(&response), Some("toolMissing"), "{response}");
    Ok(())
}

/// Each method's `unavailable` in `configure`'s answer, or null.
async fn unavailable(az: InstalledAz, state: &Path) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut app = App::start(AzurePlugin::new(host([]), az, now))?;
    let configured = app.configure(state).await?;
    Ok(configured
        .pointer("/methods")
        .and_then(Value::as_array)
        .ok_or("methods")?
        .iter()
        .map(|method| at(method, "/unavailable"))
        .collect())
}

/// Every method signs in through `az`, a service principal too.
#[tokio::test]
async fn with_no_az_on_path_configure_lists_every_method_as_unavailable() -> TestResult {
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    let without = unavailable(
        InstalledAz::new(
            None,
            Vec::new(),
            Killer::ChildOnly,
            CertificateResult::default,
        ),
        state.path(),
    )
    .await?;
    assert_eq!(without.len(), 3);
    for why in &without {
        assert_eq!(at(why, "/kind"), "toolMissing", "{why}");
        let message = at(why, "/message");
        assert!(
            message.as_str().is_some_and(|message| message.contains(
                "Install it from https://learn.microsoft.com/cli/azure/install-azure-cli"
            )),
            "{message}"
        );
    }
    assert_eq!(
        unavailable(installed(&scripted), state.path()).await?,
        vec![Value::Null; 3]
    );
    Ok(())
}

#[tokio::test]
async fn signs_in_through_the_az_on_path_with_the_blocks_own_config_dir() -> TestResult {
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    scripted.respond("login.err", &format!("{DEVICE_LINE}\n"))?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token(), "tokenType": "Bearer"}).to_string(),
    )?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled", "isDefault": true}]).to_string(),
    )?;
    scripted.respond(
        "rest.out",
        &json!({"value": [{"tenantId": CONTOSO, "displayName": "Contoso"}]}).to_string(),
    )?;
    let mut app = start(installed(&scripted), state.path()).await?;

    let id = app
        .request(
            "signIn",
            sign_in_params("device_code", &json!({}), &json!({})),
        )
        .await?;
    let prompt = app.receive().await?;
    assert_eq!(
        at(&prompt, "/params"),
        json!({"request": id, "kind": "openUrl", "url": "https://microsoft.com/devicelogin", "code": "SCRIPTED1"})
    );
    let response = app.receive().await?;
    assert_eq!(
        at(&response, "/result/principal"),
        "ana@contoso.com",
        "{response}"
    );
    assert_eq!(at(&response, "/result/targets/subscription/id"), PROD);
    let env = app.result("env", json!({})).await?;
    let config = env_value(&env, "AZURE_CONFIG_DIR")
        .ok_or("no AZURE_CONFIG_DIR")?
        .to_owned();
    assert!(Path::new(&config).starts_with(state.path()), "{config}");

    let calls = scripted.calls()?;
    assert!(calls.len() >= 4, "{calls:?}");
    for call in &calls {
        assert_eq!(call.config_dir, config, "{call:?}");
        assert_eq!(call.only_show_errors, "true", "{call:?}");
        assert!(call.args.contains("--only-show-errors"), "{call:?}");
        assert_eq!(
            call.extension_dir, "",
            "a fresh sign-in keeps az's own extensions: {call:?}"
        );
        assert_eq!(
            call.ca_bundle, "",
            "without caBundleFile, az keeps its own roots: {call:?}"
        );
    }
    let args: Vec<&str> = calls.iter().map(|call| call.args.as_str()).collect();
    assert!(
        args.first()
            .is_some_and(|a| a.starts_with("login") && a.contains("--use-device-code")),
        "{args:?}"
    );
    assert!(
        args.contains(&"account list --all -o json --only-show-errors"),
        "{args:?}"
    );
    assert!(
        args.iter()
            .any(|a| a.starts_with("account set --subscription") && a.contains(PROD)),
        "{args:?}"
    );

    let written = app.close().await?;
    assert!(
        written
            .iter()
            .all(|line| !line.contains("SECRET-SIGNATURE")),
        "the token reached the app: {written:?}"
    );
    Ok(())
}

/// A login whose only entry is its tenant-level one signs in with no
/// subscription, and makes that tenant a bare az's default.
#[tokio::test]
async fn a_tenant_level_sign_in_makes_the_tenant_azs_default() -> TestResult {
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    scripted.respond("login.err", &format!("{DEVICE_LINE}\n"))?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token(), "tokenType": "Bearer"}).to_string(),
    )?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": CONTOSO, "name": "N/A(tenant level account)", "tenantId": CONTOSO, "state": "Enabled", "isDefault": true}]).to_string(),
    )?;
    scripted.respond(
        "rest.out",
        &json!({"value": [{"tenantId": CONTOSO, "displayName": "Contoso"}]}).to_string(),
    )?;
    let mut app = start(installed(&scripted), state.path()).await?;

    let id = app
        .request(
            "signIn",
            sign_in_params("device_code", &json!({}), &json!({})),
        )
        .await?;
    app.receive().await?;
    let response = app.receive().await?;
    assert_eq!(at(&response, "/id"), json!(id), "{response}");
    assert_eq!(
        at(&response, "/result/targets/subscription"),
        Value::Null,
        "{response}"
    );
    let calls = scripted.calls()?;
    let args: Vec<&str> = calls.iter().map(|call| call.args.as_str()).collect();
    let set = format!("account set --subscription {CONTOSO} ");
    assert!(args.iter().any(|a| a.starts_with(&set)), "{args:?}");
    app.close().await?;
    Ok(())
}

/// reach asks az only for a token in each tenant, and reads why one was
/// refused from az's error.
#[tokio::test]
async fn reach_asks_az_only_for_a_token_in_each_tenant() -> TestResult {
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    scripted.respond("login.err", &format!("{DEVICE_LINE}\n"))?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token(), "tokenType": "Bearer"}).to_string(),
    )?;
    let mfa = format!("account-get-access-token-{FABRIKAM}");
    scripted.respond(
        &format!("{mfa}.err"),
        "ERROR: AADSTS50076: Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access 'fabrikam'.\n",
    )?;
    scripted.respond(&format!("{mfa}.fail"), "")?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled", "isDefault": true}]).to_string(),
    )?;
    scripted.respond(
        "rest.out",
        &json!({"value": [
            {"tenantId": CONTOSO, "displayName": "Contoso"},
            {"tenantId": FABRIKAM, "displayName": "Fabrikam"},
        ]})
        .to_string(),
    )?;
    let mut app = start(installed(&scripted), state.path()).await?;
    app.request(
        "signIn",
        sign_in_params("device_code", &json!({}), &json!({})),
    )
    .await?;
    app.receive().await?;
    let signed_in = app.receive().await?;
    assert!(signed_in.get("result").is_some(), "{signed_in}");
    let before = scripted.calls()?.len();

    let result = app
        .result(
            "reach",
            json!({"level": "tenant", "ids": [CONTOSO, FABRIKAM]}),
        )
        .await?;
    assert_eq!(at(&result, "/targets/0/status"), "reachable", "{result}");
    assert_eq!(at(&result, "/targets/1/status"), "needsMfa", "{result}");
    assert_eq!(at(&result, "/targets/1/name"), "Fabrikam", "{result}");
    let calls = scripted.calls()?;
    let mut asked: Vec<&str> = calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .map(|call| call.args.as_str())
        .collect();
    asked.sort_unstable();
    assert_eq!(
        asked,
        [CONTOSO, FABRIKAM].map(|tenant| format!(
            "account get-access-token --tenant {tenant} -o json --only-show-errors"
        ))
    );
    app.close().await?;
    Ok(())
}

/// The copy lists the subscriptions az saw at the person's last az login,
/// so detect fetches them again, as the app does. A sign-in's own list is
/// fresh.
#[tokio::test]
async fn detect_fetches_the_subscriptions_of_the_persons_login_again() -> TestResult {
    let (scripted, state, local) = (
        ScriptedAz::new()?,
        tempfile::tempdir()?,
        tempfile::tempdir()?,
    );
    fs::write(local.path().join("azureProfile.json"), "{}")?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token()}).to_string(),
    )?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled"}]).to_string(),
    )?;
    let host = host([(
        "AZURE_CONFIG_DIR".into(),
        local.path().as_os_str().to_owned(),
    )]);
    let mut app = App::start(AzurePlugin::new(host, installed(&scripted), now))?;
    app.configure(state.path()).await?;
    let cli = detect_params(
        &json!([{"kind": "named", "name": "cli"}]),
        &json!({}),
        &json!([]),
    );
    let detected = app.result("detect", cli).await?;
    assert_eq!(at(&detected, "/found"), true, "{detected}");
    let listed: Vec<String> = scripted
        .calls()?
        .into_iter()
        .map(|call| call.args)
        .filter(|args| args.starts_with("account list"))
        .collect();
    assert_eq!(
        listed,
        ["account list --all --refresh -o json --only-show-errors"]
    );
    Ok(())
}

/// A login az says is signed out is not found, and one it says expired
/// answers `expired` with Azure's code, whether it is the person's own or
/// an earlier block's. Neither leaves a copy.
#[tokio::test]
async fn a_signed_out_login_is_not_found_and_an_expired_one_answers() -> TestResult {
    let (scripted, state, local) = (
        ScriptedAz::new()?,
        tempfile::tempdir()?,
        tempfile::tempdir()?,
    );
    fs::write(local.path().join("azureProfile.json"), "{}")?;
    scripted.respond("account-get-access-token.fail", "")?;
    let host = host([(
        "AZURE_CONFIG_DIR".into(),
        local.path().as_os_str().to_owned(),
    )]);
    let mut app = App::start(AzurePlugin::new(host, installed(&scripted), now))?;
    app.configure(state.path()).await?;
    let cli = json!({"kind": "named", "name": "cli"});
    let earlier = json!({"kind": "values", "from": "earlier", "values": {
        "AZURE_CONFIG_DIR": local.path().to_str().ok_or("not UTF-8")?,
    }});
    let signed_out = "ERROR: Please run 'az login' to setup account.";
    let expired = "ERROR: AADSTS700082: The refresh token has expired due to inactivity.";
    let both = format!("{expired}\n{}", "Please run 'az login' to setup account.");
    for source in [cli, earlier] {
        let detect = detect_params(&json!([source]), &json!({}), &json!([]));
        for (error, kind) in [
            (signed_out, None),
            (expired, Some("expired")),
            (both.as_str(), Some("expired")),
        ] {
            scripted.respond("account-get-access-token.err", &format!("{error}\n"))?;
            let detected = app.call("detect", detect.clone()).await?;
            assert_eq!(error_kind(&detected), kind, "{error}: {detected}");
            let shown = error_message(&detected).map_or_else(
                || at(&detected, "/result/found") == false,
                |message| message.contains("AADSTS700082"),
            );
            assert!(shown, "{detected}");
            assert_eq!(sign_in_dirs(state.path())?, Vec::<String>::new());
        }
    }
    Ok(())
}

/// An error quotes only the start of a long path from the app or the
/// environment: the state directory and a federated token file.
#[tokio::test]
async fn an_error_quotes_only_the_start_of_a_long_path() -> TestResult {
    let root = Path::new(if cfg!(windows) {
        r"C:\abs\path"
    } else {
        "/abs/path"
    });
    let long = root
        .join("é".repeat(100_000))
        .to_string_lossy()
        .into_owned();
    let (scripted, state, local) = (
        ScriptedAz::new()?,
        tempfile::tempdir()?,
        tempfile::tempdir()?,
    );
    fs::write(local.path().join("azureProfile.json"), "{}")?;
    let vars = [
        ("AZURE_CONFIG_DIR", local.path().as_os_str()),
        ("AZURE_CLIENT_ID", CLIENT.as_ref()),
        ("AZURE_TENANT_ID", CONTOSO.as_ref()),
        ("AZURE_FEDERATED_TOKEN_FILE", long.as_ref()),
    ]
    .map(|(name, value)| (name.into(), value.to_owned()));
    let plugin = || AzurePlugin::new(host(vars.clone()), installed(&scripted), now);
    let mut answers = Vec::new();

    let mut app = App::start(plugin())?;
    app.configure(state.path()).await?;
    let env = detect_params(&json!([{"kind": "env"}]), &json!({}), &json!([]));
    answers.push(app.call("detect", env).await?);

    let mut app = App::start(plugin())?;
    app.call("configure", configure_params(Path::new(&long), &json!({}))?)
        .await?;
    let cli = detect_params(
        &json!([{"kind": "named", "name": "cli"}]),
        &json!({}),
        &json!([]),
    );
    answers.push(app.call("detect", cli).await?);

    for answer in answers {
        let message = error_message(&answer).ok_or("an error")?;
        assert!(
            message.len() < 4096,
            "{} bytes: {}",
            message.len(),
            message.chars().take(200).collect::<String>()
        );
    }
    Ok(())
}

/// Scripted answers for one sign-in as ana@contoso.com, in a cloud az
/// names `cloud` (as `az cloud show` prints it).
fn signs_in_to(cloud: &str) -> Result<ScriptedAz, Box<dyn Error>> {
    let scripted = ScriptedAz::new()?;
    scripted.respond("login.err", &format!("{DEVICE_LINE}\n"))?;
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token()}).to_string(),
    )?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled"}]).to_string(),
    )?;
    scripted.respond("rest.out", &json!({"value": []}).to_string())?;
    scripted.respond("cloud-show.out", cloud)?;
    Ok(scripted)
}

fn sign_in_service_principal() -> Value {
    let fields =
        json!({"clientId": CLIENT, "tenantId": CONTOSO, "clientSecret": "Sp7SecretValue9"});
    sign_in_params("service_principal", &fields, &json!({}))
}

/// When az isn't in the block's cloud after `az cloud set`, the sign-in is
/// refused before `az login`.
#[tokio::test]
async fn a_block_az_stays_out_of_the_cloud_of_is_refused_before_login() -> TestResult {
    for (cloud, az_is_in, wanted) in [
        ("usgovernment", "AzureCloud\n", "AzureUSGovernment"),
        ("public", "AzureUSGovernment\n", "AzureCloud"),
        ("public", "AzureChinaCloud\n", "AzureCloud"),
    ] {
        let (scripted, state) = (signs_in_to(az_is_in)?, tempfile::tempdir()?);
        let mut app = App::start(AzurePlugin::new(host([]), installed(&scripted), now))?;
        let settings = json!({ "cloud": cloud });
        app.result("configure", configure_params(state.path(), &settings)?)
            .await?;

        let device_code = sign_in_params("device_code", &json!({}), &json!({}));
        let response = app.call("signIn", device_code).await?;
        assert_eq!(error_kind(&response), Some("internal"), "{response}");
        let message = error_message(&response).unwrap_or_default();
        assert!(
            message.contains(wanted) && message.contains("AZURE_CLOUD_NAME"),
            "{message}"
        );
        let calls = scripted.calls()?;
        assert!(
            !calls.iter().any(|call| call.args.starts_with("login")),
            "{calls:?}"
        );
    }
    Ok(())
}

/// Each new config dir is set to the block's cloud, and checked, before az
/// signs in there, and the tenant list's URL names no host.
#[tokio::test]
async fn a_block_with_a_cloud_signs_in_there() -> TestResult {
    let (scripted, state) = (signs_in_to("AzureUSGovernment\n")?, tempfile::tempdir()?);
    let mut app = App::start(AzurePlugin::new(host([]), installed(&scripted), now))?;
    let government = json!({"cloud": "usgovernment"});
    app.result("configure", configure_params(state.path(), &government)?)
        .await?;

    let device_code = sign_in_params("device_code", &json!({}), &json!({}));
    app.request("signIn", device_code).await?;
    app.receive().await?;
    let response = app.receive().await?;
    assert_eq!(
        at(&response, "/result/principal"),
        "ana@contoso.com",
        "{response}"
    );
    app.result("signIn", sign_in_service_principal()).await?;
    let env = app.result("env", json!({})).await?;
    assert_eq!(env_value(&env, "ARM_ENVIRONMENT"), Some("usgovernment"));

    let calls = scripted.calls()?;
    let mut dirs: Vec<&str> = calls.iter().map(|call| call.config_dir.as_str()).collect();
    dirs.dedup();
    assert_eq!(dirs.len(), 2, "{calls:?}");
    for dir in dirs {
        let args: Vec<&str> = calls
            .iter()
            .filter(|call| call.config_dir == dir)
            .map(|call| call.args.as_str())
            .collect();
        assert_eq!(
            args.first(),
            Some(&"cloud set --name AzureUSGovernment --only-show-errors"),
            "{args:?}"
        );
        assert_eq!(
            args.get(1),
            Some(&"cloud show --query name -o tsv --only-show-errors"),
            "{args:?}"
        );
        assert!(
            args.get(2).is_some_and(|arg| arg.starts_with("login")),
            "{args:?}"
        );
        assert!(
            args.contains(
                &"rest --method get --url /tenants?api-version=2022-12-01 -o json --only-show-errors"
            ),
            "{args:?}"
        );
    }
    Ok(())
}

/// `targets` answers the most tenants the plugin keeps, each with a name and
/// a domain of 256 four-byte characters, in one line.
#[tokio::test]
async fn targets_answers_the_most_tenants_with_the_longest_names() -> TestResult {
    let (scripted, state) = (signs_in_to("AzureCloud\n")?, tempfile::tempdir()?);
    let longest = "𝔸".repeat(256);
    let tenants: Vec<Value> = (0..1000)
        .map(|n| {
            json!({"tenantId": format!("{n:08x}-0000-4000-8000-000000000000"),
                   "displayName": longest, "defaultDomain": longest})
        })
        .collect();
    scripted.respond("rest.out", &json!({"value": tenants}).to_string())?;
    let mut app = App::start(AzurePlugin::new(host([]), installed(&scripted), now))?;
    app.configure(state.path()).await?;
    let device_code = sign_in_params("device_code", &json!({}), &json!({}));
    app.request("signIn", device_code).await?;
    app.receive().await?;
    let signed_in = app.receive().await?;
    assert_eq!(at(&signed_in, "/result/principal"), "ana@contoso.com");

    let targets = app.result("targets", json!({"level": "tenant"})).await?;
    let names = at(&targets, "/targets")
        .as_array()
        .map(|targets| targets.iter().filter(|t| t["name"] != CONTOSO).count());
    assert_eq!(names, Some(400));
    Ok(())
}

/// Without a cloud, az signs in to its own, and `ARM_ENVIRONMENT` names the
/// cloud az says it is in when a block could name it.
#[tokio::test]
async fn without_a_cloud_env_names_the_one_az_is_in() -> TestResult {
    for (shown, environment) in [
        ("AzureCloud\n", Some("public")),
        ("AzureUSGovernment\r\n", Some("usgovernment")),
        ("AzureChinaCloud\n", None),
    ] {
        let (scripted, state) = (signs_in_to(shown)?, tempfile::tempdir()?);
        let mut app = start(installed(&scripted), state.path()).await?;
        app.result("signIn", sign_in_service_principal()).await?;
        let env = app.result("env", json!({})).await?;
        assert_eq!(env_value(&env, "ARM_ENVIRONMENT"), environment, "{shown:?}");
        let calls = scripted.calls()?;
        assert!(
            calls.iter().all(|call| !call.args.starts_with("cloud set")),
            "{calls:?}"
        );
    }
    Ok(())
}

/// A block with a cloud sets its copy of the person's login to that cloud
/// before reading it, so it finds only a login there. The person's own
/// config dir is left alone.
#[tokio::test]
async fn detect_reads_the_persons_login_in_the_blocks_cloud() -> TestResult {
    let (scripted, state, local) = (
        signs_in_to("AzureUSGovernment\n")?,
        tempfile::tempdir()?,
        tempfile::tempdir()?,
    );
    fs::write(local.path().join("azureProfile.json"), "{}")?;
    let host = host([(
        "AZURE_CONFIG_DIR".into(),
        local.path().as_os_str().to_owned(),
    )]);
    let mut app = App::start(AzurePlugin::new(host, installed(&scripted), now))?;
    let government = json!({"cloud": "usgovernment"});
    app.result("configure", configure_params(state.path(), &government)?)
        .await?;
    let cli = detect_params(
        &json!([{"kind": "named", "name": "cli"}]),
        &json!({}),
        &json!([]),
    );
    let detected = app.result("detect", cli).await?;
    assert_eq!(at(&detected, "/found"), true, "{detected}");

    let calls = scripted.calls()?;
    let first = calls.first().ok_or("az never ran")?;
    assert_eq!(
        first.args, "cloud set --name AzureUSGovernment --only-show-errors",
        "{calls:?}"
    );
    assert!(
        Path::new(&first.config_dir).starts_with(state.path()),
        "{first:?}"
    );
    assert!(
        calls.iter().all(|call| call.config_dir == first.config_dir),
        "{calls:?}"
    );
    let env = app.result("env", json!({})).await?;
    assert_eq!(env_value(&env, "ARM_ENVIRONMENT"), Some("usgovernment"));
    Ok(())
}

#[tokio::test]
async fn a_failing_az_answers_with_its_error_line_and_kind() -> TestResult {
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    scripted.respond("login.fail", "")?;
    scripted.respond(
        "login.err",
        "WARNING: Retrieving tenants and subscriptions.\nERROR: AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication.\n",
    )?;
    let mut app = start(installed(&scripted), state.path()).await?;
    let response = app
        .call(
            "signIn",
            sign_in_params("device_code", &json!({}), &json!({})),
        )
        .await?;
    assert_eq!(error_kind(&response), Some("accessDenied"), "{response}");
    let message = error_message(&response).unwrap_or_default();
    assert!(
        message.starts_with("az login failed: \"AADSTS50076"),
        "{message}"
    );
    assert_eq!(sign_in_dirs(state.path())?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_service_principal_secret_goes_to_az_on_stdin_and_back_only_in_env() -> TestResult {
    // Letters and digits only, so the Windows script can echo it.
    const SECRET: &str = "Sp7SecretValue9";
    let (scripted, state) = (ScriptedAz::new()?, tempfile::tempdir()?);
    scripted.respond(
        "account-get-access-token.out",
        &json!({"accessToken": token()}).to_string(),
    )?;
    scripted.respond(
        "account-list.out",
        &json!([{"id": PROD, "name": "Prod", "tenantId": CONTOSO, "state": "Enabled"}]).to_string(),
    )?;
    let mut app = start(installed(&scripted), state.path()).await?;
    let fields = json!({"clientId": CLIENT, "tenantId": CONTOSO, "clientSecret": SECRET});
    let identity = app
        .result(
            "signIn",
            sign_in_params("service_principal", &fields, &json!({})),
        )
        .await?;
    assert_eq!(
        at(&identity, "/targets/subscription/id"),
        PROD,
        "{identity}"
    );
    assert_eq!(scripted.stdin()?, SECRET);
    for call in scripted.calls()? {
        assert!(!call.args.contains(SECRET), "{call:?}");
    }
    let env = app.result("env", json!({})).await?;
    assert_eq!(env_value(&env, "ARM_CLIENT_SECRET"), Some(SECRET));

    let written = app.close().await?;
    let carrying: Vec<&String> = written
        .iter()
        .filter(|line| line.contains(SECRET))
        .collect();
    assert_eq!(carrying.len(), 1, "only env's result: {carrying:?}");
    assert!(
        carrying.iter().all(|line| line.contains("\"values\"")),
        "{carrying:?}"
    );
    Ok(())
}

/// Each reads its CA bundle before it connects, so both are under way when
/// the first is kept.
#[tokio::test]
async fn of_two_configures_at_once_with_different_networks_one_is_refused() -> TestResult {
    let (scripted, state, certs) = (
        ScriptedAz::new()?,
        tempfile::tempdir()?,
        tempfile::tempdir()?,
    );
    let mut app = App::start(AzurePlugin::new(host([]), installed(&scripted), now))?;
    let state_dir = state.path().to_str().ok_or("not UTF-8")?;
    for name in ["one.pem", "two.pem"] {
        let bundle = certs.path().join(name);
        fs::write(
            &bundle,
            "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n",
        )?;
        let bundle = bundle.to_str().ok_or("not UTF-8")?;
        app.request(
            "configure",
            json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": state_dir, "caBundleFile": bundle, "callTimeoutsMillis": runbooks_limits()}),
        )
        .await?;
    }
    let answers = [app.receive().await?, app.receive().await?];
    let refused: Vec<&str> = answers.iter().filter_map(error_kind).collect();
    assert_eq!(refused, ["invalidParams"], "{answers:?}");
    Ok(())
}

#[tokio::test]
async fn with_detection_off_configure_sends_nothing_and_starts_no_az() -> TestResult {
    let (scripted, state, local) = (
        signs_in_to("AzureCloud\n")?,
        tempfile::tempdir()?,
        tempfile::tempdir()?,
    );
    fs::write(local.path().join("azureProfile.json"), "{}")?;
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    let proxy_url = format!("http://{}", proxy.local_addr()?);
    let (seen, connections) = mpsc::channel();
    // Each connection closes unanswered, once it is counted.
    let _proxy = thread::spawn(move || proxy.incoming().try_for_each(|_open| seen.send(())));

    let host = host([
        ("AZURE_CONFIG_DIR".into(), local.path().into()),
        ("ARM_USE_OIDC".into(), "true".into()),
        ("ARM_CLIENT_ID".into(), CLIENT.into()),
        ("ARM_TENANT_ID".into(), CONTOSO.into()),
        (
            "ARM_OIDC_REQUEST_URL".into(),
            "https://ids.example/token".into(),
        ),
        ("ARM_OIDC_REQUEST_TOKEN".into(), "fake".into()),
    ]);
    let mut app = App::start(AzurePlugin::new(host, installed(&scripted), now))?;
    let mut params = configure_params(state.path(), &json!({}))?;
    params.as_object_mut().ok_or("not an object")?.extend([
        ("proxy".to_owned(), json!(proxy_url)),
        ("detectionOff".to_owned(), json!(true)),
    ]);
    app.result("configure", params).await?;
    assert_eq!(connections.try_iter().count(), 0);
    let calls = scripted.calls()?;
    assert!(calls.is_empty(), "{calls:?}");

    let sources = json!([{"kind": "env"}, {"kind": "named", "name": "cli"}]);
    let detect = detect_params(&sources, &json!({}), &json!([]));
    let detected = app.result("detect", detect).await?;
    assert_eq!(at(&detected, "/source"), "cli", "{detected}");
    assert_ne!(connections.try_iter().count(), 0);
    assert_ne!(scripted.calls()?.len(), 0);
    Ok(())
}

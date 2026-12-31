//! What a `signOut` leaves, on the fake `az`: no login held and no folder,
//! also when a login that began before it ends after it.

use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use runbooks_credential_azure::AzurePlugin;
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
#[cfg(unix)]
use tokio::time::sleep;

#[cfg(unix)]
use crate::fake_az::PROD;
use crate::fake_az::{AfterMove, CLIENT, CONTOSO, FakeAz, World};
#[cfg(unix)]
use crate::support::SETTLED;
use crate::support::{
    App, TestResult, at, detect_params, env_value, error_kind, error_message, host, now,
    sign_in_dirs, sign_in_params,
};

/// Sets the gate that holds a call in `az`.
type Gate = fn(&mut World, oneshot::Receiver<()>);

const INTERACTIVE_LOGIN: Gate = |world, sent| world.after_interactive_login = Some(sent);
const SERVICE_PRINCIPAL_LOGIN: Gate =
    |world, sent| world.after_service_principal_login = Some(sent);
const SET_DEFAULT: Gate = |world, sent| world.after_move = Some(AfterMove::Waits(sent));
const LIST_LOCATIONS: Gate = |world, sent| world.location_gates.push_back(sent);

/// A call whose `az` runs until the test sends.
struct Held {
    id: i64,
    open: oneshot::Sender<()>,
}

/// Ana, with Prod, on a machine with her own `az` login and a service
/// principal in the environment.
struct Fixture {
    app: App,
    az: FakeAz,
    state: TempDir,
    _local: TempDir,
}

impl Fixture {
    async fn new() -> Result<Self, Box<dyn Error>> {
        let (state, local) = (tempfile::tempdir()?, tempfile::tempdir()?);
        fs::write(local.path().join("azureProfile.json"), "{}")?;
        let az = FakeAz::new(World::one_subscription()?);
        let host = host([
            ("AZURE_CONFIG_DIR".into(), local.path().into()),
            ("ARM_CLIENT_ID".into(), CLIENT.into()),
            ("ARM_CLIENT_SECRET".into(), "fake".into()),
            ("ARM_TENANT_ID".into(), CONTOSO.into()),
        ]);
        let mut app = App::start(AzurePlugin::new(host, az.clone(), now))?;
        app.configure(state.path()).await?;
        Ok(Self {
            app,
            az,
            state,
            _local: local,
        })
    }

    /// The response to request `id`, past any notifications.
    async fn answer(&mut self, id: i64) -> Result<Value, Box<dyn Error>> {
        loop {
            let message = self.app.receive().await?;
            if at(&message, "/id") == id {
                return Ok(message);
            }
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, Box<dyn Error>> {
        let id = self.app.request(method, params).await?;
        self.answer(id).await
    }

    /// Calls `method` and waits until `gate` holds it in `az`.
    async fn hold(
        &mut self,
        method: &str,
        params: Value,
        gate: Gate,
    ) -> Result<Held, Box<dyn Error>> {
        let (open, sent) = oneshot::channel();
        gate(&mut self.az.world(), sent);
        let id = self.app.request(method, params).await?;
        self.az
            .wait_until(|world| {
                world.after_interactive_login.is_none()
                    && world.after_service_principal_login.is_none()
                    && world.after_move.is_none()
                    && world.location_gates.is_empty()
            })
            .await?;
        Ok(Held { id, open })
    }

    /// Lets the `az` of `held` end, and returns the call's response.
    async fn release(&mut self, held: Held) -> Result<Value, Box<dyn Error>> {
        held.open.send(()).map_err(|()| "the call did not wait")?;
        self.answer(held.id).await
    }

    async fn sign_out(&mut self) -> TestResult {
        let signed_out = self.call("signOut", json!({})).await?;
        assert_eq!(at(&signed_out, "/result"), json!({}), "{signed_out}");
        Ok(())
    }

    async fn assert_signed_out(&mut self) -> TestResult {
        let env = self.call("env", json!({})).await?;
        assert_eq!(error_kind(&env), Some("notSignedIn"), "{env}");
        Ok(())
    }
}

fn browser() -> Value {
    sign_in_params("cli", &json!({}), &json!({}))
}

#[tokio::test]
async fn a_sign_out_deletes_every_folder_but_one_it_cannot_and_names_that() -> TestResult {
    for stuck in ["az-1", "az-2", "az-3"] {
        let mut fixture = Fixture::new().await?;
        let signed_in = fixture.call("signIn", browser()).await?;
        assert_eq!(error_kind(&signed_in), None, "{signed_in}");
        assert_eq!(sign_in_dirs(fixture.state.path())?, ["az-1"]);
        for left in ["az-2", "az-3"] {
            fs::create_dir_all(fixture.state.path().join(left))?;
        }
        // On every system, and for root too, deleting a folder fails on a file.
        fs::remove_dir_all(fixture.state.path().join(stuck))?;
        fs::write(fixture.state.path().join(stuck), "")?;

        let refused = fixture.call("signOut", json!({})).await?;
        let message = error_message(&refused).ok_or("signed out")?;
        assert!(message.contains(stuck), "{stuck}: {message}");
        assert_eq!(sign_in_dirs(fixture.state.path())?, [stuck]);
        fixture.assert_signed_out().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_sign_in_that_ends_after_a_sign_out_answers_not_signed_in_and_leaves_no_folder()
-> TestResult {
    let fields = json!({"clientId": CLIENT, "tenantId": CONTOSO, "clientSecret": "fake"});
    let principal = sign_in_params("service_principal", &fields, &json!({}));
    let failure = PluginError::new(ErrorKind::AccessDenied, "az account list failed");
    for (params, gate, fails) in [
        (browser(), INTERACTIVE_LOGIN, None),
        (principal, SERVICE_PRINCIPAL_LOGIN, None),
        (browser(), INTERACTIVE_LOGIN, Some(failure)),
    ] {
        let mut fixture = Fixture::new().await?;
        let held = fixture.hold("signIn", params, gate).await?;
        fixture.sign_out().await?;
        fixture.az.world().list_error = fails;
        let ended = fixture.release(held).await?;
        assert_eq!(error_kind(&ended), Some("notSignedIn"), "{ended}");
        fixture.assert_signed_out().await?;
        assert_eq!(fs::read_dir(fixture.state.path())?.count(), 0, "{ended}");
    }
    Ok(())
}

#[tokio::test]
async fn a_detect_that_ends_after_a_sign_out_finds_nothing_and_leaves_no_folder() -> TestResult {
    for (source, gate) in [
        (json!({"kind": "named", "name": "cli"}), SET_DEFAULT),
        (json!({"kind": "env"}), SERVICE_PRINCIPAL_LOGIN),
    ] {
        let mut fixture = Fixture::new().await?;
        let detect = detect_params(&json!([source]), &json!({}), &json!([]));
        let held = fixture.hold("detect", detect, gate).await?;
        fixture.sign_out().await?;
        let ended = fixture.release(held).await?;
        assert_eq!(at(&ended, "/result"), json!({"found": false}), "{ended}");
        fixture.assert_signed_out().await?;
        assert_eq!(fs::read_dir(fixture.state.path())?.count(), 0, "{source}");
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_detect_waiting_for_a_sign_out_that_cannot_delete_its_folder_finds_nothing() -> TestResult
{
    let mut fixture = Fixture::new().await?;
    let signed_in = fixture.call("signIn", browser()).await?;
    assert_eq!(error_kind(&signed_in), None, "{signed_in}");
    let folder = fixture.state.path().join("az-1");
    let values = json!({"AZURE_CONFIG_DIR": folder.to_str()});
    let source = json!([{"kind": "values", "from": "another-auth", "values": values}]);
    let detect = detect_params(&source, &json!({}), &json!([]));
    let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
    let held = fixture.hold("select", prod, SET_DEFAULT).await?;

    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500))?;
    let answers: Result<_, Box<dyn Error>> = async {
        let sign_out = fixture.app.request("signOut", json!({})).await?;
        let detect = fixture.app.request("detect", detect).await?;
        sleep(SETTLED).await;
        fixture.release(held).await?;
        let signed_out = fixture.answer(sign_out).await?;
        Ok((signed_out, fixture.answer(detect).await?))
    }
    .await;
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;

    let (signed_out, detected) = answers?;
    assert_eq!(error_kind(&signed_out), Some("internal"), "{signed_out}");
    assert!(folder.join("azureProfile.json").is_file(), "{signed_out}");
    let env = fixture.call("env", json!({})).await?;
    assert_eq!(
        (at(&detected, "/result"), error_kind(&env)),
        (json!({"found": false}), Some("notSignedIn")),
        "{detected} {env}"
    );
    Ok(())
}

#[tokio::test]
async fn a_sign_in_after_a_sign_out_keeps_its_folder_and_listing_when_an_earlier_one_ends()
-> TestResult {
    let mut fixture = Fixture::new().await?;
    let earlier = fixture.hold("signIn", browser(), INTERACTIVE_LOGIN).await?;
    fixture.sign_out().await?;
    let later = fixture.call("signIn", browser()).await?;
    assert_eq!(error_kind(&later), None, "{later}");
    let list = json!({"list": "location"});
    let listing = fixture.hold("choices", list, LIST_LOCATIONS).await?;

    let ended = fixture.release(earlier).await?;
    assert_eq!(error_kind(&ended), Some("notSignedIn"), "{ended}");
    let listed = fixture.release(listing).await?;
    assert_eq!(at(&listed, "/result"), json!({"choices": []}), "{listed}");
    let env = fixture.call("env", json!({})).await?;
    let result = at(&env, "/result");
    let held = env_value(&result, "AZURE_CONFIG_DIR").ok_or_else(|| format!("no login: {env}"))?;
    let folders = sign_in_dirs(fixture.state.path())?;
    let [folder] = folders.as_slice() else {
        return Err(format!("not one folder: {folders:?}").into());
    };
    assert_eq!(fixture.state.path().join(folder).to_str(), Some(held));
    Ok(())
}

#[tokio::test]
async fn a_sign_in_that_fails_after_a_sign_out_names_a_folder_it_cannot_delete() -> TestResult {
    let mut fixture = Fixture::new().await?;
    let held = fixture.hold("signIn", browser(), INTERACTIVE_LOGIN).await?;
    let folders = sign_in_dirs(fixture.state.path())?;
    let folder = folders.first().ok_or("no folder")?;
    fixture.sign_out().await?;
    fs::write(fixture.state.path().join(folder), "")?;

    let ended = fixture.release(held).await?;
    assert_eq!(error_kind(&ended), Some("internal"), "{ended}");
    let message = error_message(&ended).ok_or("signed in")?;
    assert!(message.contains(folder.as_str()), "{message}");
    Ok(())
}

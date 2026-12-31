//! `choices` for a list of locations, and calls sent while another runs `az`,
//! on the fake `az`.

use std::cell::Cell;
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::iter;

use runbooks_credential_azure::{AzurePlugin, REACH_WITHIN};
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use serde_json::{Value, json};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::sync::oneshot;
use tokio::time::sleep;

use crate::fake_az::{
    AfterMove, CLIENT, CONTOSO, Call, DEV, FABRIKAM, FakeAz, PROD, World, subscription_id,
    tenant_id,
};
use crate::service_principal::OIDC_FILE;
use crate::support::{
    App, SETTLED, TestResult, at, detect_params, env_value, error_kind, host, location, now,
    sign_in_params,
};

thread_local! {
    /// The time [`clock`] tells. A test's plugin runs on the test's thread.
    static TIME: Cell<OffsetDateTime> = const { Cell::new(now()) };
}

fn clock() -> OffsetDateTime {
    TIME.get()
}

/// A location list whose `az` runs until the test sends.
struct Held {
    id: i64,
    open: oneshot::Sender<()>,
}

struct Fixture {
    app: App,
    az: FakeAz,
    _state: TempDir,
    /// The responses no test has asked for yet, by request id.
    answered: HashMap<i64, Value>,
}

impl Fixture {
    async fn new(world: World, vars: &[(&str, &str)]) -> Result<Self, Box<dyn Error>> {
        TIME.set(now());
        let state = tempfile::tempdir()?;
        let az = FakeAz::new(world);
        let vars = vars
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()));
        let mut app = App::start(AzurePlugin::new(host(vars), az.clone(), clock))?;
        app.configure(state.path()).await?;
        Ok(Self {
            app,
            az,
            _state: state,
            answered: HashMap::new(),
        })
    }

    /// Ana, signed in with a browser, with Dev chosen, which has East US.
    async fn in_dev() -> Result<Self, Box<dyn Error>> {
        let mut world = World::two_tenants()?;
        let east_us = location("eastus", "East US", None)?;
        world.locations.insert(subscription_id(DEV)?, vec![east_us]);
        let mut fixture = Self::new(world, &[]).await?;
        let browser = sign_in_params("cli", &json!({}), &json!({}));
        let sign_in = fixture.app.request("signIn", browser).await?;
        fixture.answer(sign_in).await?;
        let dev = json!({"targets": {"tenant": CONTOSO, "subscription": DEV}});
        fixture.app.result("select", dev).await?;
        Ok(fixture)
    }

    /// An app signed in from a token file, with Prod chosen. Its access
    /// token expires in an hour.
    async fn federated() -> Result<Self, Box<dyn Error>> {
        let vars = [
            ("ARM_CLIENT_ID", CLIENT),
            ("ARM_TENANT_ID", CONTOSO),
            ("ARM_SUBSCRIPTION_ID", PROD),
            ("ARM_USE_OIDC", "true"),
            ("ARM_OIDC_TOKEN_FILE_PATH", OIDC_FILE),
        ];
        let world = World::service_principal()?;
        let mut fixture = Self::new(world, &vars).await?;
        let from_env = detect_params(&json!([{"kind": "env"}]), &json!({}), &json!([]));
        fixture.app.result("detect", from_env).await?;
        Ok(fixture)
    }

    /// Asks for a location list and waits until its `az` runs.
    async fn hold_listing(&mut self) -> Result<Held, Box<dyn Error>> {
        let (open, gate) = oneshot::channel();
        self.az.world().location_gates.push_back(gate);
        let id = self.app.request("choices", location_list()).await?;
        self.az
            .wait_until(|world| world.location_gates.is_empty())
            .await
            .map_err(|error| format!("az did not start: {error}"))?;
        Ok(Held { id, open })
    }

    /// The response to request `id`, in whatever order they come.
    async fn answer(&mut self, id: i64) -> Result<Value, Box<dyn Error>> {
        loop {
            if let Some(response) = self.answered.remove(&id) {
                return Ok(response);
            }
            let message = self.app.receive().await?;
            if let Some(answers) = message.get("id").and_then(Value::as_i64) {
                self.answered.insert(answers, message);
            }
        }
    }

    /// Asserts that `method`, sent while `listing` runs, signs in or sets
    /// az's default only once `listing` has ended, and that both are
    /// answered.
    async fn assert_waits_for(&mut self, listing: Held, method: &str, params: Value) -> TestResult {
        let before = self.az.world().calls.len();
        let waiting = self.app.request(method, params).await?;
        sleep(SETTLED).await;
        let during = self.az.world().calls.split_off(before);
        assert_eq!(during, Vec::new(), "{method} during a listing");

        listing
            .open
            .send(())
            .map_err(|()| format!("{method} stopped the listing"))?;
        for id in [listing.id, waiting] {
            let answer = self.answer(id).await;
            let answer = answer.map_err(|error| format!("{method} after a listing: {error}"))?;
            assert!(answer.get("result").is_some(), "{method}: {answer}");
        }
        let after = self.az.world().calls.split_off(before);
        assert!(
            after.iter().any(|call| matches!(
                call,
                Call::Login { .. }
                    | Call::LoginServicePrincipal { .. }
                    | Call::SetSubscription { .. }
            )),
            "{method} after a listing: {after:?}"
        );
        Ok(())
    }

    /// Asserts that `method`, sent while `listings` run, is answered without
    /// waiting for them, that each is stopped and answers `cancelled`, and
    /// that their folder is deleted only once each location list's `az` has
    /// ended.
    async fn assert_stops(
        &mut self,
        listings: Vec<Held>,
        method: &str,
        params: Value,
    ) -> TestResult {
        let call = format!("{method} {params} with {} running", listings.len());
        let stopping = self.app.request(method, params).await?;
        let stopped = self.answer(stopping).await;
        let stopped = stopped.map_err(|error| format!("{call}: {error}"))?;
        assert!(stopped.get("result").is_some(), "{call}: {stopped}");
        for listing in listings {
            let listed = self.answer(listing.id).await;
            let listed = listed.map_err(|error| format!("listing, {call}: {error}"))?;
            assert_eq!(error_kind(&listed), Some("cancelled"), "{call}: {listed}");
            assert!(listing.open.is_closed(), "{call}: az still runs");
        }
        let deleted_early = self.az.world().deleted_early;
        assert!(!deleted_early, "{call}: the folder went before az ended");
        Ok(())
    }

    /// Lets the `az` of a `listing` in Dev end, and asserts that `call`,
    /// sent while it ran, didn't stop it.
    async fn assert_lists(&mut self, listing: Held, call: &str) -> TestResult {
        listing
            .open
            .send(())
            .map_err(|()| format!("{call} stopped the listing"))?;
        let listed = self.answer(listing.id).await?;
        assert_eq!(
            at(&listed, "/result"),
            json!({"choices": [{"value": "eastus", "label": "East US"}]}),
            "{call}: {listed}"
        );
        Ok(())
    }
}

fn location_list() -> Value {
    json!({"list": "location"})
}

/// The params of a detect that finds an app signed in from a token file, with
/// no subscription named.
fn app_without_a_subscription() -> Value {
    let values = json!([{"kind": "values", "from": "another-auth", "values": {
        "AZURE_CLIENT_ID": CLIENT,
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_FEDERATED_TOKEN_FILE": OIDC_FILE,
    }}]);
    detect_params(&values, &json!({}), &json!([]))
}

/// The params of a signIn with a browser, and of one as a service principal.
fn sign_ins(pins: &Value) -> [Value; 2] {
    let fields = json!({"clientId": CLIENT, "tenantId": CONTOSO, "clientSecret": "fake"});
    [
        sign_in_params("cli", &json!({}), pins),
        sign_in_params("service_principal", &fields, pins),
    ]
}

#[tokio::test(start_paused = true)]
async fn env_targets_and_reach_answer_while_a_listing_runs() -> TestResult {
    let mut fixture = Fixture::in_dev().await?;
    let listing = fixture.hold_listing().await?;
    for (method, params) in [
        ("env", json!({})),
        ("targets", json!({"level": "tenant"})),
        ("reach", json!({"level": "tenant", "ids": [CONTOSO]})),
    ] {
        fixture
            .app
            .result(method, params)
            .await
            .map_err(|error| format!("{method} during a listing: {error}"))?;
    }
    fixture.assert_lists(listing, "env, targets or reach").await
}

#[tokio::test(start_paused = true)]
async fn a_sign_out_stops_every_running_listing_and_is_answered() -> TestResult {
    let mut fixture = Fixture::in_dev().await?;
    let listings = vec![fixture.hold_listing().await?, fixture.hold_listing().await?];
    fixture.assert_stops(listings, "signOut", json!({})).await
}

#[tokio::test(start_paused = true)]
async fn a_sign_out_stops_a_listing_that_is_renewing_the_sign_in() -> TestResult {
    let mut fixture = Fixture::federated().await?;
    TIME.set(clock().saturating_add(Duration::HOUR));
    let (open, gate) = oneshot::channel();
    fixture.az.world().after_service_principal_login = Some(gate);
    let id = fixture.app.request("choices", location_list()).await?;
    fixture
        .az
        .wait_until(|world| world.after_service_principal_login.is_none())
        .await?;
    let renewing = Held { id, open };
    fixture
        .assert_stops(vec![renewing], "signOut", json!({}))
        .await
}

#[tokio::test(start_paused = true)]
async fn a_sign_out_does_not_wait_for_a_listing_sent_right_behind_it() -> TestResult {
    let mut fixture = Fixture::in_dev().await?;
    let (_never, gate) = oneshot::channel();
    fixture.az.world().location_gates.push_back(gate);
    let sign_out = fixture.app.request("signOut", json!({})).await?;
    let listing = fixture.app.request("choices", location_list()).await?;
    let signed_out = fixture.answer(sign_out).await;
    let signed_out = signed_out.map_err(|error| format!("signOut: {error}"))?;
    assert!(signed_out.get("result").is_some(), "{signed_out}");
    let listed = fixture.answer(listing).await?;
    assert_eq!(error_kind(&listed), Some("notSignedIn"), "{listed}");
    Ok(())
}

/// The first call that runs `az` still does when the signOut comes, and the
/// rest wait behind it. Each goes first once.
#[tokio::test(start_paused = true)]
async fn a_sign_out_stops_no_env_targets_select_sign_in_to_or_reach() -> TestResult {
    let prod = json!({"targets": {"tenant": CONTOSO, "subscription": PROD}});
    let calls = [
        ("env", json!({})),
        ("targets", json!({"level": "tenant"})),
        ("select", prod.clone()),
        ("signInTo", json!({"level": "tenant", "id": FABRIKAM})),
        ("reach", json!({"level": "tenant", "ids": [FABRIKAM]})),
    ];
    let sign_out = ("signOut", json!({}));
    for first in &calls {
        let mut fixture = Fixture::in_dev().await?;
        fixture.az.world().hung.insert(tenant_id(FABRIKAM)?);
        // After a select that fails, env runs `az` to put its default back.
        let failed = PluginError::new(ErrorKind::Internal, "az account set failed");
        fixture.az.world().after_move = Some(AfterMove::Fails(failed));
        fixture.app.call("select", prod.clone()).await?;
        let (open, gate) = oneshot::channel();
        fixture.az.world().after_move = Some(AfterMove::Waits(gate));

        let mut sent = Vec::new();
        for (method, params) in iter::once(first).chain(&calls).chain([&sign_out]) {
            let id = fixture.app.request(method, params.clone()).await?;
            sent.push((method, id));
            sleep(SETTLED).await;
        }
        open.send(())
            .map_err(|()| format!("signOut stopped {}", first.0))?;
        fixture.az.world().hung.clear();
        sleep(REACH_WITHIN).await;
        for (method, id) in sent {
            let answer = fixture.answer(id).await?;
            let answered = answer.get("result").is_some();
            assert!(answered, "{method}, {} first: {answer}", first.0);
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_that_replaces_the_login_stops_a_running_listing_and_is_answered() -> TestResult {
    for params in sign_ins(&json!({"subscription": PROD})) {
        let mut fixture = Fixture::in_dev().await?;
        let before = fixture.app.result("env", json!({})).await?;
        let old = env_value(&before, "AZURE_CONFIG_DIR").ok_or("no AZURE_CONFIG_DIR")?;
        let listing = fixture.hold_listing().await?;
        fixture
            .assert_stops(vec![listing], "signIn", params.clone())
            .await?;
        assert!(!fs::exists(old)?, "{params}: the old folder is left");
        let after = fixture.app.result("env", json!({})).await?;
        assert_eq!(
            env_value(&after, "AZURE_SUBSCRIPTION_ID"),
            Some(PROD),
            "{params}"
        );
    }
    Ok(())
}

/// One fails in `az login`, and one after it, on a pin the login can't meet.
#[tokio::test(start_paused = true)]
async fn a_sign_in_that_fails_stops_no_listing() -> TestResult {
    let mut fixture = Fixture::in_dev().await?;
    let refused = PluginError::new(ErrorKind::AccessDenied, "az login failed");
    for (login_error, pins, kind) in [
        (Some(refused), json!({}), "accessDenied"),
        (None, json!({"subscription": "Unknown"}), "pinMismatch"),
    ] {
        fixture.az.world().login_error = login_error;
        for params in sign_ins(&pins) {
            let listing = fixture.hold_listing().await?;
            let call = format!("signIn {params}");
            let sign_in = fixture.app.request("signIn", params).await?;
            let failed = fixture.answer(sign_in).await;
            let failed = failed.map_err(|error| format!("{call}: {error}"))?;
            assert_eq!(error_kind(&failed), Some(kind), "{call}: {failed}");
            fixture.assert_lists(listing, &call).await?;
        }
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_detect_that_finds_another_login_deletes_the_old_folder_only_after_a_running_listing()
-> TestResult {
    let mut fixture = Fixture::in_dev().await?;
    let before = fixture.app.result("env", json!({})).await?;
    let old = env_value(&before, "AZURE_CONFIG_DIR").ok_or("no AZURE_CONFIG_DIR")?;
    let another = json!([{"kind": "values", "from": "another-auth", "values": {
        "AZURE_CLIENT_ID": CLIENT,
        "AZURE_CLIENT_SECRET": "fake",
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_SUBSCRIPTION_ID": PROD,
    }}]);
    let another = detect_params(&another, &json!({}), &json!([]));

    let listing = fixture.hold_listing().await?;
    let detect = fixture.app.request("detect", another).await?;
    fixture.az.wait_for_default(PROD).await?;
    sleep(SETTLED).await;
    assert!(fs::exists(old)?, "deleted while the listing runs");

    fixture.assert_lists(listing, "detect").await?;
    let found = fixture.answer(detect).await?;
    assert_eq!(at(&found, "/result/source"), "another-auth", "{found}");
    assert!(!fs::exists(old)?, "the old folder is left");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn select_sign_in_to_and_detect_change_azs_login_only_after_a_running_listing() -> TestResult
{
    let mut fixture = Fixture::in_dev().await?;
    let env = fixture.app.result("env", json!({})).await?;
    let own_dev = json!([{"kind": "values", "from": "azure-auth", "values": {
        "AZURE_CONFIG_DIR": env_value(&env, "AZURE_CONFIG_DIR"),
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_SUBSCRIPTION_ID": DEV,
    }}]);
    for (method, params) in [
        (
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": PROD}}),
        ),
        ("signInTo", json!({"level": "tenant", "id": FABRIKAM})),
        ("detect", detect_params(&own_dev, &json!({}), &json!([]))),
    ] {
        let listing = fixture.hold_listing().await?;
        fixture.assert_waits_for(listing, method, params).await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_renewal_that_comes_due_while_a_listing_runs_signs_in_only_after_it() -> TestResult {
    let mut fixture = Fixture::federated().await?;
    for (method, params) in [("env", json!({})), ("choices", location_list())] {
        let listing = fixture.hold_listing().await?;
        let expired = clock().saturating_add(Duration::HOUR);
        TIME.set(expired);
        fixture.az.world().expires_at = Some(expired.saturating_add(Duration::HOUR));
        fixture.assert_waits_for(listing, method, params).await?;
    }
    Ok(())
}

/// Without an expiry from az, a renewal is always due.
#[tokio::test(start_paused = true)]
async fn a_list_refused_for_want_of_a_subscription_runs_no_az_while_a_renewal_is_due() -> TestResult
{
    let choosing = World::service_principal()?;
    let mut no_subscription = World::service_principal()?;
    no_subscription.accounts.subscriptions.clear();
    no_subscription.accounts.defaults.clear();
    for (mut world, refusal) in [
        (choosing, "notSignedIn"),
        (no_subscription, "invalidParams"),
    ] {
        world.expires_at = None;
        let mut fixture = Fixture::new(world, &[]).await?;
        let app = app_without_a_subscription();
        fixture.app.result("detect", app).await?;

        let before = fixture.az.world().calls.len();
        let refused = fixture.app.call("choices", location_list()).await?;
        assert_eq!(error_kind(&refused), Some(refusal), "{refused}");
        let ran = fixture.az.world().calls.split_off(before);
        assert_eq!(ran, Vec::new(), "{refused}");
    }
    Ok(())
}

/// The first env holds up a second, and a detect whose sign-in replaces the
/// one the second is to renew.
#[tokio::test(start_paused = true)]
async fn an_env_that_waits_until_a_sign_in_has_no_choice_runs_no_login() -> TestResult {
    let mut fixture = Fixture::federated().await?;
    TIME.set(clock().saturating_add(Duration::HOUR));
    let (open, gate) = oneshot::channel();
    fixture.az.world().expires_at = None;
    fixture.az.world().after_move = Some(AfterMove::Waits(gate));
    fixture.app.request("env", json!({})).await?;
    fixture
        .az
        .wait_until(|world| world.after_move.is_none())
        .await?;
    let second = fixture.app.request("env", json!({})).await?;
    sleep(SETTLED).await;
    let detect = app_without_a_subscription();
    fixture.app.request("detect", detect).await?;
    sleep(SETTLED).await;

    let before = fixture.az.world().calls.len();
    open.send(())
        .map_err(|()| "the first env was not waiting")?;
    let answer = fixture.answer(second).await?;
    assert_eq!(error_kind(&answer), Some("notSignedIn"), "{answer}");
    let ran = fixture.az.world().calls.split_off(before);
    assert_eq!(ran, Vec::new(), "{answer}");
    Ok(())
}

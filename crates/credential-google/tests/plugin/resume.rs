//! A resumed session: after the app restarts, a new plugin process with the
//! block's own stateDir detects from the values its `env` gave before, from
//! the block's own id.

use serde_json::{Map, Value, json};

use crate::support::{
    App, BARE_TOKEN, TestResult, USER_ADC, at, configure_params, detect, env_value, gcloud_root,
    google, sign_in,
};

const BLOCK: &str = "gcp-auth";

/// `env`'s values by name, as the engine saves them.
fn saved(env: &Value) -> TestResult<Map<String, Value>> {
    let mut values = Map::new();
    for value in env["values"].as_array().ok_or("no values")? {
        let name = value["name"].as_str().ok_or("no name")?;
        values.insert(name.to_owned(), value["value"].clone());
    }
    Ok(values)
}

fn own_values(values: &Map<String, Value>) -> Value {
    detect(&json!([{"kind": "values", "from": BLOCK, "values": values}]))
}

/// gcloud's configuration other than the active one: a run's gcloud must
/// still use it after the restart.
#[tokio::test]
async fn a_new_process_takes_back_the_blocks_own_login() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure(&state).await?;
    let identity = app
        .ok(
            "signIn",
            "signInResult",
            sign_in("gcloud", &json!({"configuration": "default"})),
        )
        .await?;
    let given = app.ok("env", "envResult", json!({})).await?;
    app.close().await?;

    let mut resumed = App::start(&env, &google)?;
    resumed.configure(&state).await?;
    let found = resumed
        .ok("detect", "detectResult", own_values(&saved(&given)?))
        .await?;
    assert_eq!(at(&found, "/source"), BLOCK);
    for field in ["/principal", "/kind", "/targets", "/expiresAt"] {
        assert_eq!(
            at(&found, &format!("/identity{field}")),
            at(&identity, field),
            "{field}"
        );
    }
    assert_eq!(resumed.ok("env", "envResult", json!({})).await?, given);
    Ok(())
}

#[tokio::test]
async fn another_clouds_values_or_a_changed_token_are_no_login() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    let mut app = App::start(&[], &google)?;
    app.configure(dir.path()).await?;
    let aws = Map::from_iter([
        ("AWS_ACCESS_KEY_ID".to_owned(), json!("AKIATESTKEY")),
        (
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            json!("test-secret-access-key"),
        ),
        ("AWS_REGION".to_owned(), json!("eu-west-1")),
    ]);
    let found = app.ok("detect", "detectResult", own_values(&aws)).await?;
    assert_eq!(found, json!({"found": false}));
    app.close().await?;

    let mut app = App::start(&[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN)], &google)?;
    app.configure(dir.path()).await?;
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    let mut values = saved(&app.ok("env", "envResult", json!({})).await?)?;
    app.close().await?;
    let changed = "ya29.SENTINEL-CHANGED-TOKEN";
    for name in ["GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"] {
        values.insert(name.to_owned(), json!(changed));
    }

    let mut resumed = App::start(&[], &google)?;
    resumed.configure(dir.path()).await?;
    let response = resumed.call("detect", own_values(&values)).await?;
    assert_ne!(at(&response, "/result/found"), true, "{response}");
    resumed.error("env", json!({}), "notSignedIn").await?;
    for (_, line) in resumed.close().await? {
        assert!(!line.contains(changed), "{line}");
    }
    Ok(())
}

/// A region the sign-in picked, or its choice of none, outlives a restart,
/// though the block names another.
#[tokio::test]
async fn a_new_process_keeps_the_sign_ins_region_choice() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let settings = json!({"defaultRegion": "us-east1"});
    let google = google();
    let longest = format!("a{}", "-0".repeat(31));
    for (n, region) in ["asia-south1", "", &longest].into_iter().enumerate() {
        let state = dir.path().join(n.to_string());
        let mut app = App::start(&env, &google)?;
        app.configure_with(&state, &settings).await?;
        let fields = json!({"defaultRegion": region});
        app.ok("signIn", "signInResult", sign_in("gcloud", &fields))
            .await?;
        let given = app.ok("env", "envResult", json!({})).await?;
        app.close().await?;

        let mut resumed = App::start(&env, &google)?;
        resumed.configure_with(&state, &settings).await?;
        resumed
            .ok("detect", "detectResult", own_values(&saved(&given)?))
            .await?;
        let env = resumed.ok("env", "envResult", json!({})).await?;
        assert_eq!(env, given, "{region:?}");
    }
    Ok(())
}

/// After signOut the block's region is in force again, in this process and
/// the next.
#[tokio::test]
async fn sign_out_forgets_the_sign_ins_region_choice() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let settings = json!({"defaultRegion": "us-east1"});
    let google = google();
    let picked = sign_in("gcloud", &json!({"defaultRegion": "asia-south1"}));
    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &settings).await?;
    app.ok("signIn", "signInResult", picked.clone()).await?;
    app.ok("signOut", "signOutResult", json!({})).await?;
    app.close().await?;

    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &settings).await?;
    assert_eq!(detected_region(&mut app).await?, "us-east1", "restarted");
    app.ok("signIn", "signInResult", picked).await?;
    app.ok("signOut", "signOutResult", json!({})).await?;
    assert_eq!(detected_region(&mut app).await?, "us-east1", "same process");
    Ok(())
}

/// A sign-in takes effect at once, and one that fails leaves the last
/// choice in this process and the next.
#[tokio::test]
async fn a_failed_sign_in_keeps_the_last_region_choice() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    std::fs::write(
        std::path::Path::new(&root).join("configurations/config_other"),
        "[core]\naccount = ana@example.org\n",
    )?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let settings = json!({"defaultRegion": "us-east1"});
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &settings).await?;
    let picked = sign_in("gcloud", &json!({"defaultRegion": "asia-south1"}));
    app.ok("signIn", "signInResult", picked).await?;
    assert_eq!(detected_region(&mut app).await?, "asia-south1", "signed in");
    let refused = sign_in(
        "gcloud",
        &json!({"configuration": "other", "defaultRegion": "europe-west2"}),
    );
    app.error("signIn", refused, "notSignedIn").await?;
    app.close().await?;

    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &settings).await?;
    assert_eq!(detected_region(&mut app).await?, "asia-south1", "restarted");
    Ok(())
}

/// A field equal to the block's region is no pick, so a resumed sign-in
/// follows the block's region once it changes.
#[tokio::test]
async fn a_sign_in_with_the_blocks_own_region_follows_the_block() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &json!({"defaultRegion": "us-east1"}))
        .await?;
    let prefilled = sign_in("gcloud", &json!({"defaultRegion": "us-east1"}));
    app.ok("signIn", "signInResult", prefilled).await?;
    let given = app.ok("env", "envResult", json!({})).await?;
    app.close().await?;

    let mut resumed = App::start(&env, &google)?;
    resumed
        .configure_with(&state, &json!({"defaultRegion": "us-west1"}))
        .await?;
    resumed
        .ok("detect", "detectResult", own_values(&saved(&given)?))
        .await?;
    let env = resumed.ok("env", "envResult", json!({})).await?;
    let (region, _, _) = env_value(&env, "CLOUDSDK_COMPUTE_REGION").ok_or("no region")?;
    assert_eq!(region, "us-west1");
    Ok(())
}

/// signOut deletes the region choice even when it can't delete the
/// credentials, and names what it couldn't delete.
#[tokio::test]
async fn sign_out_forgets_the_region_choice_when_a_delete_fails() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let settings = json!({"defaultRegion": "us-east1"});
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &settings).await?;
    let picked = sign_in("gcloud", &json!({"defaultRegion": "asia-south1"}));
    app.ok("signIn", "signInResult", picked).await?;
    let undeletable = state.join("credentials.json");
    std::fs::create_dir_all(undeletable.join("inside"))?;
    let error = app.error("signOut", json!({}), "internal").await?;
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    assert!(
        message.contains(&undeletable.display().to_string()),
        "{message}"
    );
    app.close().await?;
    std::fs::remove_dir_all(&undeletable)?;

    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &settings).await?;
    assert_eq!(detected_region(&mut app).await?, "us-east1");
    Ok(())
}

#[tokio::test]
async fn a_sign_in_with_the_blocks_own_region_forgets_an_earlier_pick() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &json!({"defaultRegion": "us-east1"}))
        .await?;
    for region in ["asia-south1", "us-east1"] {
        let fields = json!({"defaultRegion": region});
        app.ok("signIn", "signInResult", sign_in("gcloud", &fields))
            .await?;
    }
    app.close().await?;

    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &json!({"defaultRegion": "us-west1"}))
        .await?;
    assert_eq!(detected_region(&mut app).await?, "us-west1");
    Ok(())
}

#[tokio::test]
async fn a_choice_of_no_region_outlives_a_block_that_names_one() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &json!({})).await?;
    let fields = json!({"defaultRegion": ""});
    app.ok("signIn", "signInResult", sign_in("gcloud", &fields))
        .await?;
    app.close().await?;

    let mut app = App::start(&env, &google)?;
    app.configure_with(&state, &json!({"defaultRegion": "us-west1"}))
        .await?;
    assert_eq!(detected_region(&mut app).await?, "europe-west1");
    Ok(())
}

#[tokio::test]
async fn a_region_choice_that_cannot_be_saved_or_deleted_names_its_path() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [("CLOUDSDK_CONFIG", root.as_str())];
    let state = dir.path().join("state");
    let mut app = App::start(&env, &google())?;
    app.configure_with(&state, &json!({"defaultRegion": "us-east1"}))
        .await?;
    let blocked = state.join("default-region");
    std::fs::create_dir_all(blocked.join("inside"))?;
    for (region, failed) in [("us-east1", "deleted"), ("asia-south1", "saved")] {
        let fields = json!({"defaultRegion": region});
        let error = app
            .error("signIn", sign_in("gcloud", &fields), "internal")
            .await?;
        let message = at(&error, "/message");
        let message = message.as_str().unwrap_or_default();
        let expected = format!("{} could not be {failed}: ", blocked.display());
        assert!(message.contains(&expected), "{message}");
    }
    Ok(())
}

/// The region `env` gives after detecting gcloud's login.
async fn detected_region(app: &mut App) -> TestResult<String> {
    let gcloud = detect(&json!([{"kind": "named", "name": "gcloud"}]));
    app.ok("detect", "detectResult", gcloud).await?;
    let given = app.ok("env", "envResult", json!({})).await?;
    let (region, _, _) = env_value(&given, "CLOUDSDK_COMPUTE_REGION").ok_or("no region")?;
    Ok(region.to_owned())
}

/// A saved region that isn't one stops configure, rather than being dropped.
#[tokio::test]
async fn configure_refuses_a_saved_region_that_is_not_one() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("default-region"), "SENTINEL REGION")?;
    let mut app = App::start(&[], &google())?;
    let params = configure_params(dir.path(), &json!({}))?;
    let error = app.error("configure", params, "internal").await?;
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    assert!(message.contains("is not a region name"), "{message}");
    assert!(!message.contains("SENTINEL"), "{message}");
    Ok(())
}

use std::path::Path;

use runbooks_credential_google::MAX_ZONE_PAGES;
use serde_json::{Value, json};

use crate::support::{App, BARE_TOKEN, Google, TestResult, WAIT, at, detect, google};

/// The plugin, signed in with an access token from the environment.
async fn signed_in(google: &Google, dir: &Path) -> TestResult<(App, Value)> {
    let mut app = App::start(&[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN)], google)?;
    let configured = app.configure(dir).await?;
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    Ok((app, configured))
}

async fn select(app: &mut App) -> TestResult {
    let project = json!({"targets": {"project": "sandbox-1234"}});
    app.ok("select", "selectResult", project).await?;
    Ok(())
}

fn values(result: &Value) -> Vec<&str> {
    result["choices"].as_array().map_or_default(|choices| {
        choices
            .iter()
            .filter_map(|choice| choice["value"].as_str())
            .collect()
    })
}

#[tokio::test]
async fn region_and_zone_list_the_selected_projects_zones() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google
        .zone("us-central1-b", "us-central1")?
        .zone("europe-west1-c", "europe-west1")?
        .zone("us-central1-a", "us-central1")?
        .zone("asia-east1-a", "asia-east1")?;
    let (mut app, configured) = signed_in(&google, dir.path()).await?;
    assert_eq!(at(&configured, "/choiceLists"), json!(["region", "zone"]));
    select(&mut app).await?;

    let regions = app
        .ok("choices", "choicesResult", json!({"list": "region"}))
        .await?;
    assert_eq!(
        regions,
        json!({"choices": [
            {"value": "asia-east1", "label": "asia-east1"},
            {"value": "europe-west1", "label": "europe-west1"},
            {"value": "us-central1", "label": "us-central1"},
        ]})
    );
    let zones = app
        .ok("choices", "choicesResult", json!({"list": "zone"}))
        .await?;
    assert_eq!(
        values(&zones),
        [
            "asia-east1-a",
            "europe-west1-c",
            "us-central1-a",
            "us-central1-b"
        ]
    );
    let in_region = json!({"list": "zone", "parent": "us-central1"});
    let zones = app.ok("choices", "choicesResult", in_region).await?;
    assert_eq!(values(&zones), ["us-central1-a", "us-central1-b"]);
    Ok(())
}

/// The region and zone lists asked together each read zones.list once and
/// get their own answer.
#[tokio::test]
async fn region_and_zone_lists_asked_together_are_each_answered() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.zone("us-central1-a", "us-central1")?;
    let (mut app, _configured) = signed_in(&google, dir.path()).await?;
    select(&mut app).await?;
    let region = app.send("choices", json!({"list": "region"})).await?;
    let zone = app.send("choices", json!({"list": "zone"})).await?;
    let mut answers = Vec::new();
    for _ in 0..2 {
        answers.push(app.next_message("choices", WAIT).await?);
    }
    let answer = |id: u64| {
        answers
            .iter()
            .find(|answer| at(answer, "/id") == id)
            .map(|answer| values(&answer["result"]))
            .ok_or_else(|| format!("{id} unanswered"))
    };
    assert_eq!(answer(region)?, ["us-central1"]);
    assert_eq!(answer(zone)?, ["us-central1-a"]);
    assert_eq!(google.zone_pages(), 2);
    Ok(())
}

#[tokio::test]
async fn choices_need_a_selected_project_and_region_takes_no_parent() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.zone("us-central1-a", "us-central1")?;
    let mut app = App::start(&[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN)], &google)?;
    app.configure(dir.path()).await?;
    let region = json!({"list": "region"});
    app.error("choices", region.clone(), "notSignedIn").await?;

    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    app.error("choices", region, "notSignedIn").await?;
    let none = json!({"targets": {"project": null}});
    app.ok("select", "selectResult", none).await?;
    app.error("choices", json!({"list": "zone"}), "notSignedIn")
        .await?;

    select(&mut app).await?;
    let parent = json!({"list": "region", "parent": "us-central1"});
    app.error("choices", parent, "invalidParams").await?;
    assert_eq!(google.zone_pages(), 0);
    Ok(())
}

/// A 403's `ErrorInfo` reason says what is missing.
#[tokio::test]
async fn a_refused_zones_list_says_what_is_missing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    let (mut app, _configured) = signed_in(&google, dir.path()).await?;
    select(&mut app).await?;
    for (reason, message) in [
        (
            "SERVICE_DISABLED",
            "The Compute Engine API is disabled in project \"sandbox-1234\". Enable compute.googleapis.com there.",
        ),
        (
            "ACCESS_TOKEN_SCOPE_INSUFFICIENT",
            "This sign-in's token lacks a Compute Engine scope: compute.readonly, compute or cloud-platform.",
        ),
        (
            "IAM_PERMISSION_DENIED",
            "The signed-in identity lacks compute.zones.list in project \"sandbox-1234\".",
        ),
        (
            "USER_PROJECT_DENIED",
            "Google refused to list Compute Engine zones in project \"sandbox-1234\". That needs the Compute Engine API enabled there, a compute or cloud-platform scope, and compute.zones.list on the project.",
        ),
    ] {
        google.refuse_zones(reason);
        let error = app
            .error("choices", json!({"list": "zone"}), "accessDenied")
            .await?;
        assert_eq!(at(&error, "/message"), message, "{reason}");
    }
    Ok(())
}

#[tokio::test]
async fn zones_stop_at_the_page_cap_when_pages_never_end() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.endless();
    let (mut app, _configured) = signed_in(&google, dir.path()).await?;
    select(&mut app).await?;

    let error = app
        .error("choices", json!({"list": "region"}), "internal")
        .await?;
    assert_eq!(
        at(&error, "/message"),
        format!("zones.list kept paging past {MAX_ZONE_PAGES} pages")
    );
    assert_eq!(google.zone_pages(), MAX_ZONE_PAGES);
    Ok(())
}

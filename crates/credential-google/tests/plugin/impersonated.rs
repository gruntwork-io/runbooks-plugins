//! `impersonated_service_account` documents, as
//! `gcloud auth application-default login --impersonate-service-account`
//! writes them: a user login or a key, signed in as the service account it
//! impersonates.

use serde_json::{Value, json};

use crate::support::{
    App, CLOUD_PLATFORM, Grant, NOW, TestResult, USER_ACCESS_TOKEN, USER_ADC, at, env_value,
    gcloud_root, google, rsa_key, sa_key,
};

const TARGET_SA: &str = "target@sandbox-1234.iam.gserviceaccount.com";
const DELEGATE: &str = "projects/-/serviceAccounts/hop@sandbox-1234.iam.gserviceaccount.com";
const IMPERSONATED_TOKEN: &str = "ya29.SENTINEL-IMPERSONATED";

fn impersonated(source: &str) -> TestResult<String> {
    Ok(json!({
        "delegates": [DELEGATE],
        "quota_project_id": "quota-5678",
        "service_account_impersonation_url": format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{TARGET_SA}:generateAccessToken"),
        "source_credentials": serde_json::from_str::<Value>(source)?,
        "type": "impersonated_service_account",
    })
    .to_string())
}

/// Detects the Application Default Credentials `document`, against `google`.
async fn detect_adc(
    document: &str,
    google: &crate::support::Google,
) -> TestResult<(App, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(document))?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], google)?;
    app.configure(&dir.path().join("state")).await?;
    Ok((app, dir))
}

fn detect_params() -> Value {
    let admin = "https://www.googleapis.com/auth/admin.directory.user";
    json!({
        "sources": [{"kind": "named", "name": "adc"}],
        "pins": {},
        "requirements": [{"kind": "scopes", "scopes": [admin]}],
    })
}

#[tokio::test]
async fn a_login_or_a_key_signs_in_as_the_service_account_it_impersonates() -> TestResult {
    signs_in_as_the_target(USER_ADC, USER_ACCESS_TOKEN).await?;
    signs_in_as_the_target(&sa_key(&rsa_key()?), "ya29.service-account").await
}

/// `source`, whose access token is `source_token`, impersonates [`TARGET_SA`].
async fn signs_in_as_the_target(source: &str, source_token: &str) -> TestResult {
    let document = impersonated(source)?;
    let google = google();
    google.grant(
        &format!("{source_token} as {TARGET_SA}"),
        Ok(Grant {
            access_token: IMPERSONATED_TOKEN,
            email: None,
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    let (mut app, dir) = detect_adc(&document, &google).await?;

    let found = app.ok("detect", "detectResult", detect_params()).await?;
    let identity = at(&found, "/identity");
    assert_eq!(
        (at(&identity, "/principal"), at(&identity, "/kind")),
        (json!(TARGET_SA), json!("serviceAccount")),
        "{found}"
    );
    assert_eq!(
        at(&identity, "/targets/project/id"),
        "quota-5678",
        "{found}"
    );
    assert_eq!(
        google.federation(),
        [format!(
            "impersonate {TARGET_SA} with {source_token} via {DELEGATE}"
        )]
    );

    let env = app.ok("env", "envResult", json!({})).await?;
    let (copy, _, _) = env_value(&env, "GOOGLE_APPLICATION_CREDENTIALS").ok_or("no file")?;
    assert!(
        std::path::Path::new(copy).starts_with(dir.path().join("state")),
        "{copy}"
    );
    assert_eq!(std::fs::read_to_string(copy)?, document);
    assert_eq!(
        env_value(&env, "GOOGLE_AUTH_TYPE").map(|v| v.0),
        Some("impersonated_service_account")
    );
    for (method, line) in app.close().await? {
        for secret in [source_token, IMPERSONATED_TOKEN, "SENTINEL-REFRESH-TOKEN"] {
            assert!(!line.contains(secret), "{method}: {line}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_service_account_the_source_may_not_impersonate_names_the_role_it_needs() -> TestResult {
    let (mut app, _dir) = detect_adc(&impersonated(USER_ADC)?, &google()).await?;
    let error = app.error("detect", detect_params(), "accessDenied").await?;
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    assert!(
        message.contains(&format!(
            "impersonate {TARGET_SA}: grant their account roles/iam.serviceAccountTokenCreator"
        )),
        "{message}"
    );
    Ok(())
}

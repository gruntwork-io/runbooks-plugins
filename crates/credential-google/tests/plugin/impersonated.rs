//! `impersonated_service_account` documents, as
//! `gcloud auth application-default login --impersonate-service-account`
//! writes them: a user login, a key or a workforce pool sign-in, signed in
//! as the service account it impersonates.

use serde_json::{Map, Value, json};

use crate::support::{
    App, CLOUD_PLATFORM, Google, Grant, NOW, TestResult, USER_ACCESS_TOKEN, USER_ADC, at, detect,
    env_value, gcloud_root, google, rsa_key, sa_key, takes_project,
};
use crate::workforce::{WORKFORCE_TOKEN, pool, workforce_adc};

const TARGET_SA: &str = "target@sandbox-1234.iam.gserviceaccount.com";
const DELEGATE: &str = "projects/-/serviceAccounts/hop@sandbox-1234.iam.gserviceaccount.com";
const LAST_DELEGATE: &str = "projects/-/serviceAccounts/last@sandbox-1234.iam.gserviceaccount.com";
const IMPERSONATED_TOKEN: &str = "ya29.SENTINEL-IMPERSONATED";
const IMPERSONATION_URL: &str = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/ACCOUNT:generateAccessToken";

fn impersonated(source: &str) -> TestResult<String> {
    impersonated_at(source, &IMPERSONATION_URL.replace("ACCOUNT", TARGET_SA))
}

/// `source` impersonating through two delegates, at `url`.
fn impersonated_at(source: &str, url: &str) -> TestResult<String> {
    Ok(json!({
        "delegates": [DELEGATE, LAST_DELEGATE],
        "quota_project_id": "quota-5678",
        "service_account_impersonation_url": url,
        "source_credentials": serde_json::from_str::<Value>(source)?,
        "type": "impersonated_service_account",
    })
    .to_string())
}

/// A service account key that names Google's token endpoint.
fn key() -> TestResult<String> {
    let mut key: Map<String, Value> = serde_json::from_str(&sa_key(&rsa_key()?))?;
    key.insert(
        "token_uri".to_owned(),
        json!("https://oauth2.googleapis.com/token"),
    );
    Ok(serde_json::to_string(&key)?)
}

/// A Google that lets the user login's token impersonate `account`.
fn granting(account: &str) -> Google {
    let google = google();
    google.grant(
        &format!("{USER_ACCESS_TOKEN} as {account}"),
        Ok(Grant {
            access_token: IMPERSONATED_TOKEN,
            email: None,
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    google
}

/// Detects the Application Default Credentials `document`, against `google`.
async fn detect_adc(document: &str, google: &Google) -> TestResult<(App, tempfile::TempDir)> {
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

/// An impersonating or workforce document whose `quota_project_id` a URL
/// path drops is refused, the ID unshown, before Google is asked.
#[tokio::test]
async fn a_quota_project_id_a_url_path_drops_refuses_the_document() -> TestResult {
    let source = "quota_project_id";
    for id in ["..", "SENTINEL 1"] {
        for document in [impersonated(USER_ADC)?, workforce_adc()] {
            let mut document: Map<String, Value> = serde_json::from_str(&document)?;
            document.insert(source.to_owned(), json!(id));
            let google = google();
            let (mut app, _dir) = detect_adc(&Value::Object(document).to_string(), &google).await?;
            let adc = json!([{"kind": "named", "name": "adc"}]);
            let response = app.call("detect", detect(&adc)).await?;
            assert!(
                takes_project(&response, "", id, &[], source),
                "{id}: {response}"
            );
            assert_eq!(google.project_gets(), Vec::<String>::new());
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_login_a_key_or_a_workforce_login_signs_in_as_the_service_account_it_impersonates()
-> TestResult {
    signs_in_as_the_target(USER_ADC, USER_ACCESS_TOKEN).await?;
    signs_in_as_the_target(&key()?, "ya29.service-account").await?;
    signs_in_as_the_target(&workforce_adc(), WORKFORCE_TOKEN).await
}

/// `source`, whose access token is `source_token`, impersonates [`TARGET_SA`].
async fn signs_in_as_the_target(source: &str, source_token: &str) -> TestResult {
    let document = impersonated(source)?;
    let google = pool();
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
        google.federation().last(),
        Some(&format!(
            "impersonate {TARGET_SA} with {source_token} via {DELEGATE}, {LAST_DELEGATE}"
        ))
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

/// Named by its unique ID, the target is still a service account: exempt from
/// `scopes`, and named by what tokeninfo says, not by the ID.
#[tokio::test]
async fn a_service_account_named_by_unique_id_is_a_service_account() -> TestResult {
    let id = "123456789012345678901";
    let document = impersonated_at(USER_ADC, &IMPERSONATION_URL.replace("ACCOUNT", id))?;
    let (mut app, _dir) = detect_adc(&document, &granting(id)).await?;
    let found = app.ok("detect", "detectResult", detect_params()).await?;
    let identity = at(&found, "/identity");
    assert_eq!(
        (at(&identity, "/principal"), at(&identity, "/kind")),
        (json!("1234567890"), json!("serviceAccount")),
        "{found}"
    );
    Ok(())
}

/// An expired source gets the advice for its own kind.
#[tokio::test]
async fn an_expired_source_names_the_fix_for_its_kind() -> TestResult {
    for (source, advice) in [
        (USER_ADC.to_owned(), "Application Default Credentials"),
        (key()?, "service account key"),
        (workforce_adc(), "--login-config"),
    ] {
        let (mut app, _dir) = detect_adc(&impersonated(&source)?, &Google::default()).await?;
        let error = app.error("detect", detect_params(), "expired").await?;
        let message = at(&error, "/message");
        let message = message.as_str().unwrap_or_default();
        assert!(message.contains(advice), "{message}");
    }
    Ok(())
}

/// A document naming another impersonation URL is refused before any
/// request.
#[tokio::test]
async fn an_impersonation_url_that_isnt_googles_is_refused_with_no_request() -> TestResult {
    for url in [
        format!(
            "http://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{TARGET_SA}:generateAccessToken"
        ),
        format!(
            "https://iamcredentials.googleapis.com.evil.example/v1/projects/-/serviceAccounts/{TARGET_SA}:generateAccessToken"
        ),
    ] {
        let google = granting(TARGET_SA);
        let (mut app, _dir) = detect_adc(&impersonated_at(USER_ADC, &url)?, &google).await?;
        app.error("detect", detect_params(), "invalidParams")
            .await?;
        assert!(google.token_requests().is_empty(), "{url}");
        assert!(google.federation().is_empty(), "{url}");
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

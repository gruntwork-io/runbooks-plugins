//! Workforce pool sign-ins: `external_account_authorized_user` documents, as
//! `gcloud auth application-default login --login-config` writes them.

use serde_json::json;

use crate::support::{
    App, CLOUD_PLATFORM, Google, Grant, NOW, TestResult, at, detect, env_value, gcloud_root,
    google, sign_in,
};

pub(crate) const WORKFORCE_REFRESH_TOKEN: &str = "SENTINEL-WORKFORCE-REFRESH-TOKEN";
pub(crate) const WORKFORCE_TOKEN: &str = "ya29.SENTINEL-WORKFORCE";
const WORKFORCE_CLIENT_SECRET: &str = "SENTINEL-WORKFORCE-CLIENT-SECRET";
const PRINCIPAL: &str =
    "principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/ana@example.org";

/// The fields gcloud 582 writes, keys sorted as it sorts them.
pub(crate) fn workforce_adc() -> String {
    json!({
        "audience": "//iam.googleapis.com/locations/global/workforcePools/pool/providers/idp",
        "client_id": "client.apps.googleusercontent.com",
        "client_secret": WORKFORCE_CLIENT_SECRET,
        "quota_project_id": "quota-5678",
        "refresh_token": WORKFORCE_REFRESH_TOKEN,
        "token_info_url": "https://sts.googleapis.com/v1/introspect",
        "token_url": "https://sts.googleapis.com/v1/oauthtoken",
        "type": "external_account_authorized_user",
        "universe_domain": "googleapis.com",
    })
    .to_string()
}

/// A Google whose STS refreshes [`WORKFORCE_REFRESH_TOKEN`] for [`PRINCIPAL`].
pub(crate) fn pool() -> Google {
    let google = google();
    google.grant(
        WORKFORCE_REFRESH_TOKEN,
        Ok(Grant {
            access_token: WORKFORCE_TOKEN,
            email: Some(PRINCIPAL),
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    google
}

#[tokio::test]
async fn a_workforce_login_signs_in_as_its_pool_principal() -> TestResult {
    let dir = tempfile::tempdir()?;
    let document = workforce_adc();
    let root = gcloud_root(dir.path(), Some(&document))?;
    let google = pool();
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google)?;
    let state = dir.path().join("state");
    app.configure(&state).await?;

    let params = json!({
        "sources": [{"kind": "named", "name": "adc"}],
        "pins": {},
        "requirements": [{"kind": "scopes", "scopes": [CLOUD_PLATFORM]}],
    });
    let found = app.ok("detect", "detectResult", params).await?;
    let identity = at(&found, "/identity");
    assert_eq!(
        (at(&identity, "/principal"), at(&identity, "/kind")),
        (json!(PRINCIPAL), json!("user")),
        "{found}"
    );
    assert_eq!(
        at(&identity, "/targets/project/id"),
        "quota-5678",
        "{found}"
    );
    assert_eq!(
        google.federation(),
        [
            "refresh at sts.googleapis.com for client.apps.googleusercontent.com".to_owned(),
            format!(
                "introspect {WORKFORCE_TOKEN} at sts.googleapis.com for client.apps.googleusercontent.com"
            ),
        ]
    );

    let env = app.ok("env", "envResult", json!({})).await?;
    let (copy, _, _) = env_value(&env, "GOOGLE_APPLICATION_CREDENTIALS").ok_or("no file")?;
    assert!(std::path::Path::new(copy).starts_with(&state), "{copy}");
    assert_eq!(std::fs::read_to_string(copy)?, document);
    assert_eq!(
        env_value(&env, "GOOGLE_AUTH_TYPE").map(|v| v.0),
        Some("external_account")
    );
    for (method, line) in app.close().await? {
        for secret in [
            WORKFORCE_REFRESH_TOKEN,
            WORKFORCE_TOKEN,
            WORKFORCE_CLIENT_SECRET,
        ] {
            assert!(!line.contains(secret), "{method}: {line}");
        }
    }
    Ok(())
}

/// A login config may name a regional STS host. Refresh and introspection
/// both go there.
#[tokio::test]
async fn a_regional_workforce_login_is_refreshed_and_introspected_there() -> TestResult {
    let dir = tempfile::tempdir()?;
    let document = workforce_adc().replace(
        "https://sts.googleapis.com/",
        "https://sts.us-east1.rep.googleapis.com/",
    );
    let root = gcloud_root(dir.path(), Some(&document))?;
    let google = pool();
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google)?;
    app.configure(&dir.path().join("state")).await?;
    let adc = detect(&json!([{"kind": "named", "name": "adc"}]));
    let found = app.ok("detect", "detectResult", adc).await?;
    assert_eq!(
        at(&found, "/identity/principal"),
        json!(PRINCIPAL),
        "{found}"
    );
    assert_eq!(
        google.federation(),
        [
            "refresh at sts.us-east1.rep.googleapis.com for client.apps.googleusercontent.com"
                .to_owned(),
            format!(
                "introspect {WORKFORCE_TOKEN} at sts.us-east1.rep.googleapis.com for client.apps.googleusercontent.com"
            ),
        ]
    );
    Ok(())
}

/// `gcloud auth login --login-config` stores the pool principal as its
/// configuration's account, so the two must be one principal.
#[tokio::test]
async fn a_configuration_set_up_for_another_account_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(&workforce_adc()))?;
    std::fs::write(
        std::path::Path::new(&root).join("configurations/config_pool"),
        format!("[core]\naccount = {PRINCIPAL}\n"),
    )?;
    let google = pool();
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google)?;
    app.configure(&dir.path().join("state")).await?;

    for (method, params) in [
        ("signIn", sign_in("gcloud", &json!({}))),
        (
            "detect",
            detect(&json!([{"kind": "named", "name": "gcloud"}])),
        ),
    ] {
        let error = app.error(method, params, "notSignedIn").await?;
        let message = at(&error, "/message");
        let message = message.as_str().unwrap_or_default();
        assert!(
            message.contains("someone@example.com")
                && message.contains(PRINCIPAL)
                && message.ends_with(
                    "with: gcloud auth application-default login --login-config=LOGIN_CONFIG_FILE"
                ),
            "{method}: {error}"
        );
    }
    let pool = sign_in("gcloud", &json!({"configuration": "pool"}));
    let identity = app.ok("signIn", "signInResult", pool).await?;
    assert_eq!(at(&identity, "/principal"), PRINCIPAL);
    Ok(())
}

/// The pool's identity provider names the subject, so one that looks like a
/// service account is still a user, held to `scopes`. STS may name no
/// scopes, and then none is met.
#[tokio::test]
async fn a_workforce_login_is_a_user_held_to_its_scopes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(&workforce_adc()))?;
    let google = google();
    google.grant(
        WORKFORCE_REFRESH_TOKEN,
        Ok(Grant {
            access_token: WORKFORCE_TOKEN,
            email: Some(
                "principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/x@p.iam.gserviceaccount.com",
            ),
            scopes: &[],
            expires_at: Some(NOW + 3600),
        }),
    );
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google)?;
    app.configure(&dir.path().join("state")).await?;
    let params = json!({
        "sources": [{"kind": "named", "name": "adc"}],
        "pins": {},
        "requirements": [{"kind": "scopes", "scopes": [CLOUD_PLATFORM]}],
    });
    app.error("detect", params, "requirementNotMet").await?;
    Ok(())
}

#[tokio::test]
async fn a_workforce_login_with_no_user_name_is_denied() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(&workforce_adc()))?;
    let google = google();
    google.grant(
        WORKFORCE_REFRESH_TOKEN,
        Ok(Grant {
            access_token: WORKFORCE_TOKEN,
            email: None,
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google)?;
    app.configure(&dir.path().join("state")).await?;
    let error = app
        .error(
            "detect",
            detect(&json!([{"kind": "named", "name": "adc"}])),
            "accessDenied",
        )
        .await?;
    let message = at(&error, "/message");
    assert!(
        message
            .as_str()
            .is_some_and(|message| message
                .ends_with("the workforce pool provider's google.subject mapping.")),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn an_expired_workforce_login_says_to_sign_in_with_the_login_config() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(&workforce_adc()))?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    app.configure(&dir.path().join("state")).await?;

    let params = json!({
        "sources": [{"kind": "named", "name": "adc"}],
        "pins": {},
        "requirements": [],
    });
    let error = app.error("detect", params, "expired").await?;
    let message = at(&error, "/message");
    assert!(
        message
            .as_str()
            .is_some_and(|message| message.contains("--login-config")),
        "{message}"
    );
    Ok(())
}

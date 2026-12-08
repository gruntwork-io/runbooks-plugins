//! Workload identity federation: an `external_account` document whose
//! subject token is in a file, signed in as the service account it
//! impersonates.

use std::path::Path;

use runbooks_plugin_transport::{MAX_QUOTED_CHARS, quoted};
use serde_json::json;

use crate::support::{App, CLOUD_PLATFORM, Grant, NOW, TestResult, at, detect, env_value, google};

const POOL_SA: &str = "ci@sandbox-1234.iam.gserviceaccount.com";
const AUDIENCE: &str = "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/ci/providers/github";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const SUBJECT_TOKEN: &str = "eyJ.SENTINEL-SUBJECT-TOKEN";
const FEDERATED_TOKEN: &str = "ya29.SENTINEL-FEDERATED";
const IMPERSONATED_TOKEN: &str = "ya29.impersonated";
/// An OIDC token request URL, as GitHub Actions gives one.
const TOKEN_REQUEST_URL: &str = "https://token.actions.example.invalid/idtoken?audience=sts";
const REQUEST_TOKEN: &str = "SENTINEL-REQUEST-TOKEN";

/// What `gcloud iam workload-identity-pools create-cred-config` writes for
/// a token in `token_file`.
fn external_account(token_file: &Path) -> TestResult<String> {
    Ok(json!({
        "universe_domain": "googleapis.com",
        "type": "external_account",
        "audience": AUDIENCE,
        "subject_token_type": JWT,
        "token_url": "https://sts.googleapis.com/v1/token",
        "credential_source": {
            "file": token_file.to_str().ok_or("a UTF-8 path")?,
            "format": {"type": "text"}
        },
        "service_account_impersonation_url": format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{POOL_SA}:generateAccessToken")
    })
    .to_string())
}

/// The document at `dir/credentials.json`, its token in `dir/token`.
fn written(dir: &Path) -> TestResult<(String, String)> {
    let token_file = dir.join("token");
    std::fs::write(&token_file, format!("{SUBJECT_TOKEN}\n"))?;
    let document = external_account(&token_file)?;
    let path = dir.join("credentials.json");
    std::fs::write(&path, &document)?;
    Ok((path.to_str().ok_or("a UTF-8 path")?.to_owned(), document))
}

fn pool() -> crate::support::Google {
    let google = google();
    google
        .grant(
            SUBJECT_TOKEN,
            Ok(Grant {
                access_token: FEDERATED_TOKEN,
                email: None,
                scopes: &[CLOUD_PLATFORM],
                expires_at: Some(NOW + 3600),
            }),
        )
        .grant(
            &format!("{FEDERATED_TOKEN} as {POOL_SA}"),
            Ok(Grant {
                access_token: IMPERSONATED_TOKEN,
                email: None,
                scopes: &[CLOUD_PLATFORM],
                expires_at: Some(NOW + 3600),
            }),
        );
    google
}

#[tokio::test]
async fn an_external_account_signs_in_as_the_service_account_it_impersonates() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (path, document) = written(dir.path())?;
    let google = pool();
    let mut app = App::start(&[("GOOGLE_APPLICATION_CREDENTIALS", &path)], &google)?;
    let state = dir.path().join("state");
    app.configure(&state).await?;

    let found = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    let identity = at(&found, "/identity");
    assert_eq!(
        (at(&identity, "/principal"), at(&identity, "/kind")),
        (json!(POOL_SA), json!("serviceAccount")),
        "{found}"
    );
    assert_eq!(
        google.federation(),
        [
            format!("exchange {SUBJECT_TOKEN} for {AUDIENCE} as {JWT}"),
            format!("impersonate {POOL_SA} with {FEDERATED_TOKEN}"),
        ]
    );

    let env = app.ok("env", "envResult", json!({})).await?;
    let (copy, _, _) = env_value(&env, "GOOGLE_APPLICATION_CREDENTIALS").ok_or("no file")?;
    assert!(Path::new(copy).starts_with(&state), "{copy}");
    assert_eq!(std::fs::read_to_string(copy)?, document);
    assert_eq!(
        env_value(&env, "GOOGLE_AUTH_TYPE").map(|v| v.0),
        Some("external_account")
    );
    for (method, line) in app.close().await? {
        for token in [SUBJECT_TOKEN, FEDERATED_TOKEN, IMPERSONATED_TOKEN] {
            assert!(!line.contains(token), "{method}: {line}");
        }
    }
    Ok(())
}

/// Named by unique ID, the account has no email to show, and is still a
/// service account: exempt from `scopes`.
#[tokio::test]
async fn an_account_named_by_unique_id_is_a_service_account() -> TestResult {
    let dir = tempfile::tempdir()?;
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, SUBJECT_TOKEN)?;
    let mut document: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&external_account(&token_file)?)?;
    document.insert(
        "service_account_impersonation_url".to_owned(),
        json!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/112233445566778899:generateAccessToken"),
    );
    let path = dir.path().join("credentials.json");
    std::fs::write(&path, serde_json::to_vec(&document)?)?;
    let google = pool();
    google.grant(
        &format!("{FEDERATED_TOKEN} as 112233445566778899"),
        Ok(Grant {
            access_token: IMPERSONATED_TOKEN,
            email: None,
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    let env = [(
        "GOOGLE_APPLICATION_CREDENTIALS",
        path.to_str().ok_or("utf-8")?,
    )];
    let mut app = App::start(&env, &google)?;
    app.configure(&dir.path().join("state")).await?;
    let admin = "https://www.googleapis.com/auth/admin.directory.user";
    let params = json!({
        "sources": [{"kind": "env"}],
        "pins": {},
        "requirements": [{"kind": "scopes", "scopes": [admin]}],
    });
    let found = app.ok("detect", "detectResult", params).await?;
    assert_eq!(at(&found, "/identity/kind"), "serviceAccount", "{found}");
    Ok(())
}

/// What google-github-actions/auth writes, at `dir/credentials.json`: a
/// `url` source on GitHub's OIDC token request URL, whose answer's `value`
/// is the subject token.
fn url_account(dir: &Path) -> TestResult<String> {
    let mut document: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&external_account(&dir.join("token"))?)?;
    document.insert(
        "credential_source".to_owned(),
        json!({
            "url": TOKEN_REQUEST_URL,
            "headers": {"Authorization": format!("Bearer {REQUEST_TOKEN}")},
            "format": {"type": "json", "subject_token_field_name": "value"},
        }),
    );
    let path = dir.join("credentials.json");
    std::fs::write(&path, serde_json::to_vec(&document)?)?;
    Ok(path.to_str().ok_or("a UTF-8 path")?.to_owned())
}

#[tokio::test]
async fn a_url_source_answers_the_subject_token_to_exchange() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = url_account(dir.path())?;
    let google = pool();
    google.url(
        TOKEN_REQUEST_URL,
        Ok(json!({"count": 1, "value": SUBJECT_TOKEN}).to_string()),
    );
    let mut app = App::start(&[("GOOGLE_APPLICATION_CREDENTIALS", &path)], &google)?;
    app.configure(&dir.path().join("state")).await?;

    let found = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    assert_eq!(at(&found, "/identity/principal"), json!(POOL_SA), "{found}");
    assert_eq!(
        google.federation(),
        [
            format!("fetch {TOKEN_REQUEST_URL}"),
            format!("exchange {SUBJECT_TOKEN} for {AUDIENCE} as {JWT}"),
            format!("impersonate {POOL_SA} with {FEDERATED_TOKEN}"),
        ]
    );
    for (method, line) in app.close().await? {
        for token in [
            REQUEST_TOKEN,
            SUBJECT_TOKEN,
            FEDERATED_TOKEN,
            IMPERSONATED_TOKEN,
        ] {
            assert!(!line.contains(token), "{method}: {line}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_url_that_refuses_or_answers_no_token_is_named_without_its_address() -> TestResult {
    let cases = [
        (
            Err(401),
            "accessDenied",
            "credential_source.url answered HTTP 401: check its headers",
        ),
        (
            Err(503),
            "network",
            "credential_source.url answered HTTP 503. Try again.",
        ),
        (
            Ok(json!({"count": 1}).to_string()),
            "invalidParams",
            "credential_source.url's answer is not a JSON object with a string \"value\"",
        ),
    ];
    for (answer, kind, expected) in cases {
        let dir = tempfile::tempdir()?;
        let path = url_account(dir.path())?;
        let google = pool();
        google.url(TOKEN_REQUEST_URL, answer);
        let mut app = App::start(&[("GOOGLE_APPLICATION_CREDENTIALS", &path)], &google)?;
        app.configure(&dir.path().join("state")).await?;
        let error = app
            .error("detect", detect(&json!([{"kind": "env"}])), kind)
            .await?;
        let message = at(&error, "/message");
        let message = message.as_str().ok_or("message")?;
        assert!(
            message.contains(expected) && !message.contains("token.actions.example.invalid"),
            "{error}"
        );
        assert_eq!(google.federation(), [format!("fetch {TOKEN_REQUEST_URL}")]);
    }
    Ok(())
}

/// The field an answer lacks is named quoted and cut, whatever the document
/// calls it.
#[tokio::test]
async fn a_missing_subject_token_field_is_named_quoted_and_cut() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = url_account(dir.path())?;
    let field = "\u{1b}".repeat(8000);
    let mut document: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    *document
        .pointer_mut("/credential_source/format/subject_token_field_name")
        .ok_or("no field name")? = json!(field);
    std::fs::write(&path, document.to_string())?;
    let google = pool();
    google.url(TOKEN_REQUEST_URL, Ok(json!({"count": 1}).to_string()));
    let mut app = App::start(&[("GOOGLE_APPLICATION_CREDENTIALS", &path)], &google)?;
    app.configure(&dir.path().join("state")).await?;
    let error = app
        .error("detect", detect(&json!([{"kind": "env"}])), "invalidParams")
        .await?;
    let message = at(&error, "/message");
    let message = message.as_str().ok_or("message")?;
    assert!(
        message.len() < 2048 && message.contains(&quoted(&field, MAX_QUOTED_CHARS)),
        "{}",
        message.len()
    );
    Ok(())
}

/// The message detect fails with, for the document in `dir` after `google`
/// answers.
async fn refusal(dir: &Path, google: &crate::support::Google, kind: &str) -> TestResult<String> {
    let (path, _) = written(dir)?;
    let mut app = App::start(&[("GOOGLE_APPLICATION_CREDENTIALS", &path)], google)?;
    app.configure(&dir.join("state")).await?;
    let error = app
        .error("detect", detect(&json!([{"kind": "env"}])), kind)
        .await?;
    Ok(at(&error, "/message").as_str().ok_or("message")?.to_owned())
}

#[tokio::test]
async fn a_refused_exchange_or_impersonation_says_what_to_fix() -> TestResult {
    let dir = tempfile::tempdir()?;
    let token_file = dir.path().join("token");
    let message = refusal(dir.path(), &google(), "accessDenied").await?;
    assert!(
        message.contains(&format!("credential_source.file {}", token_file.display()))
            && message.contains("check that it hasn't expired"),
        "{message}"
    );

    let dir = tempfile::tempdir()?;
    let google = google();
    google.grant(
        SUBJECT_TOKEN,
        Ok(Grant {
            access_token: FEDERATED_TOKEN,
            email: None,
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    let message = refusal(dir.path(), &google, "accessDenied").await?;
    assert!(
        message.contains(POOL_SA) && message.contains("roles/iam.workloadIdentityUser"),
        "{message}"
    );
    Ok(())
}

#[tokio::test]
async fn a_token_file_that_cannot_be_used_is_named_before_google_is_called() -> TestResult {
    let large = vec![b'e'; 64 * 1024 + 1];
    let cases: [(Option<&[u8]>, &str); 4] = [
        (None, "does not exist"),
        (Some(b" \n"), "holds no token"),
        (Some(b"eyJ\xff\xfe"), "is not UTF-8 text"),
        (Some(&large), "is larger than 65536 bytes"),
    ];
    for (contents, why) in cases {
        let dir = tempfile::tempdir()?;
        let token_file = dir.path().join("token");
        if let Some(contents) = contents {
            std::fs::write(&token_file, contents)?;
        }
        let path = dir.path().join("credentials.json");
        std::fs::write(&path, external_account(&token_file)?)?;
        let google = pool();
        let env = [(
            "GOOGLE_APPLICATION_CREDENTIALS",
            path.to_str().ok_or("utf-8")?,
        )];
        let mut app = App::start(&env, &google)?;
        app.configure(&dir.path().join("state")).await?;
        let error = app
            .error("detect", detect(&json!([{"kind": "env"}])), "invalidParams")
            .await?;
        let expected = format!("credential_source.file {} {why}", token_file.display());
        let message = at(&error, "/message");
        assert!(
            message.as_str().ok_or("message")?.contains(&expected),
            "{expected}: {error}"
        );
        assert_eq!(google.federation(), Vec::<String>::new());
    }
    Ok(())
}

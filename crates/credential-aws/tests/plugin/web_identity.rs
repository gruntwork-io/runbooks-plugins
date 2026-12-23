//! A role and the file its OIDC token is in, found in a detection source.

use super::*;

const CI_ROLE: &str = "arn:aws:iam::123456789012:role/ci";
const IN_TWO_MINUTES: &str = "2026-11-24T18:02:00Z";
const IN_AN_HOUR: &str = "2026-11-24T19:00:00Z";

fn assumed(access_key_id: &str, expires_at: &str) -> Result<KeysAnswer, Box<dyn Error>> {
    Ok(Ok(AwsCredentials {
        access_key_id: access_key_id.to_owned(),
        secret_access_key: Secret::new(SECRET),
        session_token: Some(Secret::new(TOKEN)),
        expires_at: Some(OffsetDateTime::parse(expires_at, &Rfc3339)?),
    }))
}

#[tokio::test]
async fn a_web_identity_for_another_account_than_the_pin_is_refused() -> TestResult {
    let tokens = tempfile::tempdir()?;
    let token_file = tokens.path().join("token");
    fs::write(&token_file, "test-oidc-token")?;
    let aws = FakeAws::default()
        .assumes(CI_ROLE, vec![assumed("ASIAOLD", IN_AN_HOUR)?])
        .caller("ASIAOLD", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("CI_AWS_ROLE_ARN", CI_ROLE),
        (
            "CI_AWS_WEB_IDENTITY_TOKEN_FILE",
            token_file.to_str().ok_or("a UTF-8 path")?,
        ),
    ]);
    let mut app = App::start(aws, env).await?;
    let params = json!({"sources": [{"kind": "env", "prefix": "CI_"}],
        "pins": {"account": OTHER_ACCOUNT}, "requirements": []});
    app.fails("detect", params, "pinMismatch").await?;
    Ok(())
}

/// A renewal reads the token written since, and checks the fresh keys.
/// The STS calls go to the partition of the source's region.
#[tokio::test]
async fn a_web_identity_in_the_environment_is_assumed_and_renewed_from_its_file() -> TestResult {
    let tokens = tempfile::tempdir()?;
    let token_file = tokens.path().join("token");
    fs::write(&token_file, "test-oidc-token-1")?;
    let aws = FakeAws::default()
        .assumes(
            CI_ROLE,
            vec![
                assumed("ASIAOLD", IN_TWO_MINUTES)?,
                assumed("ASIANEW", IN_AN_HOUR)?,
            ],
        )
        .caller("ASIAOLD", ACCOUNT, ROLE_ARN)?
        .caller("ASIANEW", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("CI_AWS_ROLE_ARN", CI_ROLE),
        (
            "CI_AWS_WEB_IDENTITY_TOKEN_FILE",
            token_file.to_str().ok_or("a UTF-8 path")?,
        ),
        ("CI_AWS_REGION", "us-gov-east-1"),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    let response = app
        .detect(json!([{"kind": "env", "prefix": "CI_"}]), json!({}))
        .await?;
    let result = &at(&response, "/result");
    assert_eq!(result["found"], true, "{response}");
    assert_eq!(
        (
            at(&response, "/result/source"),
            at(&response, "/result/identity/method")
        ),
        (json!("env"), json!("env:CI_"))
    );

    fs::write(&token_file, "test-oidc-token-2")?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIANEW"
    );
    assert_eq!(
        values_of(&env)?
            .get("AWS_DEFAULT_REGION")
            .ok_or("no default region")?
            .0,
        "us-gov-east-1"
    );
    assert_eq!(
        values_of(&env)?
            .get("AWS_AUTH_TYPE")
            .ok_or("no auth type")?
            .0,
        "web_identity"
    );
    let now = OffsetDateTime::parse(NOW, &Rfc3339)?.unix_timestamp();
    let with = |token: &str| {
        format!("assume {CI_ROLE} as runbooks-{now} with token {token} in us-gov-west-1")
    };
    assert_eq!(
        aws.sso_log(),
        [with("test-oidc-token-1"), with("test-oidc-token-2")]
    );
    let checked_in: Vec<String> = aws.calls().into_iter().map(|call| call.region).collect();
    assert_eq!(checked_in, ["us-gov-west-1"; 2]);
    Ok(())
}

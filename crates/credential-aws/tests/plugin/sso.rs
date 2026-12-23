//! The `sso` method: IAM Identity Center's device authorization, then an
//! account and a role. Time is paused, so a test polls for minutes of
//! simulated time at once and every poll lands on its exact second.

use super::*;

const SSO_ARN: &str =
    "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_deploy_0123456789abcdef/alice";
const ADMIN_ARN: &str =
    "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_admin_fedcba9876543210/alice";
/// A role's keys: they may leave the plugin only in `env`'s result.
const ROLE_SECRET: &str = "test-role-secret-access-key";
const ROLE_TOKEN: &str = "test-role-session-token";

const A_MINUTE_AGO: &str = "2026-11-24T17:59:00Z";
const IN_TWO_MINUTES: &str = "2026-11-24T18:02:00Z";
const IN_AN_HOUR: &str = "2026-11-24T19:00:00Z";
/// When the token `approved` gives expires, from `NOW`.
const TOKEN_EXPIRES: &str = "2026-11-25T02:00:00Z";

/// Longer than any sign-in here takes in paused time. A hang still fails at
/// once: with nothing left to run, paused time jumps to the timeout.
const PAUSED_WAIT: Duration = Duration::from_secs(3600);

async fn paused(aws: FakeAws) -> Result<App, Box<dyn Error>> {
    let mut app = App::start(aws, Environment::default()).await?;
    app.wait = PAUSED_WAIT;
    Ok(app)
}

fn sso_sign_in(pins: &Value) -> Value {
    json!({
        "method": "sso",
        "fields": {"ssoStartUrl": START_URL, "ssoRegion": "eu-west-1", "defaultRegion": "eu-central-1"},
        "pins": pins,
        "requirements": [],
    })
}

fn keys(access_key_id: &str, expires_at: &str) -> AwsCredentials {
    AwsCredentials {
        access_key_id: access_key_id.to_owned(),
        secret_access_key: Secret::new(ROLE_SECRET),
        session_token: Some(Secret::new(ROLE_TOKEN)),
        expires_at: OffsetDateTime::parse(expires_at, &Rfc3339).ok(),
    }
}

fn message(error: &Value) -> Result<&str, Box<dyn Error>> {
    Ok(error["message"].as_str().ok_or("message")?)
}

#[tokio::test(start_paused = true)]
async fn sso_shows_the_url_and_code_polls_at_awss_pace_and_takes_the_only_role() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![
            Ok(TokenPoll::Pending),
            Ok(TokenPoll::SlowDown),
            Ok(TokenPoll::Pending),
            Ok(approved()),
        ])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
        .caller("ASIASSO", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws.clone()).await?;
    let identity = app
        .ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;

    // For the signIn request: the page and the code to check, then that it waits.
    assert_eq!(
        app.notifications,
        [
            json!({"request": app.next_id, "kind": "openUrl", "url": VERIFICATION_URL, "code": USER_CODE}),
            json!({"request": app.next_id, "kind": "waiting"})
        ]
    );
    // AWS's 5-second interval, 5 more after slow_down, and every SSO call in
    // the SSO region.
    assert_eq!(
        aws.sso_log(),
        [
            "start https://my-org.awsapps.com/start in eu-west-1",
            "poll at 5s in eu-west-1",
            "poll at 10s in eu-west-1",
            "poll at 20s in eu-west-1",
            "poll at 30s in eu-west-1",
            "accounts in eu-west-1",
            "roles 123456789012 in eu-west-1",
            "keys 123456789012/deploy in eu-west-1",
        ]
    );
    // STS checks the role's keys in the SSO region's partition.
    assert_eq!(
        aws.calls(),
        [Call {
            access_key_id: "ASIASSO".to_owned(),
            region: "us-east-1".to_owned(),
        }]
    );
    assert_eq!(at(&identity, "/method"), "sso");
    assert_eq!(at(&identity, "/kind"), "role");
    assert_eq!(at(&identity, "/principal"), SSO_ARN);
    assert_eq!(at(&identity, "/expiresAt"), IN_AN_HOUR);
    // The account by the name the person knows it, not the IAM alias.
    assert_eq!(
        at(&identity, "/targets"),
        json!({"account": {"id": ACCOUNT, "name": "Production"}, "role": {"id": "deploy", "name": "deploy"}})
    );

    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIASSO"
    );
    assert_eq!(
        values.get("AWS_SECRET_ACCESS_KEY"),
        Some(&(
            ROLE_SECRET.to_owned(),
            true,
            vec!["env".to_owned(), "output".to_owned()]
        ))
    );
    assert_eq!(
        values.get("AWS_SESSION_TOKEN").ok_or("no token")?.0,
        ROLE_TOKEN
    );
    assert_eq!(
        values.get("AWS_REGION").ok_or("no region")?.0,
        "eu-central-1"
    );
    assert_eq!(
        values
            .get("AWS_DEFAULT_REGION")
            .ok_or("no default region")?
            .0,
        "eu-central-1"
    );
    assert_eq!(at(&env, "/expiresAt"), IN_AN_HOUR);
    assert_eq!(
        values.get("AWS_CREDENTIAL_EXPIRATION"),
        Some(&(
            IN_AN_HOUR.to_owned(),
            false,
            vec!["env".to_owned(), "output".to_owned()]
        ))
    );
    assert_identity_values(&env, [ACCOUNT, "Production", SSO_ARN, "deploy", "sso"])?;
    Ok(())
}

/// A role's keys are asked about the run's region, not the SSO region's.
#[tokio::test(start_paused = true)]
async fn a_roles_identity_warns_of_a_run_region_not_enabled() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
        .caller("ASIASSO", ACCOUNT, SSO_ARN)?
        .region("eu-central-1", Ok(false));
    let mut app = paused(aws.clone()).await?;
    let identity = app
        .ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    assert_eq!(
        at(&identity, "/warnings"),
        json!([{"message": "Region eu-central-1 is not enabled for this AWS account"}])
    );
    assert_eq!(
        aws.region_checks(),
        ["eu-central-1 with ASIASSO in us-east-1"]
    );
    Ok(())
}

/// The block's `defaultRegion` is the run's when the field is left empty.
/// IAM Identity Center stays in the SSO region.
#[tokio::test(start_paused = true)]
async fn without_a_default_region_field_a_run_gets_the_blocks() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
        .caller("ASIASSO", ACCOUNT, SSO_ARN)?;
    let mut app = App::serving(aws.clone(), Environment::default(), Os::Unix)?;
    app.wait = PAUSED_WAIT;
    app.ok(
        "configure",
        configure_params(&json!({"defaultRegion": "ap-southeast-2"})),
        "configureResult",
    )
    .await?;
    let sign_in = json!({
        "method": "sso",
        "fields": {"ssoStartUrl": START_URL, "ssoRegion": "eu-west-1"},
        "pins": {},
        "requirements": [],
    });
    app.ok("signIn", sign_in, "signInResult").await?;
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(
        values.get("AWS_REGION").ok_or("no region")?.0,
        "ap-southeast-2"
    );
    assert!(
        aws.sso_log()
            .iter()
            .all(|call| call.ends_with("in eu-west-1")),
        "{:?}",
        aws.sso_log()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_roles_keys_are_checked_in_the_sso_regions_partition_not_the_runs() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIAGOV", IN_AN_HOUR))])
        .caller("ASIAGOV", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws.clone()).await?;
    let sign_in = json!({
        "method": "sso",
        "fields": {"ssoStartUrl": START_URL, "ssoRegion": "us-gov-east-1", "defaultRegion": "eu-central-1"},
        "pins": {},
        "requirements": [],
    });
    app.ok("signIn", sign_in, "signInResult").await?;
    let checked_in: Vec<String> = aws.calls().into_iter().map(|call| call.region).collect();
    assert_eq!(checked_in, ["us-gov-west-1"]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_pinned_account_and_role_are_signed_in_to_directly() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy", "admin"])?
        .account(OTHER_ACCOUNT, "Staging", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
        .caller("ASIASSO", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws.clone()).await?;
    let identity = app
        .ok(
            "signIn",
            sso_sign_in(&json!({"account": ACCOUNT, "role": "deploy"})),
            "signInResult",
        )
        .await?;
    assert_eq!(
        aws.sso_log(),
        [
            "start https://my-org.awsapps.com/start in eu-west-1",
            "poll at 5s in eu-west-1",
            "keys 123456789012/deploy in eu-west-1",
        ]
    );
    // Never listed, so the account goes by its IAM alias.
    assert_eq!(at(&identity, "/targets/account/name"), "sandbox");
    assert_eq!(at(&identity, "/targets/role/id"), "deploy");

    // Once listed, it goes by its name in IAM Identity Center.
    app.ok("targets", json!({"level": "account"}), "targetsResult")
        .await?;
    let identity = app
        .ok(
            "select",
            json!({"targets": {"account": ACCOUNT, "role": "deploy"}}),
            "selectResult",
        )
        .await?;
    assert_eq!(at(&identity, "/targets/account/name"), "Production");
    Ok(())
}

/// There are no keys to list regions with until a role is chosen.
#[tokio::test(start_paused = true)]
async fn the_region_list_waits_for_a_role_to_be_chosen() -> TestResult {
    let aws = FakeAws::default().polls(vec![Ok(approved())]).account(
        ACCOUNT,
        "Production",
        &["deploy", "admin"],
    )?;
    let mut app = paused(aws.clone()).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let error = app
        .fails("choices", json!({"list": "region"}), "notSignedIn")
        .await?;
    assert!(
        message(&error)?.contains("choose an account and role"),
        "{error}"
    );
    assert_eq!(aws.region_lists(), Vec::<String>::new());
    Ok(())
}

/// Two lists asked together each get the region list, asked with the
/// role's fresh keys once its keys are due.
#[tokio::test(start_paused = true)]
async fn region_lists_asked_together_each_use_a_roles_fresh_keys() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![
                Ok(keys("ASIAOLD", IN_TWO_MINUTES)),
                Ok(keys("ASIANEW", IN_AN_HOUR)),
                Ok(keys("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?
        .lists_regions(Ok(&["us-east-1"]))?;
    let mut app = paused(aws.clone()).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let first = app.send("choices", json!({"list": "region"})).await?;
    let second = app.send("choices", json!({"list": "region"})).await?;
    for id in [first, second] {
        let response = app.response(id).await?;
        assert_eq!(
            at(&response, "/result"),
            json!({"choices": [{"value": "us-east-1", "label": "us-east-1"}]}),
            "{response}"
        );
    }
    assert_eq!(aws.region_lists(), ["ASIANEW in us-east-1"; 2]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn with_a_choice_the_person_picks_an_account_then_a_role() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy", "admin"])?
        .account(OTHER_ACCOUNT, "Staging", &["deploy"])?
        .role_keys(ACCOUNT, "admin", vec![Ok(keys("ASIAADMIN", IN_AN_HOUR))])
        .caller("ASIAADMIN", ACCOUNT, ADMIN_ARN)?;
    let mut app = paused(aws.clone()).await?;
    let identity = app
        .ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    assert_eq!(
        identity,
        json!({"principal": START_URL, "kind": "user", "method": "sso", "targets": {}, "expiresAt": TOKEN_EXPIRES})
    );
    let error = app.fails("env", json!({}), "notSignedIn").await?;
    assert!(
        message(&error)?.contains("choose an account and role"),
        "{error}"
    );

    let accounts = app
        .ok("targets", json!({"level": "account"}), "targetsResult")
        .await?;
    assert_eq!(
        at(&accounts, "/targets"),
        json!([{"id": ACCOUNT, "name": "Production"}, {"id": OTHER_ACCOUNT, "name": "Staging"}])
    );
    let roles = app
        .ok(
            "targets",
            json!({"level": "role", "parent": OTHER_ACCOUNT}),
            "targetsResult",
        )
        .await?;
    assert_eq!(
        at(&roles, "/targets"),
        json!([{"id": "deploy", "name": "deploy"}])
    );
    // Without a parent, the role level needs an account chosen first.
    app.fails("targets", json!({"level": "role"}), "invalidParams")
        .await?;
    // AWS has two levels, and a call naming another is refused for it.
    for (method, params) in [
        ("targets", json!({"level": "region"})),
        (
            "select",
            json!({"targets": {"account": ACCOUNT, "region": "eu-west-1"}}),
        ),
    ] {
        let error = app.fails(method, params, "invalidParams").await?;
        assert!(message(&error)?.contains("no level region"), "{error}");
    }

    let identity = app
        .ok(
            "select",
            json!({"targets": {"account": ACCOUNT}}),
            "selectResult",
        )
        .await?;
    assert_eq!(
        at(&identity, "/targets"),
        json!({"account": {"id": ACCOUNT, "name": "Production"}})
    );
    let roles = app
        .ok("targets", json!({"level": "role"}), "targetsResult")
        .await?;
    assert_eq!(
        at(&roles, "/targets"),
        json!([{"id": "deploy", "name": "deploy"}, {"id": "admin", "name": "admin"}])
    );
    let identity = app
        .ok(
            "select",
            json!({"targets": {"account": ACCOUNT, "role": "admin"}}),
            "selectResult",
        )
        .await?;
    assert_eq!(at(&identity, "/principal"), ADMIN_ARN);
    assert_eq!(at(&identity, "/targets/role/id"), "admin");
    assert_eq!(at(&identity, "/targets/account/name"), "Production");
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIAADMIN"
    );

    // Signed in to a role, the login still lists the others.
    app.ok("targets", json!({"level": "account"}), "targetsResult")
        .await?;
    Ok(())
}

/// An account listed without a name is shown by its id, but
/// `AWS_ACCOUNT_NAME` is never the id: it is the IAM alias, else empty.
#[tokio::test(start_paused = true)]
async fn an_unnamed_account_is_shown_by_its_id_but_never_named_by_it() -> TestResult {
    let aws = || {
        FakeAws::default()
            .polls(vec![Ok(approved())])
            .account(ACCOUNT, "Production", &["deploy", "admin"])?
            .unnamed(ACCOUNT)
            .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
            .caller("ASIASSO", ACCOUNT, SSO_ARN)
    };
    for (aws, shown, name) in [
        (aws()?, "sandbox", "sandbox"),
        (aws()?.unaliased("ASIASSO"), ACCOUNT, ""),
    ] {
        let mut app = paused(aws).await?;
        app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
            .await?;
        let accounts = app
            .ok("targets", json!({"level": "account"}), "targetsResult")
            .await?;
        assert_eq!(
            at(&accounts, "/targets"),
            json!([{"id": ACCOUNT, "name": ACCOUNT}])
        );
        let identity = app
            .ok(
                "select",
                json!({"targets": {"account": ACCOUNT, "role": "deploy"}}),
                "selectResult",
            )
            .await?;
        assert_eq!(at(&identity, "/targets/account/name"), shown);
        let env = app.ok("env", json!({}), "envResult").await?;
        assert_identity_values(&env, [ACCOUNT, name, SSO_ARN, "deploy", "sso"])?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn pins_narrow_the_choice_and_refuse_anything_else() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy", "admin"])?
        .account(OTHER_ACCOUNT, "Staging", &["deploy"])?;
    let mut app = paused(aws.clone()).await?;
    // One account is left, with two roles: the person picks the role.
    let identity = app
        .ok(
            "signIn",
            sso_sign_in(&json!({"account": ACCOUNT})),
            "signInResult",
        )
        .await?;
    assert_eq!(at(&identity, "/targets"), json!({}));
    let accounts = app
        .ok("targets", json!({"level": "account"}), "targetsResult")
        .await?;
    assert_eq!(
        at(&accounts, "/targets"),
        json!([{"id": ACCOUNT, "name": "Production"}])
    );
    app.fails(
        "targets",
        json!({"level": "role", "parent": OTHER_ACCOUNT}),
        "pinMismatch",
    )
    .await?;
    app.fails(
        "select",
        json!({"targets": {"account": OTHER_ACCOUNT}}),
        "pinMismatch",
    )
    .await?;
    let error = app
        .fails(
            "select",
            json!({"targets": {"account": OTHER_ACCOUNT, "role": "deploy"}}),
            "pinMismatch",
        )
        .await?;
    assert!(
        message(&error)?.contains("needs account 123456789012"),
        "{error}"
    );
    assert!(
        !aws.sso_log().iter().any(|call| call.starts_with("keys")),
        "{:?}",
        aws.sso_log()
    );

    // A pin IAM Identity Center does not give the person fails the sign-in.
    for (pins, named) in [
        (
            json!({"role": "readonly"}),
            "role \"readonly\" in account 123456789012",
        ),
        (json!({"account": "999999999999"}), "account 999999999999"),
    ] {
        let aws = FakeAws::default().polls(vec![Ok(approved())]).account(
            ACCOUNT,
            "Production",
            &["deploy", "admin"],
        )?;
        let mut app = paused(aws).await?;
        let error = app
            .fails("signIn", sso_sign_in(&pins), "pinMismatch")
            .await?;
        assert!(
            message(&error)?.contains(&format!("does not give you {named}")),
            "{error}"
        );
    }
    Ok(())
}

/// A role's id is its name as IAM Identity Center gave it. Shown as a name
/// or in a message, it carries no control character.
#[tokio::test(start_paused = true)]
async fn a_role_is_its_id_whole_and_is_shown_safely() -> TestResult {
    let odd = "dep\u{1b}[2J\nx\u{202e}y".to_owned();
    let safe = |text: &str| !text.contains('\u{1b}') && text.len() < 1_000;
    let deploy = || -> Result<FakeAws, Box<dyn Error>> {
        FakeAws::default()
            .polls(vec![Ok(approved())])
            .account(ACCOUNT, "Production", &["deploy"])?
            .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
            .caller("ASIASSO", ACCOUNT, SSO_ARN)
    };
    let controls = "\u{1b}\u{7}";
    let aws = FakeAws::default().polls(vec![Ok(approved())]).account(
        ACCOUNT,
        "Production",
        &["deploy", &odd, controls],
    )?;
    let mut app = paused(aws).await?;
    app.ok(
        "signIn",
        sso_sign_in(&json!({"account": ACCOUNT})),
        "signInResult",
    )
    .await?;
    let roles = app
        .ok(
            "targets",
            json!({"level": "role", "parent": ACCOUNT}),
            "targetsResult",
        )
        .await?;
    let targets = roles
        .get("targets")
        .and_then(Value::as_array)
        .ok_or("no targets")?;
    for role in [odd.as_str(), controls] {
        let shown = targets
            .iter()
            .find(|target| target.get("id") == Some(&json!(role)))
            .ok_or("the role's id is not its name whole")?;
        assert!(
            shown
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| !name.is_empty() && safe(name)),
            "{shown}"
        );
    }
    let refused = app
        .fails(
            "select",
            json!({"targets": {"account": ACCOUNT, "role": odd}}),
            "accessDenied",
        )
        .await?;
    assert!(safe(message(&refused)?), "{refused}");

    let mut app = paused(deploy()?).await?;
    let missing = app
        .fails("signIn", sso_sign_in(&json!({"role": odd})), "pinMismatch")
        .await?;
    assert!(safe(message(&missing)?), "{missing}");
    let mut app = paused(deploy()?).await?;
    app.ok(
        "signIn",
        sso_sign_in(&json!({"role": "deploy"})),
        "signInResult",
    )
    .await?;
    let other = app
        .fails(
            "select",
            json!({"targets": {"account": ACCOUNT, "role": odd}}),
            "pinMismatch",
        )
        .await?;
    assert!(safe(message(&other)?), "{other}");
    Ok(())
}

/// A role name longer than IAM allows is not listed, and is refused without
/// asking AWS and without showing it whole. The limit counts characters.
#[tokio::test(start_paused = true)]
async fn a_role_name_longer_than_iam_allows_is_refused_unasked() -> TestResult {
    let longest = "é".repeat(64);
    let too_long = "r".repeat(65);
    let hostile = format!("\u{1b}[2J{}", "r".repeat(600_000));
    let aws = FakeAws::default().polls(vec![Ok(approved())]).account(
        ACCOUNT,
        "Production",
        &["deploy", &longest, &too_long, &hostile],
    )?;
    let mut app = paused(aws.clone()).await?;
    app.ok(
        "signIn",
        sso_sign_in(&json!({"account": ACCOUNT})),
        "signInResult",
    )
    .await?;
    let roles = app
        .ok(
            "targets",
            json!({"level": "role", "parent": ACCOUNT}),
            "targetsResult",
        )
        .await?;
    let ids: Vec<&Value> = roles
        .get("targets")
        .and_then(Value::as_array)
        .ok_or("no targets")?
        .iter()
        .filter_map(|target| target.get("id"))
        .collect();
    assert_eq!(ids, [&json!("deploy"), &json!(longest)]);
    let choose = |role: &str| json!({"targets": {"account": ACCOUNT, "role": role}});
    app.fails("select", choose(&longest), "accessDenied")
        .await?;
    let refused = app
        .fails("select", choose(&too_long), "accessDenied")
        .await?;
    assert!(message(&refused)?.contains("64 characters"), "{refused}");
    let refused = app
        .fails("select", choose(&hostile), "accessDenied")
        .await?;
    let shown = message(&refused)?;
    assert!(!shown.contains('\u{1b}') && shown.len() < 1_000, "{shown}");
    let asked: Vec<String> = aws
        .sso_log()
        .into_iter()
        .filter(|call| call.starts_with("keys"))
        .collect();
    assert_eq!(asked, [format!("keys {ACCOUNT}/{longest} in eu-west-1")]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_refused_expired_or_unanswered_sign_in_says_which() -> TestResult {
    let refused = FakeAws::default().polls(vec![
        Ok(TokenPoll::Pending),
        Err(AwsError::new(
            Service::SsoOidc,
            AwsErrorKind::Refused,
            "AccessDeniedException",
        )),
    ]);
    let mut app = paused(refused).await?;
    let error = app
        .fails("signIn", sso_sign_in(&json!({})), "accessDenied")
        .await?;
    assert!(
        message(&error)?.contains("SSO sign-in was denied or cancelled in the browser"),
        "{error}"
    );

    let expired = FakeAws::default().polls(vec![Err(AwsError::new(
        Service::SsoOidc,
        AwsErrorKind::Expired,
        "ExpiredTokenException",
    ))]);
    let mut app = paused(expired).await?;
    let error = app
        .fails("signIn", sso_sign_in(&json!({})), "timedOut")
        .await?;
    assert!(
        message(&error)?.contains("The SSO sign-in request expired"),
        "{error}"
    );

    // Any other failed poll is that failure.
    let unreachable = FakeAws::default().polls(vec![Err(AwsError::new(
        Service::SsoOidc,
        AwsErrorKind::Network,
        "dispatch failure: connection refused",
    ))]);
    let mut app = paused(unreachable).await?;
    let error = app
        .fails("signIn", sso_sign_in(&json!({})), "network")
        .await?;
    assert!(
        message(&error)?.contains("while waiting for the SSO sign-in"),
        "{error}"
    );

    // Never approved: polling stops when the device code expires, 600s in.
    let unanswered = FakeAws::default();
    let mut app = paused(unanswered.clone()).await?;
    let started = Instant::now();
    app.fails("signIn", sso_sign_in(&json!({})), "timedOut")
        .await?;
    assert_eq!(started.elapsed(), Duration::from_secs(600));
    let log = unanswered.sso_log();
    assert_eq!(log.len(), 1 + 600 / 5, "{log:?}");
    assert_eq!(
        log.last().map(String::as_str),
        Some("poll at 600s in eu-west-1")
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn no_account_or_no_role_to_choose_is_access_denied() -> TestResult {
    let mut app = paused(FakeAws::default().polls(vec![Ok(approved())])).await?;
    let error = app
        .fails("signIn", sso_sign_in(&json!({})), "accessDenied")
        .await?;
    assert!(
        message(&error)?.contains("No AWS accounts are available to you in IAM Identity Center"),
        "{error}"
    );

    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &[])?;
    let mut app = paused(aws).await?;
    let error = app
        .fails("signIn", sso_sign_in(&json!({})), "accessDenied")
        .await?;
    assert!(
        message(&error)?.contains("No roles are available to you in account 123456789012"),
        "{error}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_sso_fields_are_checked_before_aws_is_called() -> TestResult {
    let aws = FakeAws::default();
    let mut app = paused(aws.clone()).await?;
    for (fields, says) in [
        (
            json!({"ssoStartUrl": "http://my-org.awsapps.com/start"}),
            "https:// URL",
        ),
        (json!({"ssoStartUrl": "https://"}), "https:// URL"),
        (
            json!({"ssoStartUrl": "https://my-org.awsapps.com/ start"}),
            "https:// URL",
        ),
        (json!({"ssoStartUrl": start_url_of(2049)}), "https:// URL"),
        (
            json!({"ssoStartUrl": START_URL, "ssoRegion": "Ireland"}),
            "the ssoRegion field is invalid",
        ),
        (
            json!({"ssoRegion": "eu-west-1"}),
            "the sso method needs ssoStartUrl",
        ),
    ] {
        let error = app
            .fails(
                "signIn",
                json!({"method": "sso", "fields": fields, "pins": {}, "requirements": []}),
                "invalidParams",
            )
            .await?;
        assert!(message(&error)?.contains(says), "{error}");
    }
    assert_eq!(aws.sso_log(), Vec::<String>::new());
    Ok(())
}

/// An access portal URL of `len` bytes.
fn start_url_of(len: usize) -> String {
    let mut url = format!("{START_URL}/");
    url.push_str(&"a".repeat(len.saturating_sub(url.len())));
    url
}

#[tokio::test(start_paused = true)]
async fn an_access_portal_url_may_be_2048_bytes() -> TestResult {
    let aws = FakeAws::default().polls(vec![Ok(approved())]);
    let mut app = paused(aws.clone()).await?;
    let url = start_url_of(2048);
    let fields = json!({"ssoStartUrl": url, "ssoRegion": "eu-west-1"});
    // Signed in, with no account to choose.
    app.fails(
        "signIn",
        json!({"method": "sso", "fields": fields, "pins": {}, "requirements": []}),
        "accessDenied",
    )
    .await?;
    assert_eq!(
        aws.sso_log().first(),
        Some(&format!("start {url} in eu-west-1"))
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn env_gets_a_role_fresh_keys_before_its_keys_expire() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![
                Ok(keys("ASIAOLD", IN_TWO_MINUTES)),
                Ok(keys("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws.clone()).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIANEW"
    );
    assert_eq!(at(&env, "/expiresAt"), IN_AN_HOUR);
    // Fresh keys are not due again for an hour.
    app.ok("env", json!({}), "envResult").await?;
    let fetched = aws
        .sso_log()
        .iter()
        .filter(|call| call.starts_with("keys"))
        .count();
    assert_eq!(fetched, 2);
    let checked: Vec<String> = aws
        .calls()
        .into_iter()
        .map(|call| call.access_key_id)
        .collect();
    assert_eq!(
        checked,
        ["ASIAOLD"],
        "the role's fresh keys are not checked"
    );
    assert_eq!(
        aws.region_checks(),
        ["eu-central-1 with ASIAOLD in us-east-1"],
        "nor is the run's region asked about again"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_roles_keys_refreshed_after_they_expired_keep_its_identity_values() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![
                Ok(keys("ASIAOLD", A_MINUTE_AGO)),
                Ok(keys("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIANEW"
    );
    assert_identity_values(&env, [ACCOUNT, "Production", SSO_ARN, "deploy", "sso"])?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn keys_due_at_the_edge_of_the_schemas_refresh_window_are_refreshed() -> TestResult {
    let due = (OffsetDateTime::parse(NOW, &Rfc3339)? + refresh_window()?).format(&Rfc3339)?;
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![Ok(keys("ASIAOLD", &due)), Ok(keys("ASIANEW", IN_AN_HOUR))],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIANEW"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn keys_that_cannot_be_refreshed_are_used_until_they_expire() -> TestResult {
    let token_expired = || {
        Err(sso_failure(
            AwsErrorKind::Expired,
            "UnauthorizedException: Session token not found or invalid",
        ))
    };
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![Ok(keys("ASIAOLD", IN_TWO_MINUTES)), token_expired()],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIAOLD"
    );

    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![Ok(keys("ASIAOLD", A_MINUTE_AGO)), token_expired()],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let error = app.fails("env", json!({}), "expired").await?;
    assert!(
        message(&error)?.contains("your SSO sign-in has expired"),
        "{error}"
    );

    // Keys that expire this second are not used: the refresh's failure is
    // the answer.
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![
                Ok(keys("ASIAOLD", NOW)),
                Err(sso_failure(AwsErrorKind::Network, "dispatch failure")),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let error = app.fails("env", json!({}), "network").await?;
    assert!(
        message(&error)?.contains("getting fresh keys for the role"),
        "{error}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_sign_out_during_a_refresh_stays_signed_out() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![
                Ok(keys("ASIAOLD", IN_TWO_MINUTES)),
                Ok(keys("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws.clone()).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;

    let open = aws.hold_next_keys();
    let env = app.send("env", json!({})).await?;
    // Until env's refresh is waiting on AWS.
    let refreshing = |log: Vec<String>| log.iter().filter(|c| c.starts_with("keys")).count() == 2;
    for _ in 0..100 {
        if refreshing(aws.sso_log()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(refreshing(aws.sso_log()), "{:?}", aws.sso_log());
    app.ok("signOut", json!({}), "signOutResult").await?;
    open.send(()).map_err(|()| "the refresh stopped waiting")?;
    // The env call that began before the sign-out may answer; nothing after it.
    app.response(env).await?;
    app.fails("env", json!({}), "notSignedIn").await?;
    Ok(())
}

/// Until the fake has had `count` `GetRoleCredentials` calls, each held or
/// answered.
async fn keys_calls(aws: &FakeAws, count: usize) -> TestResult {
    let calls = || {
        aws.sso_log()
            .iter()
            .filter(|call| call.starts_with("keys"))
            .count()
    };
    for _ in 0..100 {
        if calls() >= count {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("{} keys calls, not {count}: {:?}", calls(), aws.sso_log()).into())
}

/// Signed in to a role whose keys are about to expire, with two env calls
/// that each refresh them: one still waiting on AWS, and one after it that
/// has answered, its keys `ASIAFIRST` kept. The waiting one gets
/// `ASIASECOND` once the sender is used.
async fn two_refreshes() -> Result<(App, oneshot::Sender<()>, i64), Box<dyn Error>> {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(
            ACCOUNT,
            "deploy",
            vec![
                Ok(keys("ASIAOLD", IN_TWO_MINUTES)),
                Ok(keys("ASIAFIRST", IN_AN_HOUR)),
                Ok(keys("ASIASECOND", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws.clone()).await?;
    app.ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let open = aws.hold_next_keys();
    let waiting = app.send("env", json!({})).await?;
    keys_calls(&aws, 2).await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIAFIRST"
    );
    Ok((app, open, waiting))
}

#[tokio::test(start_paused = true)]
async fn a_refresh_that_ends_after_another_or_a_sign_out_changes_nothing() -> TestResult {
    // The keys of the refresh that ended first are kept.
    let (mut app, open, waiting) = two_refreshes().await?;
    open.send(()).map_err(|()| "the refresh stopped waiting")?;
    app.response(waiting).await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIAFIRST"
    );

    // A sign-out after it stays a sign-out.
    let (mut app, open, waiting) = two_refreshes().await?;
    app.ok("signOut", json!({}), "signOutResult").await?;
    open.send(()).map_err(|()| "the refresh stopped waiting")?;
    app.response(waiting).await?;
    app.fails("env", json!({}), "notSignedIn").await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_device_flows_secrets_never_leave_and_a_roles_keys_leave_only_in_env() -> TestResult {
    let aws = FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy", "admin"])?
        .account(OTHER_ACCOUNT, "Staging", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
        .caller("ASIASSO", ACCOUNT, SSO_ARN)?;
    let mut app = paused(aws).await?;
    // Every SSO path: the prompt, listings, a choice the pins refuse, a role
    // AWS refuses, a role it gives, and env.
    app.call("signIn", sso_sign_in(&json!({"account": ACCOUNT})))
        .await?;
    app.call("targets", json!({"level": "account"})).await?;
    app.call("targets", json!({"level": "role", "parent": ACCOUNT}))
        .await?;
    app.call(
        "select",
        json!({"targets": {"account": OTHER_ACCOUNT, "role": "deploy"}}),
    )
    .await?;
    app.call(
        "select",
        json!({"targets": {"account": ACCOUNT, "role": "admin"}}),
    )
    .await?;
    app.call("env", json!({})).await?;
    app.call(
        "select",
        json!({"targets": {"account": ACCOUNT, "role": "deploy"}}),
    )
    .await?;
    app.call("env", json!({})).await?;

    let mut env_lines = 0;
    for (method, line) in &app.written {
        for never in [CLIENT_SECRET, DEVICE_CODE, ACCESS_TOKEN] {
            assert!(
                !line.contains(never),
                "{method} wrote a device-flow secret: {line}"
            );
        }
        if method == "env" && line.contains("\"result\"") {
            env_lines += 1;
            assert!(
                line.contains(ROLE_SECRET) && line.contains(ROLE_TOKEN),
                "{line}"
            );
        } else {
            assert!(
                !line.contains(ROLE_SECRET) && !line.contains(ROLE_TOKEN),
                "{method} wrote a role's key: {line}"
            );
        }
    }
    assert_eq!(env_lines, 1);
    Ok(())
}

// A resumed session: after the app restarts, a new plugin process detects
// from the values the block's own `env` gave before, from the block's id.

const BLOCK: &str = "aws-auth";

/// AWS with a role in Production whose keys expire in an hour.
fn role_aws() -> Result<FakeAws, Box<dyn Error>> {
    Ok(FakeAws::default()
        .polls(vec![Ok(approved())])
        .account(ACCOUNT, "Production", &["deploy"])?
        .role_keys(ACCOUNT, "deploy", vec![Ok(keys("ASIASSO", IN_AN_HOUR))])
        .caller("ASIASSO", ACCOUNT, SSO_ARN)?
        .signed_with("ASIASSO", ROLE_SECRET))
}

/// Signs in to the role: its identity, `env`'s result, and `env`'s values
/// by name, as the engine saves them.
async fn sign_in_and_save(
    aws: &FakeAws,
) -> Result<(Value, Value, serde_json::Map<String, Value>), Box<dyn Error>> {
    let mut app = paused(aws.clone()).await?;
    let identity = app
        .ok("signIn", sso_sign_in(&json!({})), "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?
        .into_iter()
        .map(|(name, (value, _, _))| (name, json!(value)))
        .collect();
    Ok((identity, env, values))
}

fn own_values(values: &serde_json::Map<String, Value>) -> Value {
    json!([{"kind": "values", "from": BLOCK, "values": values}])
}

#[tokio::test(start_paused = true)]
async fn a_new_process_takes_back_the_role_keys_the_block_saved() -> TestResult {
    let aws = role_aws()?;
    let (identity, given, values) = sign_in_and_save(&aws).await?;

    let mut resumed = paused(aws).await?;
    let response = resumed.detect(own_values(&values), json!({})).await?;
    let found = at(&response, "/result");
    assert_valid("detectResult", &found)?;
    assert_eq!(at(&found, "/source"), BLOCK);
    for field in [
        "/principal",
        "/kind",
        "/expiresAt",
        "/targets/account/id",
        "/targets/role",
    ] {
        assert_eq!(
            at(&found, &format!("/identity{field}")),
            at(&identity, field),
            "{field}"
        );
    }
    // Detected, not signed in: saved keys are `credentials`, and the
    // account takes its IAM alias, as the SSO account name is not saved.
    let mut expected = given.clone();
    let listed = expected
        .get_mut("values")
        .and_then(Value::as_array_mut)
        .ok_or("values")?;
    for (name, was, now) in [
        ("AWS_AUTH_TYPE", "sso", "credentials"),
        ("AWS_ACCOUNT_NAME", "Production", "sandbox"),
    ] {
        assert_eq!(values.get(name), Some(&json!(was)), "{name}");
        *listed
            .iter_mut()
            .find(|value| value["name"] == name)
            .and_then(|value| value.get_mut("value"))
            .ok_or(name)? = json!(now);
    }
    assert_eq!(resumed.ok("env", json!({}), "envResult").await?, expected);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn another_clouds_values_or_a_changed_secret_are_no_login() -> TestResult {
    let aws = role_aws()?;
    let (_, _, mut values) = sign_in_and_save(&aws).await?;

    let mut resumed = paused(aws).await?;
    let google = serde_json::Map::from_iter([
        (
            "GOOGLE_APPLICATION_CREDENTIALS".to_owned(),
            json!("/state/gcp-auth/credentials.json"),
        ),
        ("GOOGLE_CLOUD_PROJECT".to_owned(), json!("sandbox-1234")),
    ]);
    let response = resumed.detect(own_values(&google), json!({})).await?;
    assert_eq!(at(&response, "/result"), json!({"found": false}));

    let changed = "test-changed-secret-access-key";
    values.insert("AWS_SECRET_ACCESS_KEY".to_owned(), json!(changed));
    let response = resumed.detect(own_values(&values), json!({})).await?;
    assert_eq!(
        at(&response, "/error/data/kind"),
        "accessDenied",
        "{response}"
    );
    resumed.fails("env", json!({}), "notSignedIn").await?;
    for (method, line) in &resumed.written {
        assert!(!line.contains(changed), "{method}: {line}");
    }
    Ok(())
}

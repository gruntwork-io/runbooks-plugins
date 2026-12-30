//! The `profile` method, with the real aws-config parser reading files in a
//! temporary home directory: never the real `~/.aws`.

use std::fmt::Write as _;

use tempfile::TempDir;

use super::*;

const OPS_ROLE: &str = "arn:aws-us-gov:iam::123456789012:role/ops";
const DEPLOY_ROLE: &str = "arn:aws-us-gov:iam::123456789012:role/deploy";
const DEPLOY_ARN: &str = "arn:aws-us-gov:sts::123456789012:assumed-role/deploy/alice";
/// `DEPLOY_ARN`'s role in its next session.
const RENEWED_ARN: &str = "arn:aws-us-gov:sts::123456789012:assumed-role/deploy/bob";
const OTHER_DEPLOY_ROLE: &str = "arn:aws-us-gov:iam::210987654321:role/deploy";
const ADMIN_ROLE: &str = "arn:aws-us-gov:iam::123456789012:role/admin";
/// An assumed role's keys: they may leave the plugin only in `env`'s result.
const ASSUMED_SECRET: &str = "test-assumed-secret-access-key";
const ASSUMED_TOKEN: &str = "test-assumed-session-token";
const IN_TWO_MINUTES: &str = "2026-11-24T18:02:00Z";
const IN_AN_HOUR: &str = "2026-11-24T19:00:00Z";

/// A home directory holding `.aws/config` and `.aws/credentials`, and an
/// environment whose `HOME` is it, with `extra` besides.
fn home(
    config: &str,
    credentials: &str,
    extra: &[(&str, &str)],
) -> Result<(TempDir, Environment), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let aws = dir.path().join(".aws");
    fs::create_dir_all(&aws)?;
    fs::write(aws.join("config"), config)?;
    fs::write(aws.join("credentials"), credentials)?;
    let home = dir.path().to_str().ok_or("a UTF-8 temporary directory")?;
    let mut pairs = vec![("HOME", home)];
    pairs.extend_from_slice(extra);
    let env = environment(&pairs);
    Ok((dir, env))
}

fn profile_sign_in(profile: &str, extra: &[(&str, &str)]) -> Result<Value, Box<dyn Error>> {
    let mut fields = json!({"profile": profile});
    for (name, value) in extra {
        fields
            .as_object_mut()
            .ok_or("not an object")?
            .insert((*name).to_owned(), json!(value));
    }
    Ok(json!({"method": "profile", "fields": fields, "pins": {}, "requirements": []}))
}

fn assumed(access_key_id: &str, expires_at: &str) -> AwsCredentials {
    AwsCredentials {
        access_key_id: access_key_id.to_owned(),
        secret_access_key: Secret::new(ASSUMED_SECRET),
        session_token: Some(Secret::new(ASSUMED_TOKEN)),
        expires_at: OffsetDateTime::parse(expires_at, &Rfc3339).ok(),
    }
}

fn message(error: &Value) -> Result<&str, Box<dyn Error>> {
    Ok(error["message"].as_str().ok_or("message")?)
}

const KEYS: &str = "
[default]
aws_access_key_id = AKIADEFAULT
aws_secret_access_key = test-secret-access-key-value

[dev]
aws_access_key_id = AKIADEV
aws_secret_access_key = test-secret-access-key-value
aws_session_token = test-session-token
";

#[tokio::test]
async fn a_profile_with_keys_signs_in_and_a_run_gets_its_region() -> TestResult {
    let (_home, env) = home("[profile dev]\nregion = eu-west-2\n", KEYS, &[])?;
    let aws = FakeAws::default().caller("AKIADEV", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws.clone(), env).await?;
    let identity = app
        .ok("signIn", profile_sign_in("dev", &[])?, "signInResult")
        .await?;
    assert_eq!(at(&identity, "/method"), "profile");
    assert_eq!(at(&identity, "/principal"), USER_ARN);
    // The config file's region, with the credentials file's keys: one profile.
    assert_eq!(
        aws.calls(),
        [Call {
            access_key_id: "AKIADEV".to_owned(),
            region: "us-east-1".to_owned(),
        }]
    );
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "AKIADEV"
    );
    assert_eq!(
        values.get("AWS_SECRET_ACCESS_KEY").ok_or("no secret")?.0,
        SECRET
    );
    assert_eq!(values.get("AWS_SESSION_TOKEN").ok_or("no token")?.0, TOKEN);
    assert_eq!(values.get("AWS_REGION").ok_or("no region")?.0, "eu-west-2");
    assert_eq!(
        values
            .get("AWS_DEFAULT_REGION")
            .ok_or("no default region")?
            .0,
        "eu-west-2"
    );
    Ok(())
}

#[tokio::test]
async fn without_a_region_of_its_own_a_profile_takes_the_default_region() -> TestResult {
    let (_home, env) = home("", KEYS, &[])?;
    let aws = FakeAws::default().caller("AKIADEFAULT", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws.clone(), env.clone()).await?;
    app.ok(
        "signIn",
        profile_sign_in("default", &[("defaultRegion", "ca-central-1")])?,
        "signInResult",
    )
    .await?;
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(
        values.get("AWS_REGION").ok_or("no region")?.0,
        "ca-central-1"
    );

    app.ok("signIn", profile_sign_in("default", &[])?, "signInResult")
        .await?;
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(values.get("AWS_REGION").ok_or("no region")?.0, "us-east-1");

    // With the field left empty, the block's.
    let mut app = App::serving(aws, env, Os::Unix)?;
    app.ok(
        "configure",
        configure_params(&json!({"defaultRegion": "eu-north-1"})),
        "configureResult",
    )
    .await?;
    app.ok("signIn", profile_sign_in("default", &[])?, "signInResult")
        .await?;
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(values.get("AWS_REGION").ok_or("no region")?.0, "eu-north-1");
    Ok(())
}

/// The `profile` field's choices, as configure sent them.
fn profile_choices(configured: &Value) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(configured
        .pointer("/methods")
        .and_then(Value::as_array)
        .and_then(|methods| methods.iter().find(|m| m["name"] == "profile"))
        .and_then(|method| method["fields"].as_array())
        .and_then(|fields| fields.iter().find(|f| f["name"] == "profile"))
        .ok_or("a profile field")?
        .get("choices")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

/// As the block's Local Profile tab lists them: static keys, or a role with
/// a source profile or credential source, once each, sorted. Each choice is
/// its name alone, with no detail and nothing unavailable. No other field
/// lists choices, and never a secret one.
#[tokio::test]
async fn configure_lists_the_profiles_with_keys_or_a_role_as_the_profile_fields_choices()
-> TestResult {
    let config = "
[profile dev]
region = eu-west-2

[profile deploy]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
source_profile = dev

[profile ci]
role_arn = arn:aws:iam::123456789012:role/ci
credential_source = Environment

[profile eks]
role_arn = arn:aws:iam::123456789012:role/eks
web_identity_token_file = /abs/path/token

[profile sso-dev]
sso_session = corp
sso_account_id = 123456789012
sso_role_name = Admin

[sso-session corp]
sso_start_url = https://my-org.awsapps.com/start
sso_region = eu-west-1

[profile tool]
credential_process = /abs/path/tool

[profile no-source]
role_arn = arn:aws:iam::123456789012:role/x
";
    let (_home, env) = home(config, KEYS, &[])?;
    let mut app = App::start(FakeAws::default(), env).await?;
    let configured = app
        .ok("configure", configure_params(&json!({})), "configureResult")
        .await?;
    let listed: Vec<Value> = ["ci", "default", "deploy", "dev", "eks"]
        .iter()
        .map(|name| json!({"value": name, "label": name}))
        .collect();
    assert_eq!(profile_choices(&configured)?, listed);

    let fields = configured
        .get("methods")
        .and_then(Value::as_array)
        .ok_or("methods")?
        .iter()
        .filter_map(|method| method["fields"].as_array())
        .flatten();
    for field in fields {
        let lists = field
            .get("choices")
            .and_then(Value::as_array)
            .is_some_and(|choices| !choices.is_empty());
        assert_eq!(lists, field["name"] == "profile", "{field}");
        assert!(!(lists && field["secret"] == true), "{field}");
    }
    Ok(())
}

/// As the contract has it: with choices listed, any other profile is refused
/// before AWS is called. Configuring again reads the files again. With none
/// listed, the field takes any profile the files have.
#[tokio::test]
async fn a_profile_added_after_configure_is_refused_until_configured_again() -> TestResult {
    let late = "[late]\naws_access_key_id = AKIALATE\naws_secret_access_key = test-secret-access-key-value\n";
    let aws = FakeAws::default().caller("AKIALATE", ACCOUNT, ROLE_ARN)?;

    let (dir, env) = home("", KEYS, &[])?;
    let mut app = App::start(aws.clone(), env).await?;
    fs::write(
        dir.path().join(".aws/credentials"),
        format!("{KEYS}\n{late}"),
    )?;
    let error = app
        .fails("signIn", profile_sign_in("late", &[])?, "invalidParams")
        .await?;
    let message = message(&error)?;
    assert!(
        message.contains("profile \"late\" is not one of the profiles this block lists"),
        "{message}"
    );
    assert_eq!(aws.calls(), []);
    app.ok("configure", configure_params(&json!({})), "configureResult")
        .await?;
    app.ok("signIn", profile_sign_in("late", &[])?, "signInResult")
        .await?;

    let (dir, env) = home("", "", &[])?;
    let mut app = App::start(aws.clone(), env).await?;
    fs::write(dir.path().join(".aws/credentials"), late)?;
    app.ok("signIn", profile_sign_in("late", &[])?, "signInResult")
        .await?;
    Ok(())
}

/// The schema's 1,000 are listed; past that none are, so the field takes any
/// name instead of hiding some.
#[tokio::test]
async fn more_profiles_than_the_schema_allows_list_none() -> TestResult {
    for (count, listed) in [(1000, 1000), (1001, 0)] {
        let mut credentials = String::new();
        for i in 0..count {
            writeln!(credentials, "[p{i:04}]\naws_access_key_id = AKIA{i}")?;
        }
        let (_home, env) = home("", &credentials, &[])?;
        let mut app = App::start(FakeAws::default(), env).await?;
        let configured = app
            .ok("configure", configure_params(&json!({})), "configureResult")
            .await?;
        let choices = profile_choices(&configured)?;
        assert_eq!(choices.len(), listed, "{count} profiles");
        if let (Some(first), Some(last)) = (choices.first(), choices.last()) {
            let values = (first["value"].as_str(), last["value"].as_str());
            assert_eq!(values, (Some("p0000"), Some("p0999")));
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_role_profile_assumes_each_role_of_its_chain_in_its_partition() -> TestResult {
    let config = "
[profile base]
region = eu-west-1

[profile ops]
role_arn = arn:aws-us-gov:iam::123456789012:role/ops
source_profile = base

[profile deploy]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
source_profile = ops
role_session_name = alice
external_id = ext-123
duration_seconds = 900
region = us-gov-east-1
";
    let credentials = "[base]\naws_access_key_id = AKIABASE\naws_secret_access_key = test-secret-access-key-value\n";
    let (_home, env) = home(config, credentials, &[])?;
    let aws = FakeAws::default()
        .assumes(OPS_ROLE, vec![Ok(assumed("ASIAOPS", IN_AN_HOUR))])
        .assumes(DEPLOY_ROLE, vec![Ok(assumed("ASIADEPLOY", IN_AN_HOUR))])
        .caller("ASIADEPLOY", ACCOUNT, DEPLOY_ARN)?;
    let mut app = App::start(aws.clone(), env).await?;
    let identity = app
        .ok("signIn", profile_sign_in("deploy", &[])?, "signInResult")
        .await?;
    let now = OffsetDateTime::parse(NOW, &Rfc3339)?.unix_timestamp();
    // Innermost first, each signed with the keys before it, all in the
    // partition of the named profile's region.
    assert_eq!(
        aws.sso_log(),
        [
            format!("assume {OPS_ROLE} as runbooks-{now} with AKIABASE in us-gov-west-1"),
            format!(
                "assume {DEPLOY_ROLE} as alice with ASIAOPS in us-gov-west-1 external ext-123 for 900s"
            ),
        ]
    );
    assert_eq!(
        aws.calls().first().ok_or("no call")?.region,
        "us-gov-west-1"
    );
    assert_eq!(at(&identity, "/kind"), "role");
    assert_eq!(at(&identity, "/targets/role/id"), "deploy");
    assert_eq!(at(&identity, "/expiresAt"), IN_AN_HOUR);
    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIADEPLOY"
    );
    assert_eq!(
        values.get("AWS_SECRET_ACCESS_KEY").ok_or("no secret")?.0,
        ASSUMED_SECRET
    );
    assert_eq!(
        values.get("AWS_REGION").ok_or("no region")?.0,
        "us-gov-east-1"
    );
    assert_identity_values(&env, [ACCOUNT, "sandbox", DEPLOY_ARN, "deploy", "profile"])?;
    Ok(())
}

#[tokio::test]
async fn a_role_takes_its_source_keys_from_the_plugins_environment_or_its_own() -> TestResult {
    let config = "
[profile ci]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
credential_source = Environment

[profile itself]
role_arn = arn:aws-us-gov:iam::123456789012:role/ops
source_profile = itself
aws_access_key_id = AKIAITSELF
aws_secret_access_key = test-secret-access-key-value
";
    let (_home, env) = home(
        config,
        "",
        &[
            ("AWS_ACCESS_KEY_ID", "AKIAFROMENV"),
            ("AWS_SECRET_ACCESS_KEY", SECRET),
        ],
    )?;
    let aws = FakeAws::default()
        .assumes(DEPLOY_ROLE, vec![Ok(assumed("ASIADEPLOY", IN_AN_HOUR))])
        .assumes(OPS_ROLE, vec![Ok(assumed("ASIAOPS", IN_AN_HOUR))])
        .caller("ASIADEPLOY", ACCOUNT, DEPLOY_ARN)?
        .caller("ASIAOPS", ACCOUNT, ROLE_ARN)?;
    let mut app = App::start(aws.clone(), env).await?;
    app.ok("signIn", profile_sign_in("ci", &[])?, "signInResult")
        .await?;
    app.ok("signIn", profile_sign_in("itself", &[])?, "signInResult")
        .await?;
    let signers: Vec<String> = aws
        .sso_log()
        .iter()
        .filter_map(|entry| Some(entry.split(" with ").nth(1)?.split(' ').next()?.to_owned()))
        .collect();
    assert_eq!(signers, ["AKIAFROMENV", "AKIAITSELF"]);
    Ok(())
}

/// As the AWS CLI does, a role takes its source keys from the EC2 instance
/// or ECS container it runs on. One that can't be reached says which profile
/// needed it.
#[tokio::test]
async fn a_role_takes_its_source_keys_from_the_instance_or_container() -> TestResult {
    let config = "
[profile instance]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
credential_source = Ec2InstanceMetadata

[profile container]
role_arn = arn:aws-us-gov:iam::123456789012:role/ops
credential_source = EcsContainer
";
    let (_home, env) = home(config, "", &[])?;
    let aws = FakeAws::default()
        .source(
            CredentialSource::Ec2InstanceMetadata,
            Ok(assumed("ASIAINSTANCE", IN_AN_HOUR)),
        )
        .source(
            CredentialSource::EcsContainer,
            Ok(assumed("ASIACONTAINER", IN_AN_HOUR)),
        )
        .assumes(DEPLOY_ROLE, vec![Ok(assumed("ASIADEPLOY", IN_AN_HOUR))])
        .assumes(OPS_ROLE, vec![Ok(assumed("ASIAOPS", IN_AN_HOUR))])
        .caller("ASIADEPLOY", ACCOUNT, DEPLOY_ARN)?
        .caller("ASIAOPS", ACCOUNT, ROLE_ARN)?;
    let mut app = App::start(aws.clone(), env.clone()).await?;
    for profile in ["instance", "container"] {
        app.ok("signIn", profile_sign_in(profile, &[])?, "signInResult")
            .await?;
    }
    let signers: Vec<String> = aws
        .sso_log()
        .iter()
        .filter_map(|entry| Some(entry.split(" with ").nth(1)?.split(' ').next()?.to_owned()))
        .collect();
    assert_eq!(signers, ["ASIAINSTANCE", "ASIACONTAINER"]);
    // The source's secret and session token are what signs the role's call.
    assert_eq!(
        aws.assumed_with(),
        [
            format!("ASIAINSTANCE {ASSUMED_SECRET} {ASSUMED_TOKEN}"),
            format!("ASIACONTAINER {ASSUMED_SECRET} {ASSUMED_TOKEN}"),
        ]
    );

    let unreachable = AwsError::new(
        Service::EcsContainer,
        AwsErrorKind::Network,
        "no container credentials endpoint",
    );
    let aws = FakeAws::default().source(CredentialSource::EcsContainer, Err(unreachable));
    let mut app = App::start(aws, env).await?;
    let error = app
        .fails("signIn", profile_sign_in("container", &[])?, "network")
        .await?;
    assert!(
        message(&error)?.contains("profile \"container\""),
        "{error}"
    );
    Ok(())
}

/// A renewal reads the token written since.
#[tokio::test]
async fn a_web_identity_profile_reads_its_token_file_at_each_sign_in() -> TestResult {
    let tokens = tempfile::tempdir()?;
    let token_file = tokens.path().join("token");
    fs::write(&token_file, "test-oidc-token-1\n")?;
    let config = format!(
        "
[profile ci]
role_arn = {OPS_ROLE}
web_identity_token_file = {}
role_session_name = ci-run
duration_seconds = 900

[profile deploy]
role_arn = {DEPLOY_ROLE}
source_profile = ci
region = us-gov-east-1
",
        token_file.display()
    );
    let (_home, env) = home(&config, "", &[])?;
    let aws = FakeAws::default()
        .assumes(OPS_ROLE, vec![Ok(assumed("ASIAOPS", IN_AN_HOUR))])
        .assumes(
            DEPLOY_ROLE,
            vec![
                Ok(assumed("ASIAOLD", IN_TWO_MINUTES)),
                Ok(assumed("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, DEPLOY_ARN)?
        .caller("ASIANEW", ACCOUNT, DEPLOY_ARN)?;
    let mut app = App::start(aws.clone(), env).await?;
    app.ok("signIn", profile_sign_in("deploy", &[])?, "signInResult")
        .await?;
    fs::write(&token_file, "test-oidc-token-2")?;
    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIANEW"
    );
    // A profile sign-in, whatever its base.
    assert_eq!(
        values.get("AWS_AUTH_TYPE").ok_or("no auth type")?.0,
        "profile"
    );
    let now = OffsetDateTime::parse(NOW, &Rfc3339)?.unix_timestamp();
    let deploy = format!("assume {DEPLOY_ROLE} as runbooks-{now} with ASIAOPS in us-gov-west-1");
    assert_eq!(
        aws.sso_log(),
        [
            format!(
                "assume {OPS_ROLE} as ci-run with token test-oidc-token-1 in us-gov-west-1 for 900s"
            ),
            deploy.clone(),
            format!(
                "assume {OPS_ROLE} as ci-run with token test-oidc-token-2 in us-gov-west-1 for 900s"
            ),
            deploy,
        ]
    );
    Ok(())
}

/// Signing in again reads the same file, so only a new token there helps.
#[tokio::test]
async fn an_expired_or_refused_web_identity_token_names_its_file_and_role() -> TestResult {
    let tokens = tempfile::tempdir()?;
    let token_file = tokens.path().join("token");
    fs::write(&token_file, "test-oidc-token")?;
    let role = format!("{OPS_ROLE}\u{1b}[2J{}", "r".repeat(300));
    let config = format!(
        "
[profile ci]
role_arn = {role}
web_identity_token_file = {}
",
        token_file.display()
    );
    let (_home, env) = home(&config, "", &[])?;
    let sts = |kind, detail| Err(AwsError::new(Service::Sts, kind, detail));
    let aws = FakeAws::default().assumes(
        &role,
        vec![
            sts(
                AwsErrorKind::Expired,
                "ExpiredTokenException: Token expired",
            ),
            sts(
                AwsErrorKind::Refused,
                "IDPRejectedClaim: Incorrect token audience",
            ),
        ],
    );
    let mut app = App::start(aws, env).await?;
    let file = token_file.display().to_string();
    // The role shows its first 256 characters, the escaped ESC taking 6.
    let refused = format!(
        "while assuming role \"{OPS_ROLE}\\u{{1b}}[2J{}…\" in us-east-1 (IDPRejectedClaim: Incorrect token audience): write a new token there, or check that the role's trust policy accepts its claims",
        "r".repeat(256 - OPS_ROLE.len() - 9)
    );
    for (kind, says) in [
        ("expired", "write a new token there, then sign in again"),
        ("accessDenied", refused.as_str()),
    ] {
        let error = app
            .fails("signIn", profile_sign_in("ci", &[])?, kind)
            .await?;
        let message = message(&error)?;
        assert!(
            message.starts_with(&format!(
                "profile \"ci\"'s web_identity_token_file {file}: "
            )),
            "{error}"
        );
        assert!(message.contains(says), "{error}");
    }
    Ok(())
}

#[tokio::test]
async fn a_web_identity_profile_the_block_cannot_use_says_why_before_aws_is_called() -> TestResult {
    let tokens = tempfile::tempdir()?;
    let token = tokens.path().join("token");
    fs::write(&token, "test-oidc-token")?;
    let empty = tokens.path().join("empty");
    fs::write(&empty, " \n")?;
    let large = tokens.path().join("large");
    fs::write(&large, "x".repeat(20_001))?;
    let binary = tokens.path().join("binary");
    fs::write(&binary, [0xff, 0xfe, 0x00])?;
    let missing = tokens.path().join("missing");
    let role = "role_arn = arn:aws:iam::123456789012:role/deploy";
    let config = format!(
        "
[profile roleless]
web_identity_token_file = {token}

[profile relative]
{role}
web_identity_token_file = token

[profile both]
{role}
source_profile = default
web_identity_token_file = {token}

[profile missing]
{role}
web_identity_token_file = {missing}

[profile empty]
{role}
web_identity_token_file = {empty}

[profile large]
{role}
web_identity_token_file = {large}

[profile binary]
{role}
web_identity_token_file = {binary}
",
        token = token.display(),
        missing = missing.display(),
        empty = empty.display(),
        large = large.display(),
        binary = binary.display(),
    );
    let (_home, env) = home(&config, KEYS, &[])?;
    let aws = FakeAws::default();
    let mut app = App::start(aws.clone(), env).await?;
    for (profile, says) in [
        ("roleless", "has web_identity_token_file but no role_arn"),
        (
            "relative",
            "profile \"relative\"'s web_identity_token_file token is not an absolute path",
        ),
        (
            "both",
            "more than one of source_profile, credential_source and web_identity_token_file",
        ),
        (
            "missing",
            &format!(
                "profile \"missing\"'s web_identity_token_file {} does not exist",
                missing.display()
            ),
        ),
        ("empty", "is empty"),
        ("large", "is larger than 20000 bytes"),
        ("binary", "is not UTF-8"),
    ] {
        let error = app
            .fails("signIn", profile_sign_in(profile, &[])?, "invalidParams")
            .await?;
        assert!(message(&error)?.contains(says), "{profile}: {error}");
    }
    assert_eq!(aws.sso_log(), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_web_identity_token_file_is_shown_escaped_and_cut() -> TestResult {
    let config = format!(
        "[profile ci]\nrole_arn = {OPS_ROLE}\nweb_identity_token_file = /abs/\u{1b}[2J{}\n",
        "x".repeat(4_000)
    );
    let (_home, env) = home(&config, "", &[])?;
    let mut app = App::start(FakeAws::default(), env).await?;
    let error = app
        .fails("signIn", profile_sign_in("ci", &[])?, "invalidParams")
        .await?;
    let shown = message(&error)?;
    assert!(
        shown.starts_with("profile \"ci\"'s web_identity_token_file /abs/\\u{1b}[2Jx"),
        "{shown}"
    );
    assert!(shown.chars().count() < 1_200, "{shown}");
    Ok(())
}

#[tokio::test]
async fn the_overrides_name_the_files_and_tilde_is_the_home_directory() -> TestResult {
    let (home_dir, _) = home("", "", &[])?;
    let custom = home_dir.path().join("custom");
    fs::create_dir_all(&custom)?;
    fs::write(
        custom.join("config"),
        "[profile elsewhere]\nregion = ap-south-1\n",
    )?;
    fs::write(
        custom.join("keys"),
        "[elsewhere]\naws_access_key_id = AKIAELSEWHERE\naws_secret_access_key = test-secret-access-key-value\n",
    )?;
    let home = home_dir
        .path()
        .to_str()
        .ok_or("a UTF-8 temporary directory")?;
    let keys = custom.join("keys");
    let env = environment(&[
        ("HOME", home),
        ("AWS_CONFIG_FILE", "~/custom/config"),
        (
            "AWS_SHARED_CREDENTIALS_FILE",
            keys.to_str().ok_or("a UTF-8 path")?,
        ),
    ]);
    let aws = FakeAws::default().caller("AKIAELSEWHERE", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws, env).await?;
    app.ok("signIn", profile_sign_in("elsewhere", &[])?, "signInResult")
        .await?;
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(values.get("AWS_REGION").ok_or("no region")?.0, "ap-south-1");
    Ok(())
}

/// Configure and a sign-in both find the files under the home directory of
/// the OS the plugin is given, whatever OS runs the test.
#[tokio::test]
async fn on_windows_configure_and_a_sign_in_read_the_files_under_userprofile() -> TestResult {
    let (profile, _) = home("", KEYS, &[])?;
    let env = environment(&[(
        "USERPROFILE",
        profile
            .path()
            .to_str()
            .ok_or("a UTF-8 temporary directory")?,
    )]);
    let aws = FakeAws::default().caller("AKIADEV", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::serving(aws, env, Os::Windows)?;
    let configured = app
        .ok("configure", configure_params(&json!({})), "configureResult")
        .await?;
    let choices = profile_choices(&configured)?;
    let names: Vec<Option<&str>> = choices
        .iter()
        .map(|choice| choice["value"].as_str())
        .collect();
    assert_eq!(names, [Some("default"), Some("dev")]);
    app.ok("signIn", profile_sign_in("dev", &[])?, "signInResult")
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_profile_the_block_cannot_use_says_why_before_aws_is_called() -> TestResult {
    let config = "
[profile sso]
sso_start_url = https://my-org.awsapps.com/start
sso_region = eu-west-1

[profile via-sso]
role_arn = arn:aws:iam::123456789012:role/deploy
source_profile = sso

[profile process]
credential_process = /usr/local/bin/get-keys

[profile mfa]
role_arn = arn:aws:iam::123456789012:role/deploy
source_profile = default
mfa_serial = arn:aws:iam::123456789012:mfa/alice

[profile loop-a]
role_arn = arn:aws:iam::123456789012:role/a
source_profile = loop-b

[profile loop-b]
role_arn = arn:aws:iam::123456789012:role/b
source_profile = loop-a

[profile half]
aws_access_key_id = AKIAHALF

[profile unknown-source]
role_arn = arn:aws:iam::123456789012:role/deploy
credential_source = Ec2Metadata

[profile sourceless]
role_arn = arn:aws:iam::123456789012:role/deploy

[profile ghostly]
role_arn = arn:aws:iam::123456789012:role/deploy
source_profile = ghost

[profile slow]
role_arn = arn:aws:iam::123456789012:role/deploy
source_profile = default
duration_seconds = an hour

[profile nothing]
region = eu-west-1
";
    let (_home, env) = home(config, KEYS, &[])?;
    let aws = FakeAws::default();
    let mut app = App::start(aws.clone(), env).await?;
    for (profile, says) in [
        ("sso", "profile \"sso\" signs in with IAM Identity Center"),
        (
            "via-sso",
            "takes its keys from profile \"sso\", which signs in with IAM Identity Center: use the AWS SSO method",
        ),
        ("process", "gets its keys with credential_process"),
        ("mfa", "needs an MFA code"),
        ("loop-a", "comes back to itself"),
        ("half", "has aws_access_key_id but no aws_secret_access_key"),
        (
            "unknown-source",
            "credential_source \"Ec2Metadata\", which the AWS CLI does not know: use Environment, Ec2InstanceMetadata or EcsContainer",
        ),
        (
            "sourceless",
            "no source_profile, credential_source or web_identity_token_file",
        ),
        ("ghostly", "there is no AWS profile \"ghost\""),
        ("slow", "duration_seconds is not a whole number"),
        ("nothing", "profile \"nothing\" has no keys"),
        (
            "nope",
            "there is no AWS profile \"nope\" in ~/.aws/config or ~/.aws/credentials: the profiles are \"default\", \"dev\", \"ghostly\"",
        ),
    ] {
        let error = app
            .fails("signIn", profile_sign_in(profile, &[])?, "invalidParams")
            .await?;
        assert!(message(&error)?.contains(says), "{profile}: {error}");
    }
    assert_eq!(aws.calls(), []);
    assert_eq!(aws.sso_log(), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_missing_profile_shows_the_name_files_and_first_ten_profiles_escaped_and_cut()
-> TestResult {
    let mut credentials = format!("[a{}]\nregion = eu-west-1\n", "x".repeat(5_000));
    for n in 1..=12 {
        write!(credentials, "[p{n:02}]\nregion = eu-west-1\n")?;
    }
    let config_file = format!("/abs/\u{1b}[2J{}", "y".repeat(4_000));
    let (_home, env) = home("", &credentials, &[("AWS_CONFIG_FILE", &config_file)])?;
    let mut app = App::start(FakeAws::default(), env).await?;
    let name = format!("\u{1b}[2J{}", "z".repeat(600_000));
    let error = app
        .fails("signIn", profile_sign_in(&name, &[])?, "invalidParams")
        .await?;
    let shown = message(&error)?;
    // An escaped ESC takes 6 of the 64 characters, "[2J" 3 more.
    assert!(
        shown.starts_with(&format!(
            "there is no AWS profile \"\\u{{1b}}[2J{}…\" in /abs/\\u{{1b}}[2Jy",
            "z".repeat(55)
        )),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            ": the profiles are \"a{}…\", \"p01\"",
            "x".repeat(63)
        )),
        "{shown}"
    );
    assert!(shown.ends_with(", \"p09\" and 3 more"), "{shown}");
    assert!(shown.chars().count() < 2_000, "{shown}");
    Ok(())
}

#[tokio::test]
async fn a_file_that_does_not_parse_names_its_line_and_never_its_values() -> TestResult {
    let (_home, env) = home(
        "",
        "[dev]\naws_secret_access_key test-secret-access-key-value\n",
        &[],
    )?;
    let mut app = App::start(FakeAws::default(), env).await?;
    // configure lists no profiles, and refuses nothing.
    let configured = app
        .ok("configure", configure_params(&json!({})), "configureResult")
        .await?;
    assert_eq!(profile_choices(&configured)?, Vec::<Value>::new());
    let error = app
        .fails("signIn", profile_sign_in("dev", &[])?, "invalidParams")
        .await?;
    let message = message(&error)?;
    assert!(message.contains("credentials on line 2"), "{message}");
    assert!(!message.contains(SECRET), "{message}");
    Ok(())
}

#[tokio::test]
async fn an_assumed_roles_keys_are_refreshed_by_signing_in_again() -> TestResult {
    let config = "
[profile deploy]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
source_profile = default
region = us-gov-east-1
";
    let (_home, env) = home(config, KEYS, &[])?;
    let aws = FakeAws::default()
        .assumes(
            DEPLOY_ROLE,
            vec![
                Ok(assumed("ASIAOLD", IN_TWO_MINUTES)),
                Ok(assumed("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, DEPLOY_ARN)?
        .caller("ASIANEW", ACCOUNT, RENEWED_ARN)?
        .unaliased("ASIANEW");
    let mut app = App::start(aws.clone(), env).await?;
    app.ok("signIn", profile_sign_in("deploy", &[])?, "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "ASIANEW"
    );
    assert_eq!(
        values.get("AWS_AUTH_TYPE").ok_or("no auth type")?.0,
        "profile"
    );
    assert_eq!(
        values.get("AWS_PRINCIPAL_ARN").ok_or("no principal")?.0,
        RENEWED_ARN
    );
    assert_eq!(at(&env, "/expiresAt"), IN_AN_HOUR);
    assert_eq!(aws.sso_log().len(), 2);
    // AWS was asked whose the fresh keys are, as it was for the first.
    assert_eq!(aws.calls().len(), 2);
    Ok(())
}

/// Keys that have expired are not used: when signing in with the profile
/// again fails, env fails with why.
#[tokio::test]
async fn an_assumed_roles_expired_keys_are_not_used_when_signing_in_again_fails() -> TestResult {
    let config = "
[profile deploy]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
source_profile = default
region = us-gov-east-1
";
    let (_home, env) = home(config, KEYS, &[])?;
    let aws = FakeAws::default()
        .assumes(
            DEPLOY_ROLE,
            vec![
                Ok(assumed("ASIAOLD", NOW)),
                Err(AwsError::new(
                    Service::Sts,
                    AwsErrorKind::Network,
                    "dispatch failure: connection refused",
                )),
            ],
        )
        .caller("ASIAOLD", ACCOUNT, DEPLOY_ARN)?;
    let mut app = App::start(aws.clone(), env).await?;
    app.ok("signIn", profile_sign_in("deploy", &[])?, "signInResult")
        .await?;
    let error = app.fails("env", json!({}), "network").await?;
    assert!(
        message(&error)?.contains(&format!("assuming role \"{DEPLOY_ROLE}\" in ")),
        "{error}"
    );
    assert_eq!(aws.sso_log().len(), 2);
    Ok(())
}

/// What the deploy profile is edited to while its session is held.
struct Edit {
    config: String,
    /// The keys the profile then gives.
    access_key_id: &'static str,
    /// Whose those keys are, as `assert_identity_values` takes it.
    identity: [&'static str; 5],
    /// The same identity, as an error names it: control and bidi characters
    /// escaped.
    named: &'static str,
}

fn deploy_profile(role_arn: &str) -> String {
    format!(
        "[profile deploy]\nrole_arn = {role_arn}\nsource_profile = default\nregion = us-gov-east-1\n"
    )
}

/// The same role name in another account with the same alias, then in the same
/// account: another role, a user's fixed keys, and the pasted keys of the
/// Identity Center role for a permission set with the first role's name.
fn edits() -> [Edit; 4] {
    [
        Edit {
            config: deploy_profile(OTHER_DEPLOY_ROLE),
            access_key_id: "ASIAOTHER",
            identity: [
                OTHER_ACCOUNT,
                "sandbox",
                "arn:aws-us-gov:sts::210987654321:assumed-role/deploy/alice",
                "deploy",
                "profile",
            ],
            named: "role \"deploy\" in account 210987654321",
        },
        Edit {
            config: deploy_profile(ADMIN_ROLE),
            access_key_id: "ASIAOTHER",
            identity: [
                ACCOUNT,
                "",
                "arn:aws-us-gov:sts::123456789012:assumed-role/\u{1b}\u{202e}admin/alice",
                "\u{1b}\u{202e}admin",
                "profile",
            ],
            named: r#"role "\u{1b}\u{202e}admin" in account 123456789012"#,
        },
        Edit {
            config: format!(
                "[profile deploy]\naws_access_key_id = AKIAOTHER\naws_secret_access_key = {SECRET}\nregion = us-gov-east-1\n"
            ),
            access_key_id: "AKIAOTHER",
            identity: [
                ACCOUNT,
                "",
                "arn:aws-us-gov:iam::123456789012:user/\u{1b}\u{202e}alice",
                "",
                "profile",
            ],
            named: r#""arn:aws-us-gov:iam::123456789012:user/\u{1b}\u{202e}alice" in account 123456789012"#,
        },
        Edit {
            config: format!(
                "[profile deploy]\naws_access_key_id = ASIAOTHER\naws_secret_access_key = {ASSUMED_SECRET}\naws_session_token = {ASSUMED_TOKEN}\nregion = us-gov-east-1\n"
            ),
            access_key_id: "ASIAOTHER",
            identity: [
                ACCOUNT,
                "",
                "arn:aws-us-gov:sts::123456789012:assumed-role/AWSReservedSSO_deploy_0123456789abcdef/alice",
                "deploy",
                "profile",
            ],
            named: "role \"AWSReservedSSO_deploy_0123456789abcdef\" in account 123456789012",
        },
    ]
}

/// Signs in with the deploy profile, whose keys, `ASIAOLD`, expire at
/// `expires_at`, then makes `edit`. Put back, the profile gives `ASIANEW`.
async fn signed_in_then_edited(
    expires_at: &str,
    pins: Value,
    edit: &Edit,
) -> Result<(TempDir, FakeAws, App), Box<dyn Error>> {
    let (home, env) = home(&deploy_profile(DEPLOY_ROLE), KEYS, &[])?;
    let other = || vec![Ok(assumed(edit.access_key_id, IN_AN_HOUR))];
    let [account, name, arn, ..] = edit.identity;
    let mut aws = FakeAws::default()
        .assumes(
            DEPLOY_ROLE,
            vec![
                Ok(assumed("ASIAOLD", expires_at)),
                Ok(assumed("ASIANEW", IN_AN_HOUR)),
            ],
        )
        .assumes(OTHER_DEPLOY_ROLE, other())
        .assumes(ADMIN_ROLE, other())
        .caller("ASIAOLD", ACCOUNT, DEPLOY_ARN)?
        .caller("ASIANEW", ACCOUNT, RENEWED_ARN)?
        .caller(edit.access_key_id, account, arn)?;
    if name.is_empty() {
        aws = aws.unaliased(edit.access_key_id);
    }
    let mut app = App::start(aws.clone(), env).await?;
    let mut params = profile_sign_in("deploy", &[])?;
    params
        .as_object_mut()
        .ok_or("not an object")?
        .insert("pins".to_owned(), pins);
    app.ok("signIn", params, "signInResult").await?;
    write_config(&home, &edit.config)?;
    Ok((home, aws, app))
}

fn write_config(home: &TempDir, config: &str) -> TestResult {
    Ok(fs::write(home.path().join(".aws/config"), config)?)
}

/// `env` answers `access_key_id`, and `identity` as `assert_identity_values`
/// takes it.
async fn assert_env_is(
    app: &mut App,
    access_key_id: &str,
    identity: [&str; 5],
    edit: &Edit,
) -> TestResult {
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(
        values_of(&env)?.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        access_key_id,
        "edited to {}",
        edit.named
    );
    assert_identity_values(&env, identity)
}

/// `error` says whose keys the profile gave and gives now, and holds no key.
fn assert_names_both_identities(error: &Value, edit: &Edit) -> TestResult {
    let message = message(error)?;
    for part in [
        "profile \"deploy\"",
        &format!("as {}", edit.named),
        "not as role \"deploy\" in account 123456789012",
        "sign in again",
    ] {
        assert!(
            message.contains(part),
            "edited to {}, no {part}: {message}",
            edit.named
        );
    }
    let error = error.to_string();
    for key in [
        "ASIAOLD",
        edit.access_key_id,
        SECRET,
        ASSUMED_SECRET,
        ASSUMED_TOKEN,
    ] {
        assert!(
            !error.contains(key),
            "edited to {}, {key}: {error}",
            edit.named
        );
    }
    Ok(())
}

/// Keys due for renewal that still work are kept while the profile gives
/// another account or role.
#[tokio::test]
async fn an_edited_profile_does_not_change_whose_keys_a_run_gets() -> TestResult {
    let first = [ACCOUNT, "sandbox", DEPLOY_ARN, "deploy", "profile"];
    let renewed = [ACCOUNT, "sandbox", RENEWED_ARN, "deploy", "profile"];
    for edit in edits() {
        let (home, aws, mut app) = signed_in_then_edited(IN_TWO_MINUTES, json!({}), &edit).await?;
        assert_env_is(&mut app, "ASIAOLD", first, &edit).await?;
        app.ok("choices", json!({"list": "region"}), "choicesResult")
            .await?;
        assert_eq!(
            aws.region_lists(),
            ["ASIAOLD in us-gov-west-1"],
            "edited to {}",
            edit.named
        );
        assert_env_is(&mut app, "ASIAOLD", first, &edit).await?;

        write_config(&home, &deploy_profile(DEPLOY_ROLE))?;
        assert_env_is(&mut app, "ASIANEW", renewed, &edit).await?;
    }
    Ok(())
}

#[tokio::test]
async fn expired_keys_are_not_replaced_by_another_accounts_or_roles() -> TestResult {
    let renewed = [ACCOUNT, "sandbox", RENEWED_ARN, "deploy", "profile"];
    for edit in edits() {
        let (home, _aws, mut app) = signed_in_then_edited(NOW, json!({}), &edit).await?;
        for (method, params) in [("env", json!({})), ("choices", json!({"list": "region"}))] {
            let error = app
                .fails(method, params, "expired")
                .await
                .map_err(|error| format!("edited to {}: {error}", edit.named))?;
            assert_names_both_identities(&error, &edit)?;
        }

        write_config(&home, &deploy_profile(DEPLOY_ROLE))?;
        assert_env_is(&mut app, "ASIANEW", renewed, &edit).await?;
    }
    Ok(())
}

#[tokio::test]
async fn signing_in_again_takes_the_account_and_role_an_edited_profile_gives() -> TestResult {
    for edit in edits() {
        let (_home, _aws, mut app) = signed_in_then_edited(NOW, json!({}), &edit).await?;
        app.fails("env", json!({}), "expired")
            .await
            .map_err(|error| format!("edited to {}: {error}", edit.named))?;
        let identity = app
            .ok("signIn", profile_sign_in("deploy", &[])?, "signInResult")
            .await?;
        let [_, _, arn, ..] = edit.identity;
        assert_eq!(at(&identity, "/principal"), arn);
        assert_env_is(&mut app, edit.access_key_id, edit.identity, &edit).await?;
    }
    Ok(())
}

#[tokio::test]
async fn expired_keys_of_a_profile_edited_away_from_the_pin_are_a_pin_mismatch() -> TestResult {
    let [other_account, ..] = edits();
    let pins = json!({"account": ACCOUNT});
    let (_home, _aws, mut app) = signed_in_then_edited(NOW, pins, &other_account).await?;
    app.fails("env", json!({}), "pinMismatch").await?;
    Ok(())
}

#[tokio::test]
async fn expired_keys_are_not_replaced_by_another_role_that_matches_the_role_pin() -> TestResult {
    let [.., identity_center_role] = edits();
    let pins = json!({"role": "deploy"});
    let (_home, _aws, mut app) = signed_in_then_edited(NOW, pins, &identity_center_role).await?;
    app.fails("env", json!({}), "expired").await?;
    Ok(())
}

#[tokio::test]
async fn a_profiles_secrets_leave_the_plugin_only_in_envs_result() -> TestResult {
    let config = "
[profile deploy]
role_arn = arn:aws-us-gov:iam::123456789012:role/deploy
source_profile = dev

[profile mfa]
role_arn = arn:aws:iam::123456789012:role/deploy
source_profile = dev
mfa_serial = arn:aws:iam::123456789012:mfa/alice
";
    let credentials = format!("{KEYS}\n[broken]\naws_secret_access_key = {SECRET}\n");
    let (_home, env) = home(config, &credentials, &[])?;
    let aws = FakeAws::default()
        .assumes(DEPLOY_ROLE, vec![Ok(assumed("ASIADEPLOY", IN_AN_HOUR))])
        .caller("ASIADEPLOY", ACCOUNT, DEPLOY_ARN)?;
    let mut app = App::start(aws, env).await?;
    // Every profile path: keys AWS refuses, a refusal before AWS, a profile
    // with only a secret, and a role it gives.
    app.call("signIn", profile_sign_in("dev", &[])?).await?;
    app.call("signIn", profile_sign_in("mfa", &[])?).await?;
    app.call("signIn", profile_sign_in("broken", &[])?).await?;
    app.call("signIn", profile_sign_in("deploy", &[])?).await?;
    app.call("env", json!({})).await?;

    let mut env_lines = 0;
    for (method, line) in &app.written {
        for never in [SECRET, TOKEN] {
            assert!(
                !line.contains(never),
                "{method} wrote a profile's secret: {line}"
            );
        }
        if method == "env" {
            env_lines += 1;
            assert!(
                line.contains(ASSUMED_SECRET) && line.contains(ASSUMED_TOKEN),
                "{line}"
            );
        } else {
            assert!(
                !line.contains(ASSUMED_SECRET) && !line.contains(ASSUMED_TOKEN),
                "{method} wrote a role's key: {line}"
            );
        }
    }
    assert_eq!(env_lines, 1);
    Ok(())
}

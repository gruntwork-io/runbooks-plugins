//! Service principals, from `signIn`'s fields, the environment and an
//! earlier block's outputs, on the fake `az`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use runbooks_credential_azure::AzurePlugin;
use runbooks_credential_azure::az::Refusal;
use runbooks_credential_azure::service_principal::{Credential, FederatedToken, Secret};
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use serde_json::{Value, json};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::sync::oneshot;
use tokio::time::sleep;

use crate::fake_az::{
    AfterMove, CLIENT, CONTOSO, Call, DEV, FABRIKAM, FakeAz, PROD, World, subscription_id,
    tenant_id,
};
use crate::support::{
    App, TestResult, assert_valid, at, detect_params, env_value, error_kind, error_message, host,
    now, refresh_window, sign_in_dirs, sign_in_params,
};

const SECRET: &str = "typed-Secret~value.42";
pub(crate) const FEDERATED_TOKEN: &str = "eyJ.federated-token.sig";
pub(crate) const OIDC_FILE: &str = if cfg!(windows) {
    r"C:\oidc\token"
} else {
    "/oidc/token"
};

struct Fixture {
    app: App,
    az: FakeAz,
    state: TempDir,
}

impl Fixture {
    async fn new(world: World, vars: &[(&str, &str)]) -> Result<Self, Box<dyn Error>> {
        let state = tempfile::tempdir()?;
        let az = FakeAz::new(world);
        let env = vars
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()));
        let host = host(env);
        let mut app = App::start(AzurePlugin::new(host, az.clone(), now))?;
        app.configure(state.path()).await?;
        Ok(Self { app, az, state })
    }

    fn logins(&self) -> Vec<(PathBuf, String, String, Credential)> {
        self.az
            .world()
            .calls
            .iter()
            .filter_map(|call| match call {
                Call::LoginServicePrincipal {
                    config,
                    client_id,
                    tenant,
                    credential,
                } => Some((
                    config.clone(),
                    client_id.clone(),
                    tenant.clone(),
                    credential.clone(),
                )),
                Call::SetCloud { .. }
                | Call::Login { .. }
                | Call::SetSubscription { .. }
                | Call::RefreshAccounts { .. } => None,
            })
            .collect()
    }

    /// Whether `az` was asked to fetch a login's subscriptions again.
    fn refreshed(&self) -> bool {
        self.az
            .world()
            .calls
            .iter()
            .any(|call| matches!(call, Call::RefreshAccounts { .. }))
    }

    async fn env(&mut self) -> Result<Value, Box<dyn Error>> {
        let env = self.app.result("env", json!({})).await?;
        assert_valid("envResult", &env)?;
        Ok(env)
    }
}

fn fields(pairs: &[(&str, &str)]) -> Value {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), json!(value)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

fn sensitive(env: &Value, name: &str) -> Option<bool> {
    env["values"]
        .as_array()?
        .iter()
        .find(|value| value["name"] == name)?["sensitive"]
        .as_bool()
}

#[tokio::test]
async fn a_service_principal_refuses_sign_in_to_so_a_refusal_is_no_access() -> TestResult {
    const MFA: &str = "55555555-5555-4555-8555-555555555555";
    let mut world = World::service_principal()?;
    world
        .refusals
        .insert(tenant_id(FABRIKAM)?, Refusal::NeedsSignIn);
    world.refusals.insert(tenant_id(MFA)?, Refusal::NeedsMfa);
    let mut fixture = Fixture::new(world, &[]).await?;
    let typed = fields(&[
        ("clientId", CLIENT),
        ("tenantId", CONTOSO),
        ("clientSecret", SECRET),
    ]);
    fixture
        .app
        .result(
            "signIn",
            sign_in_params("service_principal", &typed, &json!({})),
        )
        .await?;
    let reached = fixture
        .app
        .result(
            "reach",
            json!({"level": "tenant", "ids": [FABRIKAM, MFA, CONTOSO]}),
        )
        .await?;
    let statuses: Vec<Value> = at(&reached, "/targets")
        .as_array()
        .ok_or("targets")?
        .iter()
        .map(|target| at(target, "/status"))
        .collect();
    assert_eq!(
        statuses,
        [json!("noAccess"), json!("noAccess"), json!("reachable")]
    );
    let logins = fixture.az.world().calls.len();
    let response = fixture
        .app
        .call("signInTo", json!({"level": "tenant", "id": FABRIKAM}))
        .await?;
    assert_eq!(error_kind(&response), Some("invalidParams"), "{response}");
    assert_eq!(fixture.az.world().calls.len(), logins);
    Ok(())
}

#[tokio::test]
async fn a_typed_secret_reaches_az_and_env_and_no_other_line() -> TestResult {
    let mut fixture = Fixture::new(World::service_principal()?, &[]).await?;
    let typed = fields(&[
        ("clientId", CLIENT),
        ("tenantId", CONTOSO),
        ("clientSecret", SECRET),
    ]);

    // A refused sign-in, and a malformed one: neither repeats the secret.
    fixture.az.world().login_error = Some(PluginError::new(
        ErrorKind::AccessDenied,
        "az login --service-principal failed: AADSTS7000215: Invalid client secret provided.",
    ));
    let refused = fixture
        .app
        .call(
            "signIn",
            sign_in_params("service_principal", &typed, &json!({})),
        )
        .await?;
    assert_eq!(error_kind(&refused), Some("accessDenied"), "{refused}");
    let mut both = typed.clone();
    both.as_object_mut()
        .ok_or("not an object")?
        .insert("clientCertificatePath".to_owned(), json!("/sp.pem"));
    let malformed = fixture
        .app
        .call(
            "signIn",
            sign_in_params("service_principal", &both, &json!({})),
        )
        .await?;
    assert_eq!(error_kind(&malformed), Some("invalidParams"), "{malformed}");
    assert_eq!(sign_in_dirs(fixture.state.path())?, Vec::<String>::new());

    fixture.az.world().login_error = None;
    let identity = fixture
        .app
        .result(
            "signIn",
            sign_in_params("service_principal", &typed, &json!({})),
        )
        .await?;
    assert_valid("signInResult", &identity)?;
    assert_eq!(at(&identity, "/kind"), "servicePrincipal");
    assert_eq!(at(&identity, "/principal"), CLIENT);
    assert_eq!(at(&identity, "/method"), "service_principal");
    fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": PROD}}),
        )
        .await?;
    let logins = fixture.logins();
    let (config, client_id, tenant, credential) = logins.last().ok_or("no login")?;
    assert!(config.starts_with(fixture.state.path()));
    assert_eq!((client_id.as_str(), tenant.as_str()), (CLIENT, CONTOSO));
    assert_eq!(
        credential,
        &Credential::Secret(Secret::new(SECRET.to_owned()))
    );
    assert!(!fixture.refreshed(), "a sign-in's own list is fresh");

    let env = fixture.env().await?;
    for name in ["ARM_CLIENT_SECRET", "AZURE_CLIENT_SECRET"] {
        assert_eq!(env_value(&env, name), Some(SECRET), "{name}");
        assert_eq!(sensitive(&env, name), Some(true), "{name}");
    }
    for (name, value) in [
        ("ARM_CLIENT_ID", Some(CLIENT)),
        ("AZURE_CLIENT_ID", Some(CLIENT)),
        ("ARM_TENANT_ID", Some(CONTOSO)),
        ("AZURE_AUTH_TYPE", Some("service_principal")),
        ("AZURE_PRINCIPAL_TYPE", Some("servicePrincipal")),
        ("ARM_USE_CLI", None),
        ("AZURE_CLIENT_CERTIFICATE_PATH", None),
    ] {
        assert_eq!(env_value(&env, name), value, "{name}");
    }
    let env_line = env.to_string();

    let written = fixture.app.close().await?;
    let carrying: Vec<&String> = written
        .iter()
        .filter(|line| line.contains(SECRET))
        .collect();
    assert_eq!(carrying.len(), 1, "{carrying:?}");
    let line: Value = serde_json::from_str(carrying.first().ok_or("no env line")?)?;
    assert_eq!(
        at(&line, "/result").to_string(),
        env_line,
        "only env's result carries it"
    );
    Ok(())
}

#[tokio::test]
async fn a_certificate_is_used_through_the_blocks_own_copy() -> TestResult {
    let mut fixture = Fixture::new(World::service_principal()?, &[]).await?;
    let source = tempfile::tempdir()?;
    let pem = source.path().join("sp.pem");
    fs::write(&pem, "-----BEGIN CERTIFICATE-----")?;
    let typed = fields(&[
        ("clientId", CLIENT),
        ("clientCertificatePath", pem.to_str().ok_or("not UTF-8")?),
    ]);
    fixture
        .app
        .result(
            "signIn",
            sign_in_params(
                "service_principal",
                &typed,
                &json!({"tenant": CONTOSO, "subscription": "dev"}),
            ),
        )
        .await?;

    let logins = fixture.logins();
    let (config, _, tenant, credential) = logins.first().ok_or("no login")?;
    assert_eq!(tenant, CONTOSO, "the pinned tenant");
    let Credential::Certificate(copy) = credential else {
        return Err(format!("{credential:?} is not a certificate").into());
    };
    assert!(copy.starts_with(config), "{}", copy.display());
    assert_eq!(fs::read_to_string(copy)?, "-----BEGIN CERTIFICATE-----");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(copy)?.permissions().mode() & 0o777, 0o600);
    }

    let env = fixture.env().await?;
    assert_eq!(
        env_value(&env, "AZURE_CLIENT_CERTIFICATE_PATH").map(Path::new),
        Some(copy.as_path())
    );
    let mut files: Vec<&str> = env
        .get("values")
        .and_then(Value::as_array)
        .ok_or("no values")?
        .iter()
        .filter(|value| value["file"] == true)
        .filter_map(|value| value["name"].as_str())
        .collect();
    files.sort_unstable();
    assert_eq!(files, ["AZURE_CLIENT_CERTIFICATE_PATH", "AZURE_CONFIG_DIR"]);
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(DEV));
    assert_eq!(env_value(&env, "ARM_USE_CLI"), Some("true"));
    for name in ["ARM_TENANT_ID", "ARM_CLIENT_SECRET", "AZURE_CLIENT_SECRET"] {
        assert_eq!(env_value(&env, name), None, "{name}");
    }
    Ok(())
}

/// A key pasted into the wrong field: the error says what the field takes,
/// and no line shows the key.
#[tokio::test]
async fn a_field_that_holds_the_wrong_thing_is_never_shown() -> TestResult {
    const SENTINEL: &str = "Sentinel7c1f";
    // Built at run time: GitGuardian flags a key-shaped literal.
    let armor = |end: &str| format!("-----{end} PRIVATE KEY-----");
    let pem = format!("{}\nMII{SENTINEL}\n{}", armor("BEGIN"), armor("END"));
    let root = if cfg!(windows) { r"C:\" } else { "/" };
    let mut fixture = Fixture::new(World::service_principal()?, &[]).await?;
    for (field, value, expected) in [
        (
            "tenantId",
            pem.clone(),
            "fields.tenantId must be a tenant ID",
        ),
        (
            "clientId",
            pem.clone(),
            "fields.clientId must be the app's client ID",
        ),
        (
            "clientCertificatePath",
            pem.clone(),
            "fields.clientCertificatePath must be an absolute path",
        ),
        (
            "clientCertificatePath",
            format!("{pem}.pfx"),
            "fields.clientCertificatePath: The Azure CLI takes a PEM certificate",
        ),
        (
            "clientCertificatePath",
            format!("{root}MII{SENTINEL}"),
            "The certificate could not be copied",
        ),
    ] {
        let mut typed = fields(&[("clientId", CLIENT), ("tenantId", CONTOSO)]);
        let typed_fields = typed.as_object_mut().ok_or("not an object")?;
        if field != "clientCertificatePath" {
            typed_fields.insert("clientSecret".to_owned(), json!(SECRET));
        }
        typed_fields.insert(field.to_owned(), json!(value));
        let response = fixture
            .app
            .call(
                "signIn",
                sign_in_params("service_principal", &typed, &json!({})),
            )
            .await?;
        assert_eq!(error_kind(&response), Some("invalidParams"), "{response}");
        let message = error_message(&response).unwrap_or_default();
        assert!(message.contains(expected), "{expected:?} in {message}");
    }
    let written = fixture.app.close().await?;
    assert!(
        !written.iter().any(|line| line.contains(SENTINEL)),
        "{written:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_federated_token_signs_in_through_az_and_reaches_no_line() -> TestResult {
    let mut fixture = Fixture::new(World::service_principal()?, &[]).await?;
    let typed = fields(&[
        ("clientId", CLIENT),
        ("tenantId", CONTOSO),
        ("federatedToken", FEDERATED_TOKEN),
    ]);
    fixture
        .app
        .result(
            "signIn",
            sign_in_params("service_principal", &typed, &json!({})),
        )
        .await?;
    fixture
        .app
        .result(
            "select",
            json!({"targets": {"tenant": CONTOSO, "subscription": PROD}}),
        )
        .await?;
    let logins = fixture.logins();
    let (_, _, _, credential) = logins.last().ok_or("no login")?;
    assert_eq!(
        credential,
        &Credential::FederatedToken(FederatedToken::Given(Secret::new(
            FEDERATED_TOKEN.to_owned()
        )))
    );

    let env = fixture.env().await?;
    for (name, value) in [
        ("ARM_USE_CLI", Some("true")),
        ("AZURE_CLIENT_ID", Some(CLIENT)),
        ("AZURE_AUTH_TYPE", Some("service_principal")),
        ("ARM_TENANT_ID", None),
        ("ARM_CLIENT_SECRET", None),
        ("AZURE_CLIENT_SECRET", None),
    ] {
        assert_eq!(env_value(&env, name), value, "{name}");
    }
    let written = fixture.app.close().await?;
    assert!(
        !written.iter().any(|line| line.contains(FEDERATED_TOKEN)),
        "{written:?}"
    );
    Ok(())
}

#[tokio::test]
async fn detect_reads_a_service_principal_from_the_prefixed_environment() -> TestResult {
    let vars = [
        ("ARM_CLIENT_ID", "44444444-4444-4444-8444-444444444444"),
        ("ARM_TENANT_ID", CONTOSO),
        ("ARM_CLIENT_SECRET", "unprefixed-secret"),
        ("CI_AZURE_CLIENT_ID", CLIENT),
        ("CI_AZURE_TENANT_ID", CONTOSO),
        ("CI_AZURE_CLIENT_SECRET", SECRET),
        ("CI_AZURE_SUBSCRIPTION_ID", "Dev"),
    ];
    let mut fixture = Fixture::new(World::service_principal()?, &vars).await?;
    let env_source = json!([{"kind": "env", "prefix": "CI_"}]);
    let detected = fixture
        .app
        .result("detect", detect_params(&env_source, &json!({}), &json!([])))
        .await?;
    assert_valid("detectResult", &detected)?;
    assert_eq!(at(&detected, "/found"), true);
    assert_eq!(at(&detected, "/source"), "env");
    assert_eq!(at(&detected, "/identity/method"), "service_principal");
    assert_eq!(at(&detected, "/identity/targets/subscription/id"), DEV);
    assert!(!detected.to_string().contains(SECRET));
    let logins = fixture.logins();
    assert_eq!(logins.first().map(|login| login.1.as_str()), Some(CLIENT));
    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "ARM_CLIENT_SECRET"), Some(SECRET));

    // A block that pins another tenant never signs it in.
    let pinned = detect_params(&env_source, &json!({"tenant": FABRIKAM}), &json!([]));
    let response = fixture.app.call("detect", pinned).await?;
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    assert_eq!(fixture.logins().len(), 1);

    let bad = detect_params(
        &json!([{"kind": "env", "prefix": "ci"}]),
        &json!({}),
        &json!([]),
    );
    let response = fixture.app.call("detect", bad).await?;
    assert_eq!(error_kind(&response), Some("invalidParams"), "{response}");
    Ok(())
}

/// A source the pins rule out gives way to the next. With none left, the
/// block learns why.
#[tokio::test]
async fn a_principal_the_pins_rule_out_gives_way_to_the_next_source() -> TestResult {
    let vars = [
        ("ARM_CLIENT_ID", CLIENT),
        ("ARM_TENANT_ID", FABRIKAM),
        ("ARM_CLIENT_SECRET", SECRET),
        ("CI_AZURE_CLIENT_ID", CLIENT),
        ("CI_AZURE_TENANT_ID", CONTOSO),
        ("CI_AZURE_CLIENT_SECRET", SECRET),
        ("CI_AZURE_SUBSCRIPTION_ID", "Dev"),
    ];
    let mut fixture = Fixture::new(World::service_principal()?, &vars).await?;
    let pins = json!({"tenant": CONTOSO});
    let both = json!([{"kind": "env"}, {"kind": "env", "prefix": "CI_"}]);
    let detected = fixture
        .app
        .result("detect", detect_params(&both, &pins, &json!([])))
        .await?;
    assert_eq!(at(&detected, "/identity/targets/subscription/id"), DEV);

    let first = json!([{"kind": "env"}]);
    let response = fixture
        .app
        .call("detect", detect_params(&first, &pins, &json!([])))
        .await?;
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    assert_eq!(
        error_message(&response),
        Some(format!("ARM_*: The block pins tenant {CONTOSO}, not {FABRIKAM}.").as_str())
    );

    let outputs = json!([{"kind": "values", "from": "earlier", "values": {
        "AZURE_CLIENT_ID": CLIENT,
        "AZURE_TENANT_ID": FABRIKAM,
        "AZURE_CLIENT_SECRET": SECRET,
    }}]);
    let response = fixture
        .app
        .call("detect", detect_params(&outputs, &pins, &json!([])))
        .await?;
    assert_eq!(error_kind(&response), Some("pinMismatch"), "{response}");
    let tenants: Vec<String> = fixture.logins().into_iter().map(|login| login.2).collect();
    assert_eq!(tenants, [CONTOSO]);
    Ok(())
}

#[tokio::test]
async fn detect_signs_in_with_an_oidc_token_file_from_the_environment() -> TestResult {
    let file = if cfg!(windows) {
        r"C:\oidc\token"
    } else {
        "/oidc/token"
    };
    let vars = [
        ("ARM_CLIENT_ID", CLIENT),
        ("ARM_TENANT_ID", CONTOSO),
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN_FILE_PATH", file),
        ("ARM_SUBSCRIPTION_ID", PROD),
    ];
    let mut fixture = Fixture::new(World::service_principal()?, &vars).await?;
    let detected = fixture
        .app
        .result(
            "detect",
            detect_params(&json!([{"kind": "env"}]), &json!({}), &json!([])),
        )
        .await?;
    assert_valid("detectResult", &detected)?;
    assert_eq!(at(&detected, "/source"), "env");
    assert_eq!(at(&detected, "/identity/method"), "service_principal");
    let logins = fixture.logins();
    let (_, client_id, _, credential) = logins.first().ok_or("no login")?;
    assert_eq!(client_id, CLIENT);
    assert_eq!(
        credential,
        &Credential::FederatedToken(FederatedToken::File(file.into()))
    );
    let env = fixture.env().await?;
    assert_eq!(env_value(&env, "ARM_USE_CLI"), Some("true"));
    Ok(())
}

/// env answers a federated sign-in's token expiry. Within the refresh
/// window, or when az doesn't say when, a token from a file or a request
/// signs in again and env answers the new expiry. A token given as is can't
/// be renewed, and az renews a secret's sign-in itself.
#[tokio::test]
async fn env_renews_a_federated_token_file_or_request_within_the_refresh_window() -> TestResult {
    let window = refresh_window()?;
    let after = |left: Duration| now().saturating_add(left);
    let file = [
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN_FILE_PATH", OIDC_FILE),
    ];
    let request = [
        ("ARM_USE_OIDC", "true"),
        (
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://ids.example/idtoken",
        ),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "test-request-bearer"),
    ];
    let token = [
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN", FEDERATED_TOKEN),
    ];
    let secret = [("ARM_CLIENT_SECRET", SECRET)];
    for (credential, left, logins, expires_at) in [
        (
            &file[..],
            Some(window + Duration::SECOND),
            1,
            Some(after(window + Duration::SECOND)),
        ),
        (&file[..], Some(window), 2, Some(after(Duration::HOUR))),
        (&file[..], None, 2, Some(after(Duration::HOUR))),
        (&request[..], Some(window), 2, Some(after(Duration::HOUR))),
        (&token[..], Some(window), 1, Some(after(window))),
        (&secret[..], Some(window), 1, None),
    ] {
        let mut world = World::service_principal()?;
        world.expires_at = left.map(after);
        let (fixture, detected) = &mut detected_from_env(world, credential).await?;
        let federated = credential
            .iter()
            .all(|(name, _)| *name != "ARM_CLIENT_SECRET");
        let shown = at(detected, "/identity/expiresAt")
            .as_str()
            .map(|at| OffsetDateTime::parse(at, &Rfc3339))
            .transpose()?;
        assert_eq!(
            shown,
            left.map(after).filter(|_| federated),
            "{credential:?}"
        );
        fixture.az.world().expires_at = Some(after(Duration::HOUR));
        let env = fixture.env().await?;
        let answered = at(&env, "/expiresAt")
            .as_str()
            .map(|at| OffsetDateTime::parse(at, &Rfc3339))
            .transpose()?;
        assert_eq!(answered, expires_at, "{credential:?}");
        assert_eq!(fixture.logins().len(), logins, "{credential:?}");
    }
    Ok(())
}

/// A federated token given as is has nothing to renew it from: once its
/// sign-in has expired, env answers expired, naming the time in RFC 3339. A
/// second before, env still answers.
#[tokio::test]
async fn env_answers_expired_once_a_given_federated_token_lapses() -> TestResult {
    for (expires_at, refused) in [
        (now() + Duration::seconds(1), None),
        (now(), Some("expired")),
        (now() - Duration::seconds(1), Some("expired")),
    ] {
        let mut world = World::service_principal()?;
        world.expires_at = Some(expires_at);
        let mut fixture = Fixture::new(world, &[]).await?;
        let typed = fields(&[
            ("clientId", CLIENT),
            ("tenantId", CONTOSO),
            ("federatedToken", FEDERATED_TOKEN),
        ]);
        fixture
            .app
            .result(
                "signIn",
                sign_in_params("service_principal", &typed, &json!({})),
            )
            .await?;
        fixture
            .app
            .result(
                "select",
                json!({"targets": {"tenant": CONTOSO, "subscription": PROD}}),
            )
            .await?;
        let env = fixture.app.call("env", json!({})).await?;
        assert_eq!(error_kind(&env), refused, "{env}");
        let time = expires_at.format(&Rfc3339)?;
        if refused.is_some() {
            let message = error_message(&env).unwrap_or_default();
            assert!(
                message.contains(&format!("expired at {time}.")),
                "{message}"
            );
        } else {
            assert_eq!(at(&env, "/result/expiresAt"), json!(time), "{env}");
        }
        assert_eq!(fixture.logins().len(), 1);
    }
    Ok(())
}

/// A renewal az refuses is env's answer.
#[tokio::test]
async fn a_refused_renewal_is_envs_answer() -> TestResult {
    let mut world = World::service_principal()?;
    world.expires_at = Some(now());
    let file = [
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN_FILE_PATH", OIDC_FILE),
    ];
    let fixture = &mut detected_from_env(world, &file).await?.0;
    fixture.az.world().login_error = Some(PluginError::new(ErrorKind::AccessDenied, "refused"));
    let env = fixture.app.call("env", json!({})).await?;
    assert_eq!(error_kind(&env), Some("accessDenied"), "{env}");
    Ok(())
}

/// choices renews a federated sign-in as env does, and refuses one given as
/// is once it lapses.
#[tokio::test]
async fn choices_renews_a_federated_sign_in_or_answers_expired() -> TestResult {
    let file = [
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN_FILE_PATH", OIDC_FILE),
    ];
    let token = [
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN", FEDERATED_TOKEN),
    ];
    for (credential, logins, refused) in [(&file[..], 2, None), (&token[..], 1, Some("expired"))] {
        let mut world = World::service_principal()?;
        world.expires_at = Some(now());
        let fixture = &mut detected_from_env(world, credential).await?.0;
        fixture.az.world().expires_at = Some(now().saturating_add(Duration::HOUR));
        let choices = fixture
            .app
            .call("choices", json!({"list": "location"}))
            .await?;
        assert_eq!(error_kind(&choices), refused, "{choices}");
        assert_eq!(fixture.logins().len(), logins, "{credential:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_call_that_renews_leaves_azs_default_on_the_chosen_subscription() -> TestResult {
    for (method, params) in [("env", json!({})), ("choices", json!({"list": "location"}))] {
        let mut fixture = renewal_due(World::service_principal()?).await?;
        fixture.app.result(method, params).await?;
        assert_eq!(fixture.logins().len(), 2, "{method}");
        assert_eq!(
            fixture.az.world().default.as_deref(),
            Some(PROD),
            "{method}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_env_that_renews_a_tenant_level_choice_leaves_azs_default_on_its_tenant() -> TestResult {
    let mut world = World::service_principal()?;
    world.accounts.subscriptions.clear();
    world
        .accounts
        .defaults
        .insert(tenant_id(CONTOSO)?, subscription_id(CONTOSO)?);
    let mut fixture = renewal_due(world).await?;
    let env = fixture.env().await?;
    assert_eq!(fixture.logins().len(), 2);
    assert_eq!(env_value(&env, "AZURE_TENANT_ID"), Some(CONTOSO));
    assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), None);
    assert_eq!(fixture.az.world().default.as_deref(), Some(CONTOSO));
    Ok(())
}

enum EarlyEnd {
    DefaultNotSet,
    NoToken,
    CutOff,
}

#[tokio::test(start_paused = true)]
async fn after_a_renewal_that_ends_early_the_next_env_renews_and_sets_azs_default() -> TestResult {
    let locations = json!({"list": "location"});
    for (method, params, end, kind) in [
        ("env", json!({}), EarlyEnd::DefaultNotSet, "internal"),
        ("choices", locations, EarlyEnd::DefaultNotSet, "internal"),
        ("env", json!({}), EarlyEnd::NoToken, "accessDenied"),
        ("env", json!({}), EarlyEnd::CutOff, "timedOut"),
    ] {
        let mut fixture = renewal_due(World::service_principal()?).await?;
        let (_unsent, sent) = oneshot::channel();
        match end {
            EarlyEnd::DefaultNotSet => {
                let failed = PluginError::new(ErrorKind::Internal, "az account set failed");
                fixture.az.world().set_error = Some(failed);
            }
            EarlyEnd::NoToken => {
                let home = tenant_id(CONTOSO)?;
                fixture.az.world().refusals.insert(home, Refusal::NoAccess);
            }
            EarlyEnd::CutOff => {
                fixture.az.world().after_move = Some(AfterMove::Waits(sent));
            }
        }
        fixture.app.request(method, params).await?;
        // The app's limit on env, so one that hangs has been cut off.
        sleep(std::time::Duration::from_secs(120)).await;
        let ended = fixture.app.receive().await?;
        assert_eq!(error_kind(&ended), Some(kind), "{ended}");

        // As if az was cut off before it moved the default.
        fixture.az.world().default = Some(DEV.to_owned());

        fixture.az.world().set_error = None;
        fixture.az.world().refusals.clear();
        let env = fixture.env().await?;
        assert_eq!(fixture.logins().len(), 3, "{method}: {ended}");
        assert_eq!(env_value(&env, "AZURE_SUBSCRIPTION_ID"), Some(PROD));
        assert_eq!(
            fixture.az.world().default.as_deref(),
            Some(PROD),
            "{method}: {ended}"
        );
    }
    Ok(())
}

/// A sign-in whose renewal is due, and finds Dev alone.
async fn renewal_due(mut world: World) -> Result<Fixture, Box<dyn Error>> {
    world.expires_at = Some(now());
    let file = [
        ("ARM_USE_OIDC", "true"),
        ("ARM_OIDC_TOKEN_FILE_PATH", OIDC_FILE),
    ];
    let (fixture, _) = detected_from_env(world, &file).await?;
    let mut world = fixture.az.world();
    world.login_finds = Some(DEV.to_owned());
    world.expires_at = Some(now().saturating_add(Duration::HOUR));
    drop(world);
    Ok(fixture)
}

/// A service principal in Contoso with `credential`, detected from the
/// environment and pinned to Prod if `world` has a subscription.
async fn detected_from_env(
    world: World,
    credential: &[(&str, &str)],
) -> Result<(Fixture, Value), Box<dyn Error>> {
    let mut vars = vec![("ARM_CLIENT_ID", CLIENT), ("ARM_TENANT_ID", CONTOSO)];
    if !world.accounts.subscriptions.is_empty() {
        vars.push(("ARM_SUBSCRIPTION_ID", PROD));
    }
    vars.extend_from_slice(credential);
    let mut fixture = Fixture::new(world, &vars).await?;
    let detected = fixture
        .app
        .result(
            "detect",
            detect_params(&json!([{"kind": "env"}]), &json!({}), &json!([])),
        )
        .await?;
    assert_eq!(at(&detected, "/source"), "env", "{detected}");
    Ok((fixture, detected))
}

/// A source that fails, or that lacks a required role, is passed over for
/// the next. With none found, a missing role is the answer over a refusal.
#[tokio::test]
async fn detect_passes_over_a_failed_source_and_a_missing_role() -> TestResult {
    let mut world = World::two_tenants()?;
    world.grant(&format!("/subscriptions/{DEV}"), "Owner");
    world.login_error = Some(PluginError::new(ErrorKind::AccessDenied, "refused"));
    let mut fixture = Fixture::new(world, &[]).await?;
    let earlier = tempfile::tempdir()?;
    fs::write(earlier.path().join("azureProfile.json"), "{}")?;
    let config = earlier.path().to_str().ok_or("not UTF-8")?;
    let copy = |from: &str, subscription: &str| {
        json!({"kind": "values", "from": from, "values": {
            "AZURE_CONFIG_DIR": config,
            "AZURE_TENANT_ID": CONTOSO,
            "AZURE_SUBSCRIPTION_ID": subscription,
            "AZURE_AUTH_TYPE": "device_code",
        }})
    };
    let refused = json!({"kind": "values", "from": "refused", "values": {
        "AZURE_CLIENT_ID": CLIENT,
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_CLIENT_SECRET": SECRET,
    }});
    let owner = json!([{"kind": "roles", "roles": [{"role": "owner"}]}]);

    let sources = json!([refused, copy("prod", PROD), copy("dev", DEV)]);
    let found = fixture
        .app
        .result("detect", detect_params(&sources, &json!({}), &owner))
        .await?;
    assert_eq!(at(&found, "/source"), "dev", "{found}");

    let sources = json!([refused, copy("prod", PROD)]);
    let response = fixture
        .app
        .call("detect", detect_params(&sources, &json!({}), &owner))
        .await?;
    assert_eq!(
        error_kind(&response),
        Some("requirementNotMet"),
        "{response}"
    );

    let response = fixture
        .app
        .call(
            "detect",
            detect_params(&json!([refused]), &json!({}), &owner),
        )
        .await?;
    assert_eq!(
        at(&response, "/error/message"),
        "AZURE_*: refused",
        "{response}"
    );
    Ok(())
}

/// A source can hold an `ARM_` and an `AZURE_` service principal. Each is
/// tried in turn, past one that lacks a required role. With none found, the
/// first that lacked one is the answer.
#[tokio::test]
async fn each_service_principal_a_source_holds_is_tried_in_turn() -> TestResult {
    let mut world = World::service_principal()?;
    world.grant(&format!("/subscriptions/{DEV}"), "Owner");
    let vars = [
        ("CI_ARM_CLIENT_ID", CLIENT),
        ("CI_ARM_TENANT_ID", CONTOSO),
        ("CI_ARM_CLIENT_SECRET", SECRET),
        ("CI_ARM_SUBSCRIPTION_ID", PROD),
        ("CI_AZURE_CLIENT_ID", CLIENT),
        ("CI_AZURE_TENANT_ID", CONTOSO),
        ("CI_AZURE_CLIENT_SECRET", SECRET),
        ("CI_AZURE_SUBSCRIPTION_ID", DEV),
    ];
    let mut fixture = Fixture::new(world, &vars).await?;
    let role = |role: &str| json!([{"kind": "roles", "roles": [{"role": role}]}]);
    let env = json!([{"kind": "env", "prefix": "CI_"}]);
    let outputs: serde_json::Map<String, Value> = vars
        .iter()
        .map(|(name, value)| (name.trim_start_matches("CI_").to_owned(), json!(value)))
        .collect();
    let values = json!([{"kind": "values", "from": "earlier", "values": outputs}]);

    for sources in [&env, &values] {
        let found = fixture
            .app
            .result("detect", detect_params(sources, &json!({}), &role("owner")))
            .await?;
        assert_eq!(
            at(&found, "/identity/targets/subscription/id"),
            DEV,
            "{sources}"
        );
    }

    let response = fixture
        .app
        .call(
            "detect",
            detect_params(&env, &json!({}), &role("contributor")),
        )
        .await?;
    assert_eq!(
        at(&response, "/error/data/unmet/0/roles/0/scope"),
        format!("/subscriptions/{PROD}"),
        "{response}"
    );
    assert!(
        at(&response, "/error/message")
            .as_str()
            .is_some_and(|message| message.starts_with("CI_ARM_*: ")),
        "{response}"
    );
    Ok(())
}

#[tokio::test]
async fn detect_reuses_an_earlier_blocks_sign_in_and_its_choice() -> TestResult {
    let mut fixture = Fixture::new(World::service_principal()?, &[]).await?;
    let earlier = tempfile::tempdir()?;
    fs::write(earlier.path().join("azureProfile.json"), "{}")?;
    fs::write(
        earlier.path().join("msal_token_cache.json"),
        "earlier tokens",
    )?;
    let values = json!([{"kind": "values", "from": "earlier", "values": {
        "AZURE_CONFIG_DIR": earlier.path().to_str().ok_or("not UTF-8")?,
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_SUBSCRIPTION_ID": DEV,
        "AZURE_AUTH_TYPE": "device_code",
    }}]);
    let detected = fixture
        .app
        .result("detect", detect_params(&values, &json!({}), &json!([])))
        .await?;
    assert_eq!(at(&detected, "/source"), "earlier", "{detected}");
    assert_eq!(at(&detected, "/identity/method"), "device_code");
    assert_eq!(at(&detected, "/identity/targets/subscription/id"), DEV);
    let env = fixture.env().await?;
    let config = PathBuf::from(env_value(&env, "AZURE_CONFIG_DIR").ok_or("no config dir")?);
    assert!(
        config.starts_with(fixture.state.path()),
        "a copy, not the earlier block's"
    );
    assert_eq!(
        fs::read_to_string(config.join("msal_token_cache.json"))?,
        "earlier tokens"
    );
    assert_eq!(fixture.logins(), Vec::new());
    assert!(
        !fixture.refreshed(),
        "an earlier block's list is as it signed in"
    );

    // Outputs that hold a service principal sign it in afresh.
    let values = json!([{"kind": "values", "from": "earlier", "values": {
        "AZURE_CONFIG_DIR": earlier.path().to_str().ok_or("not UTF-8")?,
        "ARM_CLIENT_ID": CLIENT,
        "ARM_TENANT_ID": CONTOSO,
        "ARM_CLIENT_SECRET": SECRET,
    }}]);
    let detected = fixture
        .app
        .result("detect", detect_params(&values, &json!({}), &json!([])))
        .await?;
    assert_eq!(
        at(&detected, "/identity/method"),
        "service_principal",
        "{detected}"
    );
    assert_eq!(fixture.logins().len(), 1);
    assert_eq!(
        sign_in_dirs(fixture.state.path())?.len(),
        1,
        "the first copy is gone"
    );
    Ok(())
}

/// The block's own pin wins over the earlier block's subscription, and an
/// extension directory the outputs name that isn't there is not used.
#[tokio::test]
async fn an_earlier_sign_in_keeps_the_blocks_pin_and_skips_a_missing_extension_dir() -> TestResult {
    let mut fixture = Fixture::new(World::service_principal()?, &[]).await?;
    let earlier = tempfile::tempdir()?;
    fs::write(earlier.path().join("azureProfile.json"), "{}")?;
    let values = json!([{"kind": "values", "from": "earlier", "values": {
        "AZURE_CONFIG_DIR": earlier.path().to_str().ok_or("not UTF-8")?,
        "AZURE_EXTENSION_DIR": earlier.path().join("gone").to_str().ok_or("not UTF-8")?,
        "AZURE_TENANT_ID": CONTOSO,
        "AZURE_SUBSCRIPTION_ID": DEV,
    }}]);
    let pins = json!({"subscription": PROD});
    let detected = fixture
        .app
        .result("detect", detect_params(&values, &pins, &json!([])))
        .await?;
    assert_eq!(
        at(&detected, "/identity/targets/subscription/id"),
        PROD,
        "{detected}"
    );
    let env = fixture.env().await?;
    let config = PathBuf::from(env_value(&env, "AZURE_CONFIG_DIR").ok_or("no config dir")?);
    assert_eq!(
        env_value(&env, "AZURE_EXTENSION_DIR").map(PathBuf::from),
        Some(config.join("cliextensions"))
    );
    Ok(())
}

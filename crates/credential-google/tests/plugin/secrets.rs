use std::collections::HashMap;
use std::path::Path;

use runbooks_credential_google::{GooglePlugin, Host, OAuthError, TokenRequest};
use runbooks_plugin_transport::{OwnerOnly, shown_path};
use serde_json::{Value, json};

use crate::support::{
    App, BARE_TOKEN, OAUTH_CLIENT_ID, TestResult, USER_ADC, USER_CLIENT_SECRET, USER_REFRESH_TOKEN,
    WAIT, at, detect, gcloud_root, google, now, query, redirect, rsa_key, sa_key, sign_in,
    start_oauth,
};

const CODE: &str = "SENTINEL-CODE";
/// Typed where key material goes: in a field's name, a type, a document.
const TYPED_KEY: &str = "SENTINEL-PRIVATE-KEY";

/// Sends malformed material, typed and detected, around service account
/// `key`.
async fn refuse_malformed_material(app: &mut App, key: &str) -> TestResult {
    let half_key = key.get(..key.len() / 2).ok_or("the key is ASCII")?;
    app.error(
        "signIn",
        sign_in("service_account", &json!({"key": half_key})),
        "invalidParams",
    )
    .await?;
    let typo = json!({"key": key, format!("x{TYPED_KEY}"): "1"});
    app.error("signIn", sign_in("service_account", &typo), "invalidParams")
        .await?;
    let unsupported = json!({"key": format!("{{\"type\":\"{TYPED_KEY}\"}}")});
    app.error(
        "signIn",
        sign_in("service_account", &unsupported),
        "invalidParams",
    )
    .await?;
    let values = json!([{"kind": "values", "from": "creds", "values": {"GOOGLE_CREDENTIALS": format!("{{{TYPED_KEY}")}}]);
    app.error("detect", detect(&values), "invalidParams")
        .await?;
    let typed = json!({"configuration": TYPED_KEY});
    app.error("signIn", sign_in("gcloud", &typed), "invalidParams")
        .await?;
    let typed = json!({"configuration": "dev", TYPED_KEY: "1"});
    app.error("signIn", sign_in("gcloud", &typed), "invalidParams")
        .await?;
    let half_client = json!({"clientSecret": USER_CLIENT_SECRET});
    app.error("signIn", sign_in("oauth", &half_client), "invalidParams")
        .await?;
    for source in [
        json!({"kind": "named", "name": TYPED_KEY}),
        json!({"kind": "env", "prefix": TYPED_KEY}),
    ] {
        app.error("detect", detect(&json!([source])), "invalidParams")
            .await?;
    }
    Ok(())
}

/// Every call, on its success and failure paths, with secrets in sign-in
/// fields, detection sources and gcloud's files. Only `env`'s result may
/// carry a secret.
#[tokio::test]
async fn no_line_but_envs_result_carries_a_secret() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.code(CODE, Ok(Some(USER_REFRESH_TOKEN)));
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let env = [
        ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
        ("CI_GOOGLE_CREDENTIALS", USER_ADC),
        ("CLOUDSDK_CONFIG", root.as_str()),
    ];
    let mut app = App::start(&env, &google)?;
    app.configure(&dir.path().join("state")).await?;
    let private_key = rsa_key()?;
    let key = sa_key(&private_key);
    refuse_malformed_material(&mut app, &key).await?;

    // The happy paths, ending in env.
    let fields = json!({"clientId": OAUTH_CLIENT_ID, "clientSecret": USER_CLIENT_SECRET});
    let (id, url) = start_oauth(&mut app, sign_in("oauth", &fields)).await?;
    let state = query(&url, "state").ok_or("no state")?;
    let page = redirect(&url, &format!("state={state}&code={CODE}")).await?;
    let response = app.response("signIn", id, WAIT).await?;
    assert!(response.get("result").is_some(), "{response}");
    let requests = google.token_requests();
    let Some(code_verifier) = requests.iter().find_map(|request| {
        if let TokenRequest::AuthorizationCode { code_verifier, .. } = request {
            Some(code_verifier)
        } else {
            None
        }
    }) else {
        return Err(format!("{requests:?}").into());
    };
    let mut secrets = vec![
        TYPED_KEY,
        USER_REFRESH_TOKEN,
        USER_CLIENT_SECRET,
        BARE_TOKEN,
        CODE,
        code_verifier.expose(),
    ];
    secrets.extend(
        private_key
            .lines()
            .filter(|line| !line.starts_with("-----")),
    );
    for secret in &secrets {
        assert!(
            !page.contains(secret),
            "the browser was shown {secret}: {page}"
        );
    }
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    let gcloud = json!([{"kind": "named", "name": "adc"}, {"kind": "named", "name": "gcloud"}]);
    app.ok("detect", "detectResult", detect(&gcloud)).await?;
    app.ok("signIn", "signInResult", sign_in("gcloud", &json!({})))
        .await?;
    app.ok(
        "signIn",
        "signInResult",
        sign_in("service_account", &json!({"key": key})),
    )
    .await?;
    app.ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    app.ok(
        "select",
        "selectResult",
        json!({"targets": {"project": "sandbox-1234"}}),
    )
    .await?;
    app.ok("env", "envResult", json!({})).await?;
    app.ok("signOut", "signOutResult", json!({})).await?;

    // Material Google refuses.
    google.grant(USER_REFRESH_TOKEN, Err(OAuthError::InvalidClient));
    app.error(
        "detect",
        detect(&json!([{"kind": "env", "prefix": "CI_"}])),
        "accessDenied",
    )
    .await?;
    app.error("signIn", sign_in("gcloud", &json!({})), "accessDenied")
        .await?;

    let transcript = app.close().await?;
    assert!(transcript.len() >= 17, "{}", transcript.len());
    for (method, line) in &transcript {
        if method == "env" {
            continue;
        }
        for secret in &secrets {
            assert!(!line.contains(secret), "{method} wrote {secret}: {line}");
        }
    }
    Ok(())
}

/// Typed where a file's or directory's path goes.
const PASTED_KEY: &str = "SENTINEL-PASTED-KEY";

/// Key material holding [`PASTED_KEY`]: a JSON document and a PEM block.
fn pasted_keys() -> [String; 2] {
    let label = ["PRIVATE", "KEY"].join(" ");
    [
        format!(r#"{{"type":"service_account","private_key":"{PASTED_KEY}"}}"#),
        format!("-----BEGIN {label}-----\n{PASTED_KEY}\n-----END {label}-----\n"),
    ]
}

/// A call that gives a key where the field or variable it names takes a
/// path: the variables it sets, the method and its params.
type PathCase = (
    &'static str,
    Vec<(&'static str, String)>,
    &'static str,
    Value,
);

/// Each call that gives `key` where a field or variable takes a path.
fn path_cases(key: &str) -> Vec<PathCase> {
    let set = |names: &[&'static str]| -> Vec<(&'static str, String)> {
        names.iter().map(|name| (*name, key.to_owned())).collect()
    };
    let homes = set(&["HOME", "APPDATA", "USERPROFILE"]);
    let home = if cfg!(windows) { "APPDATA" } else { "HOME" };
    let named = |name: &str| detect(&json!([{"kind": "named", "name": name}]));
    let values = json!([{"kind": "values", "from": "creds", "values": {"GOOGLE_APPLICATION_CREDENTIALS": key}}]);
    vec![
        (
            "keyFile",
            vec![],
            "signIn",
            sign_in("service_account", &json!({"keyFile": key})),
        ),
        (
            "keyFile",
            homes.clone(),
            "signIn",
            sign_in("service_account", &json!({"keyFile": "~/key.json"})),
        ),
        (
            "clientFile",
            vec![],
            "signIn",
            sign_in("oauth", &json!({"clientFile": key})),
        ),
        (
            "GOOGLE_OAUTH_CLIENT_CREDENTIALS",
            set(&["GOOGLE_OAUTH_CLIENT_CREDENTIALS"]),
            "signIn",
            sign_in("oauth", &json!({})),
        ),
        (
            "GOOGLE_APPLICATION_CREDENTIALS",
            set(&["GOOGLE_APPLICATION_CREDENTIALS"]),
            "detect",
            detect(&json!([{"kind": "env"}])),
        ),
        (
            "CI_GOOGLE_APPLICATION_CREDENTIALS",
            set(&["CI_GOOGLE_APPLICATION_CREDENTIALS"]),
            "detect",
            detect(&json!([{"kind": "env", "prefix": "CI_"}])),
        ),
        (
            "GOOGLE_APPLICATION_CREDENTIALS",
            vec![],
            "detect",
            detect(&values),
        ),
        (
            "CLOUDSDK_CONFIG",
            set(&["CLOUDSDK_CONFIG"]),
            "signIn",
            sign_in("gcloud", &json!({})),
        ),
        (
            "CLOUDSDK_CONFIG",
            set(&["CLOUDSDK_CONFIG"]),
            "detect",
            named("adc"),
        ),
        (
            "CLOUDSDK_CONFIG",
            set(&["CLOUDSDK_CONFIG"]),
            "detect",
            named("gcloud"),
        ),
        (home, homes.clone(), "signIn", sign_in("gcloud", &json!({}))),
        (home, homes, "detect", named("adc")),
    ]
}

/// `method`'s whole response to `params`, from a plugin configured under
/// `dir` with the process environment `env`.
async fn answer(
    dir: &Path,
    env: &[(&str, String)],
    method: &str,
    params: Value,
) -> TestResult<Value> {
    let env: Vec<(&str, &str)> = env
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let mut app = App::start(&env, &google())?;
    app.configure(dir).await?;
    app.call(method, params).await
}

/// A key typed where a path belongs is refused by the field's or variable's
/// name, and no line shows it.
#[tokio::test]
async fn a_key_given_as_a_path_is_refused_by_name_unshown() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");
    let mut cases = Vec::new();
    for key in pasted_keys() {
        cases.extend(path_cases(&key));
    }
    let mut shown = Vec::new();
    for (name, env, method, params) in cases {
        let response = answer(&state, &env, method, params).await?;
        let message = at(&response, "/error/message");
        let refused = at(&response, "/error/data/kind") == "invalidParams"
            && message.as_str().is_some_and(|text| text.contains(name));
        if !refused || response.to_string().contains(PASTED_KEY) {
            shown.push(format!("{name} to {method}: {response}"));
        }
    }
    assert!(shown.is_empty(), "{shown:#?}");
    Ok(())
}

/// An absolute path the plugin was given is shown as `shown_path` shows it:
/// escaped, and cut to its start.
#[tokio::test]
async fn a_given_path_is_shown_escaped_and_cut() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");
    let path = dir.path().join(format!("\u{1b}[2J{}", "a".repeat(600_000)));
    let shown = shown_path(&path);
    let given = path.to_str().ok_or("the temporary directory isn't UTF-8")?;
    let set = |name: &'static str| vec![(name, given.to_owned())];
    let home = if cfg!(windows) { "APPDATA" } else { "HOME" };
    let adc = detect(&json!([{"kind": "named", "name": "adc"}]));
    let cases = [
        (
            vec![],
            "signIn",
            sign_in("service_account", &json!({"keyFile": given})),
        ),
        (
            vec![],
            "signIn",
            sign_in("oauth", &json!({"clientFile": given})),
        ),
        (
            set("GOOGLE_OAUTH_CLIENT_CREDENTIALS"),
            "signIn",
            sign_in("oauth", &json!({})),
        ),
        (
            set("GOOGLE_APPLICATION_CREDENTIALS"),
            "detect",
            detect(&json!([{"kind": "env"}])),
        ),
        (
            set("CLOUDSDK_CONFIG"),
            "signIn",
            sign_in("gcloud", &json!({})),
        ),
        (set("CLOUDSDK_CONFIG"), "detect", adc),
        (set(home), "signIn", sign_in("gcloud", &json!({}))),
    ];
    let mut unshown = Vec::new();
    for (env, method, params) in cases {
        let response = answer(&state, &env, method, params).await?;
        let as_shown = at(&response, "/error/message")
            .as_str()
            .is_some_and(|message| message.contains(&shown) && message.len() < 2 * shown.len());
        if !as_shown {
            unshown.push(response.to_string().chars().take(300).collect::<String>());
        }
    }
    assert!(unshown.is_empty(), "{unshown:#?}");
    Ok(())
}

/// The host's environment may hold a credential, so its Debug names the
/// variables and shows no value.
#[test]
fn the_hosts_debug_names_its_variables_but_shows_no_value() {
    let host = Host {
        env: HashMap::from([(
            "GOOGLE_OAUTH_ACCESS_TOKEN".to_owned(),
            BARE_TOKEN.to_owned(),
        )]),
        now,
        owner_only: OwnerOnly::Mode,
    };
    let shown = format!("{host:?}");
    assert!(shown.contains("GOOGLE_OAUTH_ACCESS_TOKEN"), "{shown}");
    assert!(!shown.contains(BARE_TOKEN), "Host's Debug shows the token");
}

/// On Windows the plugin finds icacls from `SystemRoot`, whatever case the
/// environment spells it in.
#[test]
fn windows_finds_icacls_from_system_root_in_any_case() {
    let env = HashMap::from([("SYSTEMROOT".to_owned(), "C:\\Windows".to_owned())]);
    assert!(matches!(
        Host::windows_owner_only(&env),
        OwnerOnly::Icacls { system_root: Some(root), .. } if root == Path::new("C:\\Windows")
    ));
}

/// The plugin holds the host's environment and, once signed in, the
/// session, so its Debug names it and shows nothing it holds.
#[test]
fn the_plugins_debug_names_it_and_shows_nothing_it_holds() {
    let host = Host {
        env: HashMap::from([(
            "GOOGLE_OAUTH_ACCESS_TOKEN".to_owned(),
            BARE_TOKEN.to_owned(),
        )]),
        now,
        owner_only: OwnerOnly::Mode,
    };
    let google = google();
    let plugin = GooglePlugin::new(host, Box::new(move |_network| Ok(google.clone())));
    assert_eq!(format!("{plugin:?}"), "GooglePlugin { .. }");
}

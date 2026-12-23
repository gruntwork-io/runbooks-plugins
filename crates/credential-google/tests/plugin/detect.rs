use runbooks_credential_google::{OAuthError, TokenRequest};
use serde_json::{Value, json};

use crate::support::{
    App, BARE_TOKEN, CLOUD_PLATFORM, Grant, NOW, SA_ACCESS_TOKEN, SA_EMAIL, TestResult,
    USER_ACCESS_TOKEN, USER_ADC, USER_CLIENT_SECRET, USER_EMAIL, USER_REFRESH_TOKEN, at, detect,
    env_value, gcloud_root, google, rsa_key, sa_key, takes_project,
};

#[tokio::test]
async fn an_access_token_in_the_environment_is_found_with_its_expiry() -> TestResult {
    let dir = tempfile::tempdir()?;
    let env = [
        ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
        ("GOOGLE_CLOUD_PROJECT", "sandbox-1234"),
        ("CLOUDSDK_COMPUTE_REGION", "europe-west1"),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(dir.path()).await?;

    let found = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    assert_eq!(at(&found, "/found"), true);
    assert_eq!(at(&found, "/source"), "env");
    let identity = at(&found, "/identity");
    assert_eq!(
        (at(&identity, "/principal"), at(&identity, "/kind")),
        (json!(USER_EMAIL), json!("user"))
    );
    assert_eq!(at(&identity, "/method"), "env");
    assert_eq!(at(&identity, "/targets/project/name"), "Sandbox");
    assert_eq!(
        at(&identity, "/expiresAt"),
        "2027-01-15T08:30:00Z",
        "{identity}"
    );

    let env = app.ok("env", "envResult", json!({})).await?;
    for name in ["GOOGLE_OAUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"] {
        let (value, sensitive, to) = env_value(&env, name).ok_or("no token")?;
        assert_eq!(
            (value, sensitive, to),
            (BARE_TOKEN, true, &json!(["env"])),
            "{name}"
        );
    }
    assert!(env_value(&env, "GOOGLE_APPLICATION_CREDENTIALS").is_none());
    assert!(env_value(&env, "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE").is_none());
    assert_eq!(
        env_value(&env, "CLOUDSDK_COMPUTE_REGION").map(|v| v.0),
        Some("europe-west1")
    );
    assert_eq!(
        env_value(&env, "GOOGLE_AUTH_TYPE").map(|v| v.0),
        Some("access_token")
    );
    assert_eq!(at(&env, "/expiresAt"), at(&identity, "/expiresAt"));
    Ok(())
}

/// A project named by a variable or a gcloud configuration is output by the
/// name Google gives it: empty, never its ID, when Google gives none or no
/// project is chosen.
#[tokio::test]
async fn env_outputs_the_name_google_gives_the_project() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let google = google();
    google.project("nameless-1", "", None);
    let token = ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN);
    let project = |id| ("GOOGLE_CLOUD_PROJECT", id);
    let env_source = json!([{"kind": "env"}]);
    let output = json!(["output"]);
    for (vars, sources, name) in [
        (vec![token, project("quota-5678")], &env_source, "Quota"),
        (
            vec![("CLOUDSDK_CONFIG", root.as_str())],
            &json!([{"kind": "named", "name": "gcloud"}]),
            "Sandbox",
        ),
        (vec![token, project("nameless-1")], &env_source, ""),
        (vec![token, project("unknown-0002")], &env_source, ""),
        (vec![token], &env_source, ""),
    ] {
        let mut app = App::start(&vars, &google)?;
        app.configure(&dir.path().join("state")).await?;
        app.ok("detect", "detectResult", detect(sources)).await?;
        let env = app.ok("env", "envResult", json!({})).await?;
        assert_eq!(
            env_value(&env, "GOOGLE_CLOUD_PROJECT_NAME"),
            Some((name, false, &output)),
            "{vars:?}"
        );
    }
    Ok(())
}

/// An access token can't be refreshed, so env refuses one whose expiry has
/// come rather than hand a run a dead token.
#[tokio::test]
async fn env_answers_expired_once_a_given_access_token_lapses() -> TestResult {
    for (expires_at, time, refused) in [
        (NOW - 1, "2027-01-15T07:59:59Z", true),
        (NOW, "2027-01-15T08:00:00Z", true),
        (NOW + 1, "2027-01-15T08:00:01Z", false),
        (NOW + 300, "2027-01-15T08:05:00Z", false),
    ] {
        let dir = tempfile::tempdir()?;
        let google = google();
        google.grant(
            "bare",
            Ok(Grant {
                access_token: BARE_TOKEN,
                email: Some(USER_EMAIL),
                scopes: &[CLOUD_PLATFORM],
                expires_at: Some(expires_at),
            }),
        );
        let env = [
            ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
            ("GOOGLE_CLOUD_PROJECT", "sandbox-1234"),
        ];
        let mut app = App::start(&env, &google)?;
        app.configure(dir.path()).await?;
        app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
            .await?;
        if refused {
            let error = app.error("env", json!({}), "expired").await?;
            assert_eq!(
                at(&error, "/message"),
                format!("This access token expired at {time}. Sign in again.")
            );
        } else {
            let answered = app.ok("env", "envResult", json!({})).await?;
            assert_eq!(at(&answered, "/expiresAt"), time);
        }
    }
    Ok(())
}

#[tokio::test]
async fn nothing_set_is_not_found_and_a_project_alone_is_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut app = App::start(&[("GOOGLE_CLOUD_PROJECT", "p")], &google())?;
    app.configure(dir.path()).await?;
    let result = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    assert_eq!(result, json!({"found": false}));
    app.error("env", json!({}), "notSignedIn").await?;
    Ok(())
}

#[tokio::test]
async fn a_file_in_the_environment_is_copied_into_the_state_dir() -> TestResult {
    let dir = tempfile::tempdir()?;
    let adc = dir.path().join("application_default_credentials.json");
    std::fs::write(&adc, USER_ADC)?;
    let adc_path = adc.to_str().ok_or("utf-8")?;
    let google = google();
    let mut app = App::start(&[("GOOGLE_APPLICATION_CREDENTIALS", adc_path)], &google)?;
    let state = dir.path().join("state");
    app.configure(&state).await?;

    let found = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    assert_eq!(
        at(&found, "/identity/targets/project/id"),
        "quota-5678",
        "the quota project"
    );
    assert!(matches!(
        google.token_requests().as_slice(),
        [TokenRequest::Refresh { client_id, client_secret, refresh_token }]
            if client_id == "client.apps.googleusercontent.com"
                && client_secret.expose() == USER_CLIENT_SECRET
                && refresh_token.expose() == USER_REFRESH_TOKEN
    ));

    let env = app.ok("env", "envResult", json!({})).await?;
    let (path, _, _) = env_value(&env, "GOOGLE_APPLICATION_CREDENTIALS").ok_or("no file")?;
    assert!(std::path::Path::new(path).starts_with(&state), "{path}");
    assert_eq!(std::fs::read_to_string(path)?, USER_ADC);
    assert_eq!(
        env_value(&env, "GOOGLE_AUTH_TYPE").map(|v| v.0),
        Some("authorized_user")
    );

    app.ok("signOut", "signOutResult", json!({})).await?;
    assert!(adc.exists(), "signOut deleted the person's own file");
    Ok(())
}

#[tokio::test]
async fn an_earlier_blocks_values_are_a_source() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut app = App::start(&[], &google())?;
    app.configure(dir.path()).await?;
    let values = json!({"GOOGLE_CREDENTIALS": sa_key(&rsa_key()?), "GOOGLE_PROJECT": "quota-5678"});
    let found = app
        .ok(
            "detect",
            "detectResult",
            detect(&json!([{"kind": "values", "from": "creds", "values": values}])),
        )
        .await?;
    assert_eq!(at(&found, "/source"), "creds");
    assert_eq!(at(&found, "/identity/method"), "values");
    assert_eq!(at(&found, "/identity/principal"), SA_EMAIL);
    assert_eq!(at(&found, "/identity/targets/project/id"), "quota-5678");
    Ok(())
}

#[tokio::test]
async fn a_prefix_reads_its_own_names_and_a_bad_one_is_refused_before_any_read() -> TestResult {
    let dir = tempfile::tempdir()?;
    let key = sa_key(&rsa_key()?);
    let env = [
        ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
        ("CI_GOOGLE_CREDENTIALS", key.as_str()),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(dir.path()).await?;
    let found = app
        .ok(
            "detect",
            "detectResult",
            detect(&json!([{"kind": "env", "prefix": "CI_"}])),
        )
        .await?;
    assert_eq!(at(&found, "/identity/principal"), SA_EMAIL);

    let sources = json!([{"kind": "env"}, {"kind": "env", "prefix": "ci-"}, {"kind": "named", "name": "keychain"}]);
    let error = app
        .error("detect", detect(&sources), "invalidParams")
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("env prefix") && message.contains("named keychain"),
        "{message}"
    );

    let many: Vec<Value> = (0..20_000)
        .map(|n| json!({"kind": "named", "name": format!("k{n}")}))
        .collect();
    let error = app
        .error("detect", detect(&json!(many)), "invalidParams")
        .await?;
    let message = at(&error, "/message");
    let message = message.as_str().ok_or("no message")?;
    assert!(
        message.len() < 16 * 1024 && message.ends_with(" and 19992 more"),
        "{}: {}",
        message.len(),
        message.chars().take(200).collect::<String>()
    );
    Ok(())
}

#[tokio::test]
async fn a_credential_that_fails_is_skipped_for_the_next_source() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.grant(USER_REFRESH_TOKEN, Err(OAuthError::InvalidGrant));
    let env = [
        ("GOOGLE_CREDENTIALS", USER_ADC),
        ("CI_GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
    ];
    let mut app = App::start(&env, &google)?;
    app.configure(dir.path()).await?;

    let sources = json!([{"kind": "env"}, {"kind": "env", "prefix": "CI_"}]);
    let found = app.ok("detect", "detectResult", detect(&sources)).await?;
    assert_eq!(at(&found, "/identity/principal"), USER_EMAIL);
    assert_eq!(at(&found, "/identity/method"), "env");

    // With nothing after it, the failure is the answer, saying what to do.
    let error = app
        .error("detect", detect(&json!([{"kind": "env"}])), "expired")
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("gcloud auth application-default login"),
        "{message}"
    );
    Ok(())
}

/// The refusal's message when a user login lacks `scopes`.
async fn missing_scopes_message(scopes: &[&str]) -> TestResult<String> {
    let dir = tempfile::tempdir()?;
    let mut app = App::start(&[("GOOGLE_CREDENTIALS", USER_ADC)], &google())?;
    app.configure(dir.path()).await?;
    let params = json!({
        "sources": [{"kind": "env"}],
        "pins": {},
        "requirements": [{"kind": "scopes", "scopes": scopes}],
    });
    let error = app.error("detect", params, "requirementNotMet").await?;
    Ok(at(&error, "/message")
        .as_str()
        .ok_or("no message")?
        .to_owned())
}

/// A scope is shown whole up to 256 characters, not bytes, and cut after.
#[tokio::test]
async fn a_scope_is_cut_after_its_256th_character() -> TestResult {
    let (whole, long) = ("é".repeat(256), "é".repeat(257));
    let message = missing_scopes_message(&[&whole, &long]).await?;
    assert!(
        message.ends_with(&format!("scopes: \"{whole}\", \"{whole}…\".")),
        "{message}"
    );
    Ok(())
}

/// A scope is named quoted, with what a terminal would act on escaped.
#[tokio::test]
async fn a_missing_scope_is_named_escaped() -> TestResult {
    let message = missing_scopes_message(&["\u{1b}[2J", "a\u{202e}b", "\u{e9}", "a'b"]).await?;
    assert!(
        message.ends_with(r#"scopes: "\u{1b}[2J", "a\u{202e}b", "é", "a'b"."#),
        "{message:?}"
    );
    Ok(())
}

/// However many scopes a block requires, and however long, the refusal still
/// fits in an answer.
#[tokio::test]
async fn a_refusal_for_a_megabyte_of_scopes_names_some_and_counts_the_rest() -> TestResult {
    let long = "a".repeat(300);
    let scopes: Vec<String> = (0..2800)
        .map(|index| format!("https://example.com/{index}/{long}"))
        .collect();
    let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
    let message = missing_scopes_message(&scopes).await?;
    assert!(message.len() < 16 * 1024, "{}", message.len());
    assert!(message.ends_with("…\" and 2780 more."), "{message}");
    Ok(())
}

/// A user credential missing a required scope is passed over for the next
/// source. With none found, it is the answer over a refusal, naming the
/// scope.
#[tokio::test]
async fn a_user_credential_missing_a_required_scope_is_passed_over() -> TestResult {
    let dir = tempfile::tempdir()?;
    let admin = "https://www.googleapis.com/auth/admin.directory.user";
    let key = sa_key(&rsa_key()?);
    let env = [
        ("GOOGLE_CREDENTIALS", USER_ADC),
        ("CI_GOOGLE_CREDENTIALS", key.as_str()),
        ("BAD_GOOGLE_CREDENTIALS", "{not json"),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(dir.path()).await?;
    let params = |sources: Value| {
        json!({
            "sources": sources,
            "pins": {},
            "requirements": [{"kind": "scopes", "scopes": [CLOUD_PLATFORM, admin]}],
        })
    };

    let sources = json!([{"kind": "env"}, {"kind": "env", "prefix": "CI_"}]);
    let found = app.ok("detect", "detectResult", params(sources)).await?;
    assert_eq!(at(&found, "/identity/kind"), "serviceAccount");

    let sources = json!([{"kind": "env", "prefix": "BAD_"}, {"kind": "env"}]);
    let error = app
        .error("detect", params(sources), "requirementNotMet")
        .await?;
    assert_eq!(
        at(&error, "/data/unmet"),
        json!([{"kind": "scopes", "scopes": [admin]}])
    );
    crate::support::assert_valid("requirementNotMetData", &at(&error, "/data"))?;
    // The message names what's missing and stops there: the block shows how
    // to sign in.
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    let names = format!("missing required OAuth scopes: \"{admin}\".");
    assert!(message.ends_with(&names), "{message}");

    // A service account is exempt: its tokens are cloud-platform only.
    let params = json!({
        "sources": [{"kind": "env", "prefix": "CI_"}],
        "pins": {},
        "requirements": [{"kind": "scopes", "scopes": [admin]}],
    });
    let found = app.ok("detect", "detectResult", params).await?;
    assert_eq!(at(&found, "/identity/kind"), "serviceAccount");
    Ok(())
}

/// A source can hold several credentials. Each is tried in precedence
/// order, going past one that fails or lacks a scope. With none found, the
/// first that lacked a scope is the answer.
#[tokio::test]
async fn each_credential_a_source_holds_is_tried_in_turn() -> TestResult {
    let dir = tempfile::tempdir()?;
    let email = "https://www.googleapis.com/auth/userinfo.email";
    let admin = "https://www.googleapis.com/auth/admin.directory.user";
    let missing = dir.path().join("missing.json");
    let env = [
        (
            "GOOGLE_APPLICATION_CREDENTIALS",
            missing.to_str().ok_or("not UTF-8")?,
        ),
        ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
        ("CLOUDSDK_AUTH_ACCESS_TOKEN", USER_ACCESS_TOKEN),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(dir.path()).await?;
    let params = |scopes: &[&str]| {
        json!({
            "sources": [{"kind": "env"}],
            "pins": {},
            "requirements": [{"kind": "scopes", "scopes": scopes}],
        })
    };

    app.ok("detect", "detectResult", params(&[email])).await?;
    let env = app.ok("env", "envResult", json!({})).await?;
    assert_eq!(
        env_value(&env, "GOOGLE_OAUTH_ACCESS_TOKEN").map(|v| v.0),
        Some(USER_ACCESS_TOKEN)
    );

    let error = app
        .error("detect", params(&[email, admin]), "requirementNotMet")
        .await?;
    assert_eq!(
        at(&error, "/data/unmet"),
        json!([{"kind": "scopes", "scopes": [email, admin]}])
    );
    assert!(
        at(&error, "/message")
            .as_str()
            .is_some_and(|message| message.starts_with("GOOGLE_OAUTH_ACCESS_TOKEN: ")),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn each_failure_names_the_variable_it_came_from() -> TestResult {
    let dir = tempfile::tempdir()?;
    let vars = [
        ("CI_GOOGLE_CREDENTIALS", "{not json"),
        ("CI_GOOGLE_OAUTH_ACCESS_TOKEN", "ya29.revoked"),
        ("CI_CLOUDSDK_AUTH_ACCESS_TOKEN", "ya29.revoked"),
    ];
    let mut app = App::start(&vars, &google())?;
    app.configure(dir.path()).await?;

    let sources = json!([{"kind": "env", "prefix": "CI_"}]);
    let error = app
        .error("detect", detect(&sources), "invalidParams")
        .await?;
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    for (var, _) in vars {
        assert_eq!(message.matches(var).count(), 1, "{var}: {message}");
    }
    Ok(())
}

/// A project Google refuses the identity is still used, with a warning,
/// until another is selected. One Google can't answer for has none.
#[tokio::test]
async fn a_project_the_identity_cannot_read_is_used_with_a_warning() -> TestResult {
    let warnings = |identity: &Value| at(identity, "/warnings").as_array().cloned();
    let google = google();
    google.deny("locked-9999", USER_ACCESS_TOKEN);
    for (project, warned) in [("locked-9999", true), ("unknown-0002", false)] {
        let dir = tempfile::tempdir()?;
        let env = [
            ("GOOGLE_CREDENTIALS", USER_ADC),
            ("GOOGLE_CLOUD_PROJECT", project),
        ];
        let mut app = App::start(&env, &google)?;
        app.configure(dir.path()).await?;
        let found = app
            .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
            .await?;
        assert_eq!(at(&found, "/identity/targets/project/id"), project);
        let shown = warnings(&at(&found, "/identity")).unwrap_or_default();
        assert_eq!(
            shown.iter().any(|warning| at(warning, "/message")
                .as_str()
                .is_some_and(|message| message.contains(project))),
            warned,
            "{found}"
        );
        assert_eq!(shown.len(), usize::from(warned), "{found}");

        let selected = app
            .ok(
                "select",
                "selectResult",
                json!({"targets": {"project": "sandbox-1234"}}),
            )
            .await?;
        assert_eq!(
            warnings(&selected).unwrap_or_default().len(),
            0,
            "{selected}"
        );
    }
    Ok(())
}

/// A project ID a URL path drops is refused from a variable, a credentials
/// document and gcloud's configuration, named by its source and unshown,
/// before Google is asked. Any other, domain-scoped too, is found.
#[tokio::test]
async fn detect_refuses_a_project_id_a_url_path_drops() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let google = google();
    let (env, gcloud) = (
        json!([{"kind": "env"}]),
        json!([{"kind": "named", "name": "gcloud"}]),
    );
    let accepted = ["sandbox-1234", "example.com:proj"];
    for id in [".", "..", "SENTINEL 1"].into_iter().chain(accepted) {
        std::fs::write(
            std::path::Path::new(&root).join("configurations/config_dev"),
            format!("[core]\naccount = {USER_EMAIL}\nproject = {id}\n"),
        )?;
        let adc = USER_ADC.replace("quota-5678", id);
        for (source, vars, sources) in [
            (
                "GOOGLE_CLOUD_PROJECT",
                vec![
                    ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
                    ("GOOGLE_CLOUD_PROJECT", id),
                ],
                &env,
            ),
            (
                "quota_project_id",
                vec![("GOOGLE_CREDENTIALS", adc.as_str())],
                &env,
            ),
            (
                "core/project",
                vec![("CLOUDSDK_CONFIG", root.as_str())],
                &gcloud,
            ),
        ] {
            let mut app = App::start(&vars, &google)?;
            app.configure(&dir.path().join("state")).await?;
            let response = app.call("detect", detect(sources)).await?;
            let project = "/result/identity/targets/project/id";
            assert!(
                takes_project(&response, project, id, &accepted, source),
                "{id} {source}: {response}"
            );
        }
    }
    let gets = google.project_gets();
    assert!(
        gets.iter().all(|id| accepted.contains(&id.as_str())),
        "{gets:?}"
    );
    Ok(())
}

/// A project ID longer than a reach id is refused, named by its source and
/// unshown, before Google is asked. One as long is found.
#[tokio::test]
async fn detect_refuses_a_project_id_longer_than_a_reach_id() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    let source = "GOOGLE_CLOUD_PROJECT";
    let sources = json!([{"kind": "env"}]);
    let start = |id: &str| {
        App::start(
            &[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN), (source, id)],
            &google,
        )
    };
    // The schema's reachParams.ids maxLength.
    let longest = "a".repeat(256);
    let mut app = start(&longest)?;
    app.configure(&dir.path().join("state")).await?;
    app.ok("detect", "detectResult", detect(&sources)).await?;
    let env = app.ok("env", "envResult", json!({})).await?;
    assert_eq!(env_value(&env, source).map(|v| v.0), Some(longest.as_str()));

    let too_long = format!("SENTINEL{}", "a".repeat(249));
    let mut app = start(&too_long)?;
    app.configure(&dir.path().join("state")).await?;
    let response = app.call("detect", detect(&sources)).await?;
    assert!(
        takes_project(&response, "", &too_long, &[], source),
        "{response}"
    );
    assert_eq!(google.project_gets(), [longest]);
    Ok(())
}

#[tokio::test]
async fn the_pinned_project_wins_and_one_the_identity_cannot_read_does_not_match() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.deny("locked-9999", USER_ACCESS_TOKEN);
    let env = [
        ("GOOGLE_CREDENTIALS", USER_ADC),
        ("GOOGLE_CLOUD_PROJECT", "quota-5678"),
    ];
    let mut app = App::start(&env, &google)?;
    app.configure(dir.path()).await?;

    let pinned = |project: &str| json!({"sources": [{"kind": "env"}], "pins": {"project": project}, "requirements": []});
    let found = app
        .ok("detect", "detectResult", pinned("sandbox-1234"))
        .await?;
    assert_eq!(at(&found, "/identity/targets/project/id"), "sandbox-1234");

    let error = app
        .error("detect", pinned("locked-9999"), "pinMismatch")
        .await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .is_some_and(|m| m.contains("locked-9999")),
        "{error}"
    );

    let bad_level = json!({"sources": [], "pins": {"account": "1"}, "requirements": []});
    app.error("detect", bad_level, "invalidParams").await?;
    Ok(())
}

/// A credential the pin rules out is passed over for the next. With none
/// found, one short of a requirement is the answer over it, in either order.
#[tokio::test]
async fn a_credential_the_pin_rules_out_is_passed_over_and_an_unmet_requirement_outranks_it()
-> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.deny("locked-9999", SA_ACCESS_TOKEN);
    let key = sa_key(&rsa_key()?);
    let env = [
        ("GOOGLE_CREDENTIALS", USER_ADC),
        ("CI_GOOGLE_CREDENTIALS", key.as_str()),
    ];
    let mut app = App::start(&env, &google)?;
    app.configure(dir.path()).await?;
    let user = json!({"kind": "env"});
    let account = json!({"kind": "env", "prefix": "CI_"});
    let params = |sources: Value, scopes: &[&str]| {
        json!({
            "sources": sources,
            "pins": {"project": "locked-9999"},
            "requirements": [{"kind": "scopes", "scopes": scopes}],
        })
    };

    for sources in [json!([account, user]), json!([user, account])] {
        let found = app
            .ok("detect", "detectResult", params(sources, &[CLOUD_PLATFORM]))
            .await?;
        assert_eq!(at(&found, "/identity/principal"), USER_EMAIL);
    }
    app.error(
        "detect",
        params(json!([account]), &[CLOUD_PLATFORM]),
        "pinMismatch",
    )
    .await?;

    let admin = "https://www.googleapis.com/auth/admin.directory.user";
    for sources in [json!([account, user]), json!([user, account])] {
        app.error(
            "detect",
            params(sources, &[CLOUD_PLATFORM, admin]),
            "requirementNotMet",
        )
        .await?;
    }
    Ok(())
}

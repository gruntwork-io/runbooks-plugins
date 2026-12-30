use std::time::Duration;

use runbooks_credential_google::OAuthError;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::support::{
    App, BARE_TOKEN, CLOUD_PLATFORM, Call, Google, Grant, NOW, SA_EMAIL, TestResult,
    USER_ACCESS_TOKEN, USER_ADC, USER_EMAIL, USER_REFRESH_TOKEN, at, configure_params, detect,
    env_value, gcloud_root, google, rsa_key, sa_key, sign_in,
};
use crate::workforce::{pool, workforce_adc};

/// A Google whose user login's token carries `email`.
fn user_with_email(email: Option<&'static str>) -> Google {
    let google = google();
    google.grant(
        USER_REFRESH_TOKEN,
        Ok(Grant {
            access_token: USER_ACCESS_TOKEN,
            email,
            scopes: &[CLOUD_PLATFORM],
            expires_at: Some(NOW + 3600),
        }),
    );
    google
}

/// A gcloud root under `dir` with the user login as its ADC, and
/// configuration `other` set up for `account`.
fn root_for(dir: &std::path::Path, account: &str) -> TestResult<String> {
    let root = gcloud_root(dir, Some(USER_ADC))?;
    std::fs::write(
        std::path::Path::new(&root).join("configurations/config_other"),
        format!("[core]\naccount = {account}\n"),
    )?;
    Ok(root)
}

/// Accounts are compared only when both are known, and without case.
#[tokio::test]
async fn a_login_is_compared_with_its_configuration_only_by_a_known_email() -> TestResult {
    let other = sign_in("gcloud", &json!({"configuration": "other"}));
    for (account, email, principal) in [
        ("ana@example.org", None, "1234567890"),
        (
            "someone@example.com",
            Some("SOMEONE@Example.com"),
            "SOMEONE@Example.com",
        ),
    ] {
        let dir = tempfile::tempdir()?;
        let root = root_for(dir.path(), account)?;
        let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &user_with_email(email))?;
        app.configure(&dir.path().join("state")).await?;
        let identity = app.ok("signIn", "signInResult", other.clone()).await?;
        assert_eq!(at(&identity, "/principal"), principal);
    }
    Ok(())
}

/// The refusal shows each account escaped and cut short, however long or
/// strange, so it stays a `notSignedIn` answer.
#[tokio::test]
async fn a_refusal_shows_each_account_escaped_and_bounded() -> TestResult {
    let dir = tempfile::tempdir()?;
    let account = format!("\"\u{1b}]0;{}", "x".repeat(60_000));
    let root = root_for(dir.path(), &account)?;
    let email = format!("{}@example.org", "\u{1b}".repeat(300_000)).leak();
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &user_with_email(Some(email)))?;
    app.configure(&dir.path().join("state")).await?;

    let other = sign_in("gcloud", &json!({"configuration": "other"}));
    let error = app.error("signIn", other, "notSignedIn").await?;
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    assert!(message.len() < 4096, "{}", message.len());
    assert!(!message.chars().any(char::is_control), "{message:?}");
    let cut = format!(r#""\"\u{{1b}}]0;{}…""#, "x".repeat(245));
    assert!(message.contains(&cut), "{message}");
    assert!(message.contains(r#""\u{1b}\u{1b}"#), "{message}");
    Ok(())
}

#[tokio::test]
async fn configure_offers_the_gcloud_method_and_named_sources() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), None)?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    let offered = app.configure(&dir.path().join("state")).await?;
    assert_eq!(at(&offered, "/sources"), json!(["adc", "gcloud"]));
    assert_eq!(
        at(&offered, "/methods/2"),
        json!({
            "name": "gcloud",
            "label": "gcloud Config",
            "fields": [
                {"name": "configuration", "label": "gcloud configuration", "required": false, "secret": false, "choices": [
                    {"value": "dev", "label": "dev (active)", "detail": "Project sandbox-1234 · europe-west1 · europe-west1-b"},
                    {"value": "", "label": "No configuration"},
                    {"value": "default", "label": "default", "detail": "Project quota-5678"},
                ]},
                {"name": "defaultRegion", "label": "Default Region", "required": false, "secret": false},
            ],
        })
    );

    // Each configure reads gcloud's configurations again.
    let configurations = std::path::Path::new(&root).join("configurations");
    std::fs::write(
        configurations.join("config_later"),
        "[compute]\nzone = us-east1-b\n",
    )?;
    std::fs::write(configurations.join("config_empty"), "[core]\n")?;
    let offered = app.configure(&dir.path().join("state")).await?;
    assert_eq!(
        at(&offered, "/methods/2/fields/0/choices/3"),
        json!({"value": "empty", "label": "empty"})
    );
    assert_eq!(
        at(&offered, "/methods/2/fields/0/choices/4"),
        json!({"value": "later", "label": "later", "detail": "us-east1-b"})
    );
    Ok(())
}

/// The first choice is what an untouched field signs in with: the active
/// configuration, else `default`, when it exists, else none. With none
/// because gcloud's active configuration doesn't exist or isn't a name
/// gcloud accepts, the identity warns.
#[tokio::test]
async fn the_first_configuration_choice_is_what_an_untouched_field_uses() -> TestResult {
    let active =
        json!({"value": "default", "label": "default (active)", "detail": "Project sandbox-1234"});
    let none = json!({"value": "", "label": "No configuration"});
    let missing = Some(
        "gcloud's active configuration \"gone\" doesn't exist, so this sign-in uses the Application Default Credentials with no configuration.",
    );
    let invalid = Some("gcloud's active configuration, from CLOUDSDK_ACTIVE_CONFIG_NAME or ");
    let long = format!("{}\n", "a".repeat(300));
    // One warning holding `part`, or none.
    let warns_with = |response: &Value, part: Option<&str>| {
        let shown = at(response, "/result/warnings");
        let message = at(&shown, "/0/message");
        let holds = |part: &str| message.as_str().is_some_and(|text| text.contains(part));
        part.map_or_else(
            || shown.is_null(),
            |part| at(&shown, "/1").is_null() && holds(part),
        )
    };
    for (variable, active_config, removed, first, warning) in [
        (Some("default"), "dev\n", None, active.clone(), None),
        (None, "", None, active.clone(), None),
        (None, "", Some("config_default"), none.clone(), None),
        (None, "gone\n", None, none.clone(), missing),
        (None, "dev\nfoo\n", None, none.clone(), invalid),
        (None, long.as_str(), None, none.clone(), invalid),
    ] {
        let warns = |response: &Value| warns_with(response, warning);
        let dir = tempfile::tempdir()?;
        let root = gcloud_root(dir.path(), Some(USER_ADC))?;
        let path = std::path::Path::new(&root);
        std::fs::write(path.join("active_config"), active_config)?;
        // Not the ADC's quota project, so `default` and none sign in apart.
        let default = path.join("configurations").join("config_default");
        std::fs::write(default, "[core]\nproject = sandbox-1234\n")?;
        if let Some(file) = removed {
            std::fs::remove_file(path.join("configurations").join(file))?;
        }
        let mut env = vec![("CLOUDSDK_CONFIG", root.as_str())];
        env.extend(variable.map(|name| ("CLOUDSDK_ACTIVE_CONFIG_NAME", name)));
        let mut app = App::start(&env, &google())?;
        let offered = app.configure(&dir.path().join("state")).await?;
        let state = format!("{variable:?} {active_config:?} {removed:?}");
        assert_eq!(
            at(&offered, "/methods/2/fields/0/choices/0"),
            first,
            "{state}"
        );

        let untouched = app.call("signIn", sign_in("gcloud", &json!({}))).await?;
        let chosen = json!({"configuration": at(&first, "/value")});
        let chosen = app.call("signIn", sign_in("gcloud", &chosen)).await?;
        assert!(untouched.get("result").is_some(), "{state} {untouched}");
        assert_eq!(untouched.get("result"), chosen.get("result"), "{state}");
        assert!(warns(&untouched), "{state} {untouched}");
        let selected = json!({"targets": {"project": "picked-1234"}});
        let selected = app.call("select", selected).await?;
        assert!(warns(&selected), "{state} {selected}");
        let no_configuration = json!({"configuration": ""});
        let no_configuration = app
            .call("signIn", sign_in("gcloud", &no_configuration))
            .await?;
        assert!(warns(&no_configuration), "{state} {no_configuration}");
        if removed.is_none() {
            let named = json!({"configuration": "default"});
            let named = app.call("signIn", sign_in("gcloud", &named)).await?;
            assert_eq!(at(&named, "/result/warnings"), Value::Null, "{state}");
        }
    }
    Ok(())
}

/// Without gcloud's active configuration, and with a project Google refuses,
/// the identity shows both warnings.
#[tokio::test]
async fn a_missing_active_configuration_and_an_unreadable_project_both_warn() -> TestResult {
    let dir = tempfile::tempdir()?;
    let adc = USER_ADC.replace("quota-5678", "locked-9999");
    let root = gcloud_root(dir.path(), Some(&adc))?;
    std::fs::write(std::path::Path::new(&root).join("active_config"), "gone\n")?;
    let google = google();
    google.deny("locked-9999", USER_ACCESS_TOKEN);
    let mut app = App::start(&[("CLOUDSDK_CONFIG", root.as_str())], &google)?;
    app.configure(&dir.path().join("state")).await?;
    let signed_in = app.call("signIn", sign_in("gcloud", &json!({}))).await?;
    assert_eq!(
        at(&signed_in, "/result/warnings"),
        json!([
            {"message": "gcloud's active configuration \"gone\" doesn't exist, so this sign-in uses the Application Default Credentials with no configuration."},
            {"message": format!("\"{USER_EMAIL}\" can't read project \"locked-9999\": commands that use it may be refused.")},
        ]),
        "{signed_in}"
    );
    Ok(())
}

/// An active configuration name gcloud wouldn't accept is named by where it
/// comes from, not shown.
#[tokio::test]
async fn an_invalid_active_configuration_is_named_by_its_source_unshown() -> TestResult {
    for variable in [Some("SENTINEL-NAME"), None] {
        let dir = tempfile::tempdir()?;
        let root = gcloud_root(dir.path(), Some(USER_ADC))?;
        let active_config = std::path::Path::new(&root).join("active_config");
        std::fs::write(&active_config, "SENTINEL-NAME\n")?;
        let mut env = vec![("CLOUDSDK_CONFIG", root.as_str())];
        env.extend(variable.map(|name| ("CLOUDSDK_ACTIVE_CONFIG_NAME", name)));
        let mut app = App::start(&env, &google())?;
        app.configure(&dir.path().join("state")).await?;
        let signed_in = app
            .ok("signIn", "signInResult", sign_in("gcloud", &json!({})))
            .await?;
        let warning = at(&signed_in, "/warnings/0/message");
        let warning = warning.as_str().ok_or("no warning")?;
        assert!(
            warning.contains("CLOUDSDK_ACTIVE_CONFIG_NAME")
                && warning.contains(&*active_config.to_string_lossy())
                && !warning.contains("SENTINEL"),
            "{variable:?}: {warning}"
        );
    }
    Ok(())
}

/// With no gcloud directory, a missing one or an empty one, the field
/// offers only no configuration.
#[tokio::test]
async fn without_configurations_the_field_offers_only_no_configuration() -> TestResult {
    let dir = tempfile::tempdir()?;
    let empty = dir.path().join("empty");
    std::fs::create_dir_all(&empty)?;
    let missing = dir.path().join("missing");
    for root in [" ", path_str(&missing)?, path_str(&empty)?] {
        let mut app = App::start(&[("CLOUDSDK_CONFIG", root)], &google())?;
        let offered = app.configure(&dir.path().join("state")).await?;
        assert_eq!(
            at(&offered, "/methods/2/fields/0/choices"),
            json!([{"value": "", "label": "No configuration"}]),
            "{root:?}"
        );
    }
    Ok(())
}

/// A configuration set up for another account than the Application Default
/// Credentials sign in as is unavailable, naming the account escaped and cut,
/// and signing in with it is refused. When Google refuses, or doesn't say who
/// they are within 5 s, none is unavailable. With no configuration set up for
/// an account, Google isn't asked.
#[tokio::test(start_paused = true)]
async fn a_configuration_set_up_for_another_account_is_unavailable() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let root = std::path::Path::new(&root);
    let configurations = root.join("configurations");
    let account = format!("ana\"{}@example.com", "a".repeat(70));
    std::fs::write(
        configurations.join("config_other"),
        format!("[core]\naccount = {account}\n"),
    )?;
    std::fs::write(root.join("active_config"), "other\n")?;
    let env = [("CLOUDSDK_CONFIG", root.to_str().ok_or("utf-8")?)];
    let unavailable = format!(r#"Set up for another account: "ana\"{}…""#, "a".repeat(59));
    let marked = json!({"value": "other", "label": "other (active)", "unavailable": unavailable});
    let unmarked = json!({"value": "other", "label": "other (active)"});
    let refused = google();
    refused.grant(USER_REFRESH_TOKEN, Err(OAuthError::InvalidGrant));
    let (no_token, no_info) = (google(), google());
    no_token.stall(Call::Token);
    no_info.stall(Call::TokenInfo);
    for (google, other, waited) in [
        (google(), &marked, 0),
        (refused, &unmarked, 0),
        (no_token, &unmarked, 5),
        (no_info, &unmarked, 5),
    ] {
        let mut app = App::start(&env, &google)?;
        let started = Instant::now();
        let offered = app.configure(&dir.path().join("state")).await?;
        assert_eq!(started.elapsed(), Duration::from_secs(waited), "{other}");
        assert_eq!(
            at(&offered, "/methods/2/fields/0/choices"),
            json!([
                other,
                {"value": "", "label": "No configuration"},
                {"value": "default", "label": "default", "detail": "Project quota-5678"},
                {"value": "dev", "label": "dev", "detail": "Project sandbox-1234 · europe-west1 · europe-west1-b"},
            ])
        );
    }

    let mut app = App::start(&env, &google())?;
    app.configure(&dir.path().join("state")).await?;
    let other = sign_in("gcloud", &json!({"configuration": "other"}));
    app.error("signIn", other, "notSignedIn").await?;

    for name in ["config_other", "config_dev"] {
        std::fs::write(configurations.join(name), "")?;
    }
    let google = google();
    let mut app = App::start(&env, &google)?;
    app.configure(&dir.path().join("state")).await?;
    assert!(google.token_requests().is_empty());
    Ok(())
}

/// With detection off, `configure` asks Google nothing, and its choices lack
/// only the mark of a configuration set up for another account. Signing in
/// with one is still refused.
#[tokio::test]
async fn with_detection_off_configure_asks_google_nothing_and_marks_no_account() -> TestResult {
    let workforce = workforce_adc();
    for (adc, google) in [(USER_ADC, google()), (workforce.as_str(), pool())] {
        let dir = tempfile::tempdir()?;
        let root = gcloud_root(dir.path(), Some(adc))?;
        for (file, contents) in [
            (
                "configurations/config_other",
                "[core]\naccount = ana@example.com\n",
            ),
            (
                "configurations/config_refused",
                "[core]\nproject = SENTINEL 1\n",
            ),
            ("active_config", "other\n"),
        ] {
            std::fs::write(std::path::Path::new(&root).join(file), contents)?;
        }
        let configure = async |detection_off: Option<bool>| -> TestResult<(App, Value)> {
            let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google)?;
            let mut params = configure_params(&dir.path().join("state"), &json!({}))?;
            let members = params.as_object_mut().ok_or("not an object")?;
            members.extend(detection_off.map(|off| ("detectionOff".to_owned(), json!(off))));
            let offered = app.ok("configure", "configureResult", params).await?;
            Ok((app, at(&offered, "/methods/2/fields/0/choices")))
        };

        let (mut app, offered) = configure(Some(true)).await?;
        assert!(
            google.token_requests().is_empty()
                && google.token_infos().is_empty()
                && google.federation().is_empty(),
            "Google was asked: {:?} {:?} {:?}",
            google.token_requests(),
            google.token_infos(),
            google.federation()
        );
        assert_eq!(
            at(&offered, "/4/unavailable"),
            "Its file has a core/project that isn't a Google Cloud project ID"
        );

        let (_, marked) = configure(None).await?;
        assert_eq!(google.token_requests().len(), 1);
        let (_, also_marked) = configure(Some(false)).await?;
        assert_eq!(google.token_requests().len(), 2);
        assert_eq!(also_marked, marked);
        assert_ne!(offered, marked);
        assert_eq!(offered, without_account_marks(marked)?);

        let other = sign_in("gcloud", &json!({"configuration": "other"}));
        app.error("signIn", other, "notSignedIn").await?;
    }
    Ok(())
}

/// `choices`, none marked as set up for another account.
fn without_account_marks(mut choices: Value) -> TestResult<Value> {
    for choice in choices.as_array_mut().ok_or("not an array")? {
        let members = choice.as_object_mut().ok_or("not an object")?;
        members.retain(|_, value| {
            !value
                .as_str()
                .is_some_and(|text| text.starts_with("Set up for another account"))
        });
    }
    Ok(choices)
}

/// A configuration whose file can't be used is unavailable, saying why
/// without showing what the file holds.
#[tokio::test]
async fn a_configuration_whose_file_cant_be_used_is_unavailable_saying_why() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("gcloud");
    let configurations = root.join("configurations");
    std::fs::create_dir_all(&configurations)?;
    std::fs::write(
        configurations.join("config_refused"),
        "[core]\nproject = SENTINEL 1\n[compute]\nregion = europe-west1\n",
    )?;
    std::fs::write(
        configurations.join("config_binary"),
        b"[core]\nproject = \xff\n",
    )?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", path_str(&root)?)], &google())?;
    let offered = app.configure(&dir.path().join("state")).await?;
    assert_eq!(
        at(&offered, "/methods/2/fields/0/choices"),
        json!([
            {"value": "", "label": "No configuration"},
            {"value": "binary", "label": "binary", "unavailable": "Its file is not UTF-8 text"},
            {"value": "refused", "label": "refused", "unavailable": "Its file has a core/project that isn't a Google Cloud project ID"},
        ])
    );
    assert!(!offered.to_string().contains("SENTINEL"), "{offered}");
    Ok(())
}

/// A configuration whose file is a link to nothing is unavailable, and
/// signing in with it says why.
#[cfg(unix)]
#[tokio::test]
async fn a_configuration_linked_to_nothing_is_unavailable_saying_why() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), None)?;
    let configurations = std::path::Path::new(&root).join("configurations");
    std::os::unix::fs::symlink(
        dir.path().join("missing"),
        configurations.join("config_dangling"),
    )?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    let offered = app.configure(&dir.path().join("state")).await?;
    let dangling = sign_in("gcloud", &json!({"configuration": "dangling"}));
    let error = app.error("signIn", dangling, "invalidParams").await?;
    let message = at(&error, "/message");
    assert!(
        message
            .as_str()
            .is_some_and(|m| m.ends_with(": the file is a link to a file that can't be found")),
        "{error}"
    );
    assert_eq!(
        at(&offered, "/methods/2/fields/0/choices/2"),
        json!({"value": "dangling", "label": "dangling", "unavailable": "Its file is a link to a file that can't be found"})
    );
    Ok(())
}

/// An active configuration whose file is a link to nothing is one that
/// doesn't exist, but listed unavailable among the rest.
#[cfg(unix)]
#[tokio::test]
async fn an_active_configuration_linked_to_nothing_doesnt_exist() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let root = std::path::Path::new(&root);
    std::os::unix::fs::symlink(
        dir.path().join("missing"),
        root.join("configurations/config_dangling"),
    )?;
    std::fs::write(root.join("active_config"), "dangling\n")?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", path_str(root)?)], &google())?;
    let offered = app.configure(&dir.path().join("state")).await?;
    let gcloud = detect(&json!([{"kind": "named", "name": "gcloud"}]));
    let found = app.ok("detect", "detectResult", gcloud).await?;
    assert_eq!(found, json!({"found": false}));
    let signed_in = app.call("signIn", sign_in("gcloud", &json!({}))).await?;
    assert_eq!(
        at(&signed_in, "/result/warnings"),
        json!([{"message": "gcloud's active configuration \"dangling\" doesn't exist, so this sign-in uses the Application Default Credentials with no configuration."}]),
        "{signed_in}"
    );
    assert_eq!(
        at(&offered, "/methods/2/fields/0/choices"),
        json!([
            {"value": "", "label": "No configuration"},
            {"value": "dangling", "label": "dangling", "unavailable": "Its file is a link to a file that can't be found"},
            {"value": "default", "label": "default", "detail": "Project quota-5678"},
            {"value": "dev", "label": "dev", "detail": "Project sandbox-1234 · europe-west1 · europe-west1-b"},
        ])
    );
    Ok(())
}

/// A detail holds no control characters, and every other character as the
/// configuration file holds it.
#[tokio::test]
async fn a_detail_drops_control_characters_and_keeps_the_rest() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), None)?;
    let kept = "\"\\é\u{1d11e}\u{202e}\u{2066}\u{200b}\u{feff}\u{2028}";
    std::fs::write(
        std::path::Path::new(&root).join("configurations/config_dev"),
        format!("[compute]\nregion = a\u{1b}[31m\t\r\u{7f}\u{85}{kept}b\n"),
    )?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    let offered = app.configure(&dir.path().join("state")).await?;
    assert_eq!(
        at(&offered, "/methods/2/fields/0/choices/0/detail"),
        json!(format!("a[31m{kept}b"))
    );
    Ok(())
}

/// The most configurations a field lists, each with the longest name, set up
/// for another account, and with the costliest detail, still fit in one line.
/// The costliest detail is 96 `"`: each takes two bytes in JSON, and one that
/// fits whole has no `Project ` or `…` to take room from it.
#[tokio::test]
async fn the_most_configurations_with_the_longest_settings_fit_in_a_line() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let root = std::path::Path::new(&root);
    let configurations = root.join("configurations");
    for file in ["config_dev", "config_default"] {
        std::fs::remove_file(configurations.join(file))?;
    }
    let quotes = "\"".repeat(96);
    let other = format!(
        "[core]\naccount = {}\n[compute]\nregion = {quotes}\n",
        "\u{1d11e}".repeat(300)
    );
    for i in 0..999 {
        std::fs::write(configurations.join(format!("config_c{i:0>247}")), &other)?;
    }
    std::fs::write(root.join("active_config"), format!("c{:0>247}\n", 0))?;
    let env = [("CLOUDSDK_CONFIG", root.to_str().ok_or("utf-8")?)];
    let mut app = App::start(&env, &google())?;
    let offered = app.configure(&dir.path().join("state")).await?;
    let choices = at(&offered, "/methods/2/fields/0/choices");
    assert_eq!(choices.as_array().map(Vec::len), Some(1000));
    let active = at(&choices, "/0");
    assert!(active.get("unavailable").is_some(), "{active}");
    assert_eq!(at(&active, "/detail"), json!(quotes));
    Ok(())
}

fn path_str(path: &std::path::Path) -> TestResult<&str> {
    Ok(path.to_str().ok_or("not UTF-8")?)
}

/// The protocol allows 1000 choices. With more configurations, the field
/// lists none rather than hide some, and takes any name.
#[tokio::test]
async fn with_more_configurations_than_choices_allow_the_field_lists_none() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), None)?;
    let configurations = std::path::Path::new(&root).join("configurations");
    let choices = "/methods/2/fields/0/choices";
    for (more, listed) in [(997, 1000), (998, 0)] {
        for n in 0..more {
            std::fs::write(configurations.join(format!("config_c{n}")), "")?;
        }
        let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
        let offered = app.configure(&dir.path().join("state")).await?;
        let offered = offered.pointer(choices).and_then(Value::as_array);
        assert_eq!(offered.map_or(0, Vec::len), listed, "{more}");
    }
    Ok(())
}

#[tokio::test]
async fn the_adc_source_reads_gclouds_file_and_env_hands_a_run_a_copy() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    let state = dir.path().join("state");
    app.configure(&state).await?;

    let found = app
        .ok(
            "detect",
            "detectResult",
            detect(&json!([{"kind": "named", "name": "adc"}])),
        )
        .await?;
    assert_eq!(at(&found, "/source"), "adc");
    let identity = at(&found, "/identity");
    assert_eq!(
        (at(&identity, "/method"), at(&identity, "/principal")),
        (json!("adc"), json!(USER_EMAIL))
    );
    assert_eq!(
        at(&identity, "/targets/project/id"),
        "quota-5678",
        "the quota project"
    );

    let env = app.ok("env", "envResult", json!({})).await?;
    let (path, _, _) = env_value(&env, "GOOGLE_APPLICATION_CREDENTIALS").ok_or("no file")?;
    assert!(
        std::path::Path::new(path).starts_with(&state),
        "{path} isn't a copy"
    );
    assert_eq!(std::fs::read_to_string(path)?, USER_ADC);
    for absent in ["CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_COMPUTE_REGION"] {
        assert!(
            env_value(&env, absent).is_none(),
            "adc read the configuration: {absent}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_gcloud_source_uses_the_active_configurations_settings() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let gcloud = json!([{"kind": "named", "name": "gcloud"}]);
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    app.configure(&dir.path().join("state")).await?;

    let found = app.ok("detect", "detectResult", detect(&gcloud)).await?;
    assert_eq!(at(&found, "/source"), "gcloud");
    assert_eq!(at(&found, "/identity/targets/project/id"), "sandbox-1234");
    let env = app.ok("env", "envResult", json!({})).await?;
    let configuration = env_value(&env, "CLOUDSDK_ACTIVE_CONFIG_NAME").ok_or("no configuration")?;
    assert_eq!((configuration.0, configuration.2), ("dev", &json!(["env"])));
    for (name, value) in [
        ("CLOUDSDK_COMPUTE_REGION", "europe-west1"),
        ("GOOGLE_CLOUD_REGION", "europe-west1"),
        ("CLOUDSDK_COMPUTE_ZONE", "europe-west1-b"),
        ("GOOGLE_ZONE", "europe-west1-b"),
        ("CLOUDSDK_CORE_PROJECT", "sandbox-1234"),
    ] {
        assert_eq!(env_value(&env, name).map(|v| v.0), Some(value), "{name}");
    }

    // The variable wins over the active_config file, as it does for gcloud.
    let env = [
        ("CLOUDSDK_CONFIG", root.as_str()),
        ("CLOUDSDK_ACTIVE_CONFIG_NAME", "default"),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(&dir.path().join("state2")).await?;
    let found = app.ok("detect", "detectResult", detect(&gcloud)).await?;
    assert_eq!(at(&found, "/identity/targets/project/id"), "quota-5678");
    let env = app.ok("env", "envResult", json!({})).await?;
    assert_eq!(
        env_value(&env, "CLOUDSDK_ACTIVE_CONFIG_NAME").map(|v| v.0),
        Some("default")
    );
    assert!(env_value(&env, "CLOUDSDK_COMPUTE_REGION").is_none());
    Ok(())
}

#[tokio::test]
async fn gcloud_without_application_default_credentials_finds_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let both = json!([{"kind": "named", "name": "adc"}, {"kind": "named", "name": "gcloud"}]);

    let bare = gcloud_root(&dir.path().join("bare"), None)?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &bare)], &google())?;
    app.configure(&dir.path().join("state")).await?;
    let result = app.ok("detect", "detectResult", detect(&both)).await?;
    assert_eq!(result, json!({"found": false}));

    // The default directory is under the home directory the plugin is given:
    // `~/.config/gcloud`, or `%APPDATA%\gcloud` on Windows.
    let home = dir.path().join("home");
    gcloud_root(&home.join(".config"), Some(USER_ADC))?;
    let home = home.to_str().ok_or("utf-8")?;
    let app_data = format!("{home}{}.config", std::path::MAIN_SEPARATOR);
    let defaults = [("HOME", home), ("APPDATA", app_data.as_str())];
    let mut app = App::start(&defaults, &google())?;
    app.configure(&dir.path().join("state")).await?;
    let found = app.ok("detect", "detectResult", detect(&both)).await?;
    assert_eq!(at(&found, "/source"), "adc");

    // CLOUDSDK_CONFIG set to nothing turns gcloud's configuration off.
    let off = [
        ("HOME", home),
        ("APPDATA", app_data.as_str()),
        ("CLOUDSDK_CONFIG", ""),
    ];
    let mut app = App::start(&off, &google())?;
    app.configure(&dir.path().join("state")).await?;
    let result = app.ok("detect", "detectResult", detect(&both)).await?;
    assert_eq!(result, json!({"found": false}));
    Ok(())
}

#[tokio::test]
async fn a_configuration_name_in_variables_must_be_one_gcloud_accepts() -> TestResult {
    let dir = tempfile::tempdir()?;
    let env = [
        ("PROD_GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
        ("PROD_CLOUDSDK_ACTIVE_CONFIG_NAME", "My Config"),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(dir.path()).await?;
    let sources = json!([{"kind": "env", "prefix": "PROD_"}]);
    let error = app
        .error("detect", detect(&sources), "invalidParams")
        .await?;
    let message = at(&error, "/message");
    assert!(
        message
            .as_str()
            .unwrap_or_default()
            .contains("PROD_CLOUDSDK_ACTIVE_CONFIG_NAME must be a gcloud configuration name"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn a_broken_adc_file_is_skipped_for_the_next_source() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some("{\"type\": \"authorized_user\", SENTINEL"))?;
    let env = [
        ("CLOUDSDK_CONFIG", root.as_str()),
        ("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(&dir.path().join("state")).await?;

    let sources = json!([{"kind": "named", "name": "adc"}, {"kind": "env"}]);
    let found = app.ok("detect", "detectResult", detect(&sources)).await?;
    assert_eq!(at(&found, "/source"), "env");

    let error = app
        .error(
            "detect",
            detect(&json!([{"kind": "named", "name": "gcloud"}])),
            "invalidParams",
        )
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(message.contains("is not JSON"), "{message}");
    assert!(
        message.contains("gcloud auth application-default login"),
        "{message}"
    );
    assert!(!message.contains("SENTINEL"), "{message}");

    let env = [
        ("CLOUDSDK_CONFIG", root.as_str()),
        ("CLOUDSDK_ACTIVE_CONFIG_NAME", "../dev"),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(&dir.path().join("state")).await?;
    let error = app
        .error(
            "detect",
            detect(&json!([{"kind": "named", "name": "gcloud"}])),
            "invalidParams",
        )
        .await?;
    assert!(
        !at(&error, "/message")
            .as_str()
            .unwrap_or_default()
            .contains("../dev"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn the_gcloud_method_signs_in_with_the_active_or_a_named_configuration() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &root)], &google())?;
    app.configure(&dir.path().join("state")).await?;

    let identity = app
        .ok("signIn", "signInResult", sign_in("gcloud", &json!({})))
        .await?;
    assert_eq!(at(&identity, "/method"), "gcloud");
    assert_eq!(at(&identity, "/targets/project/id"), "sandbox-1234");

    let named = sign_in("gcloud", &json!({"configuration": "default"}));
    let identity = app.ok("signIn", "signInResult", named).await?;
    assert_eq!(at(&identity, "/targets/project/id"), "quota-5678");

    let pinned = json!({"method": "gcloud", "fields": {"configuration": "default"}, "pins": {"project": "sandbox-1234"}, "requirements": []});
    let identity = app.ok("signIn", "signInResult", pinned).await?;
    assert_eq!(
        at(&identity, "/targets/project/id"),
        "sandbox-1234",
        "the pin wins"
    );

    let error = app
        .error(
            "signIn",
            sign_in("gcloud", &json!({"configuration": "prod"})),
            "invalidParams",
        )
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("its configurations are default, dev"),
        "{message}"
    );
    let error = app
        .error(
            "signIn",
            sign_in("gcloud", &json!({"configuration": "Prod/../x"})),
            "invalidParams",
        )
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("lower case") && !message.contains("Prod"),
        "{message}"
    );
    Ok(())
}

#[tokio::test]
async fn a_configuration_set_up_for_another_user_is_refused_but_none_signs_in() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = gcloud_root(dir.path(), Some(USER_ADC))?;
    let configurations = std::path::Path::new(&root).join("configurations");
    std::fs::write(
        configurations.join("config_other"),
        "[core]\naccount = ana@example.org\nproject = sandbox-1234\n",
    )?;
    std::fs::write(
        configurations.join("config_cased"),
        "[core]\naccount = Someone@Example.com\n",
    )?;
    let env = [
        ("CLOUDSDK_CONFIG", root.as_str()),
        ("CLOUDSDK_ACTIVE_CONFIG_NAME", "other"),
    ];
    let mut app = App::start(&env, &google())?;
    app.configure(&dir.path().join("state")).await?;

    let refused = |error: &Value| {
        let message = at(error, "/message");
        let message = message.as_str().unwrap_or_default();
        assert!(
            message.contains("ana@example.org")
                && message.contains(USER_EMAIL)
                && message.ends_with(&format!(
                    "Choose a configuration set up for \"{USER_EMAIL}\", or sign in without one."
                )),
            "{error}"
        );
    };
    let named = sign_in("gcloud", &json!({"configuration": "other"}));
    refused(&app.error("signIn", named, "notSignedIn").await?);
    let gcloud = detect(&json!([{"kind": "named", "name": "gcloud"}]));
    refused(&app.error("detect", gcloud, "notSignedIn").await?);
    refused(
        &app.error("signIn", sign_in("gcloud", &json!({})), "notSignedIn")
            .await?,
    );

    let without = sign_in("gcloud", &json!({"configuration": ""}));
    let identity = app.ok("signIn", "signInResult", without).await?;
    assert_eq!(at(&identity, "/principal"), USER_EMAIL);
    assert_eq!(
        at(&identity, "/targets/project/id"),
        "quota-5678",
        "the credentials' own project, not the configuration's"
    );
    let values = app.ok("env", "envResult", json!({})).await?;
    assert!(env_value(&values, "CLOUDSDK_ACTIVE_CONFIG_NAME").is_none());

    let cased = sign_in("gcloud", &json!({"configuration": "cased"}));
    let identity = app.ok("signIn", "signInResult", cased).await?;
    assert_eq!(at(&identity, "/principal"), USER_EMAIL);

    // A configuration the field names must exist. The list names only what
    // a configuration can be named.
    #[cfg(unix)]
    std::fs::write(configurations.join("config_bad\u{1b}\nname"), "")?;
    let absent = sign_in("gcloud", &json!({"configuration": "absent"}));
    let error = app.error("signIn", absent, "invalidParams").await?;
    let message = at(&error, "/message");
    let message = message.as_str().unwrap_or_default();
    assert!(
        message.ends_with("its configurations are cased, default, dev, other"),
        "{message:?}"
    );

    // A service account is never the user a configuration was set up for.
    std::fs::write(
        std::path::Path::new(&root).join("application_default_credentials.json"),
        sa_key(&rsa_key()?),
    )?;
    let named = sign_in("gcloud", &json!({"configuration": "other"}));
    let identity = app.ok("signIn", "signInResult", named).await?;
    assert_eq!(at(&identity, "/principal"), SA_EMAIL);
    Ok(())
}

#[tokio::test]
async fn with_no_configuration_the_gcloud_method_signs_in_with_adc_alone() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("gcloud");
    std::fs::create_dir_all(&root)?;
    std::fs::write(root.join("application_default_credentials.json"), USER_ADC)?;
    std::fs::write(root.join("active_config"), "\n")?;
    let env = [("CLOUDSDK_CONFIG", root.to_str().ok_or("utf-8")?)];
    let mut app = App::start(&env, &google())?;
    app.configure(&dir.path().join("state")).await?;

    let identity = app
        .ok("signIn", "signInResult", sign_in("gcloud", &json!({})))
        .await?;
    assert_eq!(
        (at(&identity, "/method"), at(&identity, "/principal")),
        (json!("gcloud"), json!(USER_EMAIL))
    );
    assert_eq!(
        at(&identity, "/targets/project/id"),
        "quota-5678",
        "the quota project"
    );
    let values = app.ok("env", "envResult", json!({})).await?;
    assert!(env_value(&values, "CLOUDSDK_ACTIVE_CONFIG_NAME").is_none());
    let gcloud = detect(&json!([{"kind": "named", "name": "gcloud"}]));
    let found = app.ok("detect", "detectResult", gcloud.clone()).await?;
    assert_eq!(at(&found, "/found"), false);

    // gcloud's own fallback, `default`, is used once it exists.
    let configurations = root.join("configurations");
    std::fs::create_dir_all(&configurations)?;
    std::fs::write(
        configurations.join("config_default"),
        "[core]\nproject = sandbox-1234\n",
    )?;
    let identity = app
        .ok("signIn", "signInResult", sign_in("gcloud", &json!({})))
        .await?;
    assert_eq!(at(&identity, "/targets/project/id"), "sandbox-1234");
    let values = app.ok("env", "envResult", json!({})).await?;
    assert_eq!(
        env_value(&values, "CLOUDSDK_ACTIVE_CONFIG_NAME").map(|value| value.0),
        Some("default")
    );
    let found = app.ok("detect", "detectResult", gcloud).await?;
    assert_eq!(at(&found, "/identity/targets/project/id"), "sandbox-1234");
    Ok(())
}

#[tokio::test]
async fn the_gcloud_method_says_what_to_run_when_gcloud_has_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");

    let mut app = App::start(&[], &google())?;
    app.configure(&state).await?;
    let error = app
        .error("signIn", sign_in("gcloud", &json!({})), "notSignedIn")
        .await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .is_some_and(|m| m.contains("gcloud init")),
        "{error}"
    );

    let bare = gcloud_root(dir.path(), None)?;
    let mut app = App::start(&[("CLOUDSDK_CONFIG", &bare)], &google())?;
    app.configure(&state).await?;
    let error = app
        .error("signIn", sign_in("gcloud", &json!({})), "notSignedIn")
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

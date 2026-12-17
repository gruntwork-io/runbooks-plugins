use runbooks_credential_google::{MAX_PAGES, MAX_PROJECTS};
use runbooks_plugin_transport::{MAX_QUOTED_CHARS, quoted};
use serde_json::{Value, json};

use crate::support::{
    App, BARE_TOKEN, CLOUD_PLATFORM, Google, Grant, NOW, SA_ACCESS_TOKEN, TestResult,
    USER_ACCESS_TOKEN, USER_ADC, USER_EMAIL, at, detect, env_value, google, rsa_key, sa_key,
    sign_in,
};

fn ids(result: &Value) -> Vec<&str> {
    result["targets"]
        .as_array()
        .map_or_default(|targets| targets.iter().filter_map(|t| t["id"].as_str()).collect())
}

#[tokio::test]
async fn targets_lists_live_projects_across_pages_up_to_the_cap() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    for n in 0..600 {
        google.project(&format!("going-{n}"), "Going", Some("DELETE_REQUESTED"));
    }
    for n in 0..600 {
        google.project(
            &format!("p-{n:03}"),
            &format!("Project {n}"),
            Some("ACTIVE"),
        );
    }
    let mut app = App::start(&[("GOOGLE_CREDENTIALS", USER_ADC)], &google)?;
    app.configure(dir.path()).await?;
    app.ok(
        "detect",
        "detectResult",
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )
    .await?;

    let listed = app
        .ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    let ids = ids(&listed);
    assert_eq!(ids.len(), MAX_PROJECTS);
    assert_eq!(
        ids.get(..3),
        Some(&["sandbox-1234", "quota-5678", "p-000"][..])
    );
    assert!(
        !ids.iter().any(|id| id.starts_with("going-")),
        "a project pending deletion was listed"
    );
    assert_eq!(google.page_sizes(), [500, 500, 500], "asks full pages");
    Ok(())
}

#[tokio::test]
async fn targets_says_more_only_when_a_live_project_is_left_out() -> TestResult {
    for (late, more) in [(0, None), (1, Some(true))] {
        let dir = tempfile::tempdir()?;
        let google = google();
        // google() holds two.
        for n in 2..MAX_PROJECTS {
            google.project(
                &format!("p-{n:03}"),
                &format!("Project {n}"),
                Some("ACTIVE"),
            );
        }
        // Past the cap, more than a page pending deletion.
        for n in 0..1500 {
            google.project(&format!("going-{n}"), "Going", Some("DELETE_REQUESTED"));
        }
        for n in 0..late {
            google.project(&format!("late-{n}"), "Late", Some("ACTIVE"));
        }
        let mut app = App::start(&[("GOOGLE_CREDENTIALS", USER_ADC)], &google)?;
        app.configure(dir.path()).await?;
        app.ok(
            "detect",
            "detectResult",
            json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
        )
        .await?;

        let listed = app
            .ok("targets", "targetsResult", json!({"level": "project"}))
            .await?;
        assert_eq!(ids(&listed).len(), MAX_PROJECTS);
        assert_eq!(
            listed.get("more"),
            more.map(Value::Bool).as_ref(),
            "{late} late live projects"
        );
    }
    Ok(())
}

#[tokio::test]
async fn targets_stops_reading_once_a_live_project_is_past_the_cap() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    // google() holds two.
    for n in 2..1600 {
        google.project(
            &format!("p-{n:04}"),
            &format!("Project {n}"),
            Some("ACTIVE"),
        );
    }
    let mut app = App::start(&[("GOOGLE_CREDENTIALS", USER_ADC)], &google)?;
    app.configure(dir.path()).await?;
    app.ok(
        "detect",
        "detectResult",
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )
    .await?;

    let listed = app
        .ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    assert_eq!(ids(&listed).len(), MAX_PROJECTS);
    assert_eq!(listed.get("more"), Some(&Value::Bool(true)));
    assert_eq!(google.page_sizes().len(), 2);
    Ok(())
}

/// A project past the cap is reached by typing its ID or number, checked as
/// a pin is. A listing replaces the names earlier ones gave.
#[tokio::test]
async fn a_typed_project_id_answers_with_that_one_project() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    for n in 0..600 {
        google.project(
            &format!("p-{n:03}"),
            &format!("Project {n}"),
            Some("ACTIVE"),
        );
    }
    google
        .number("415104041262", "p-598")
        .deny("locked-zz1", USER_ACCESS_TOKEN)
        .invalid("invalid-zz2");
    let mut app = App::start(&[("GOOGLE_CREDENTIALS", USER_ADC)], &google)?;
    app.configure(dir.path()).await?;
    app.ok(
        "detect",
        "detectResult",
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )
    .await?;
    let typed = |typed: &str| json!({"level": "project", "typed": typed});

    let listed = app
        .ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    assert!(!ids(&listed).contains(&"p-599"));
    let found = app.ok("targets", "targetsResult", typed(" p-599 ")).await?;
    assert_eq!(
        found,
        json!({"targets": [{"id": "p-599", "name": "Project 599"}]})
    );
    let identity = app
        .ok(
            "select",
            "selectResult",
            json!({"targets": {"project": "p-599"}}),
        )
        .await?;
    assert_eq!(at(&identity, "/targets/project/name"), "Project 599");
    app.ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    let identity = app
        .ok(
            "select",
            "selectResult",
            json!({"targets": {"project": "p-599"}}),
        )
        .await?;
    assert_eq!(at(&identity, "/targets/project/name"), "p-599");

    let numbered = app
        .ok("targets", "targetsResult", typed("415104041262"))
        .await?;
    assert_eq!(
        numbered,
        json!({"targets": [{"id": "p-598", "name": "Project 598"}]})
    );
    // An API that can't answer doesn't stop a typed project.
    for unknown in ["unknown-0002", "example.com:legacy-1"] {
        let answered = app.ok("targets", "targetsResult", typed(unknown)).await?;
        assert_eq!(
            answered,
            json!({"targets": [{"id": unknown, "name": unknown}]})
        );
    }

    let parts = [
        quoted(USER_EMAIL, MAX_QUOTED_CHARS),
        "my-project-123456".to_owned(),
    ];
    for refused in [
        "locked-zz1",
        "invalid-zz2",
        "zz\n3",
        "zz\t4",
        "zz 5",
        "zz\u{1b}6",
        "zz\u{202e}7",
        "zz\u{200b}8",
        "zz\u{e9}9",
        ".",
        "..",
        " ",
    ] {
        let error = app
            .error("targets", typed(refused), "invalidParams")
            .await?;
        let message = at(&error, "/message");
        let message = message.as_str().ok_or("no message")?;
        assert!(
            parts.iter().all(|part| message.contains(part)) && !message.contains("zz"),
            "{refused:?}: {message}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn targets_stops_at_the_page_cap_when_pages_never_end() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.endless();
    let mut app = App::start(&[("GOOGLE_CREDENTIALS", USER_ADC)], &google)?;
    app.configure(dir.path()).await?;
    app.ok(
        "detect",
        "detectResult",
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )
    .await?;

    let error = app
        .error("targets", json!({"level": "project"}), "internal")
        .await?;
    assert_eq!(
        at(&error, "/message"),
        format!("searchProjects kept paging past {MAX_PAGES} pages")
    );
    assert_eq!(google.page_sizes().len(), MAX_PAGES);
    Ok(())
}

#[tokio::test]
async fn select_names_a_listed_project_and_env_follows_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut app = App::start(&[], &google())?;
    app.configure(dir.path()).await?;
    app.ok(
        "signIn",
        "signInResult",
        sign_in("service_account", &json!({"key": sa_key(&rsa_key()?)})),
    )
    .await?;
    app.ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;

    let identity = app
        .ok(
            "select",
            "selectResult",
            json!({"targets": {"project": "quota-5678"}}),
        )
        .await?;
    assert_eq!(
        at(&identity, "/targets/project"),
        json!({"id": "quota-5678", "name": "Quota"})
    );
    let env = app.ok("env", "envResult", json!({})).await?;
    assert_eq!(
        env_value(&env, "CLOUDSDK_CORE_PROJECT").map(|v| v.0),
        Some("quota-5678")
    );

    // An unlisted project is still selectable: a service account often can't list.
    let identity = app
        .ok(
            "select",
            "selectResult",
            json!({"targets": {"project": "typed-0001"}}),
        )
        .await?;
    assert_eq!(
        at(&identity, "/targets/project"),
        json!({"id": "typed-0001", "name": "typed-0001"})
    );
    Ok(())
}

/// A selected project is output by the raw name targets listed: empty, never
/// its ID, when it listed none or never listed the project. It is shown
/// without control characters, or by its ID when that leaves nothing.
#[tokio::test]
async fn a_project_is_shown_clean_and_output_raw() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.project("nameless-1", "", None);
    google.project("escape-1", "Red\u{1b}[31m", None);
    google.project("control-1", "\u{1b}", None);
    let mut app = App::start(&[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN)], &google)?;
    app.configure(dir.path()).await?;
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    let listed = app
        .ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    let escaped = json!({"id": "escape-1", "name": "Red[31m"});
    assert!(
        at(&listed, "/targets")
            .as_array()
            .is_some_and(|targets| targets.contains(&escaped)),
        "{listed}"
    );
    for (project, shown, output) in [
        ("quota-5678", "Quota", "Quota"),
        ("nameless-1", "nameless-1", ""),
        ("escape-1", "Red[31m", "Red\u{1b}[31m"),
        ("control-1", "control-1", "\u{1b}"),
        ("typed-0001", "typed-0001", ""),
    ] {
        let select = json!({"targets": {"project": project}});
        let identity = app.ok("select", "selectResult", select).await?;
        assert_eq!(at(&identity, "/targets/project/name"), shown, "{project}");
        let env = app.ok("env", "envResult", json!({})).await?;
        assert_eq!(
            env_value(&env, "GOOGLE_CLOUD_PROJECT_NAME").map(|v| v.0),
            Some(output),
            "{project}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_pinned_project_cannot_be_changed_or_reached_without_access() -> TestResult {
    let dir = tempfile::tempdir()?;
    let google = google();
    google.deny("locked-9999", SA_ACCESS_TOKEN);
    let mut app = App::start(&[], &google)?;
    app.configure(dir.path()).await?;

    let key = sa_key(&rsa_key()?);
    let pinned = |project: &str| json!({"method": "service_account", "fields": {"key": key}, "pins": {"project": project}, "requirements": []});
    app.error("signIn", pinned("locked-9999"), "pinMismatch")
        .await?;
    // An API that can't answer doesn't stop a pinned project.
    let identity = app
        .ok("signIn", "signInResult", pinned("unknown-0002"))
        .await?;
    assert_eq!(at(&identity, "/targets/project/id"), "unknown-0002");

    app.error(
        "select",
        json!({"targets": {"project": "sandbox-1234"}}),
        "pinMismatch",
    )
    .await?;
    app.error(
        "select",
        json!({"targets": {"project": null}}),
        "pinMismatch",
    )
    .await?;
    let same = app
        .ok(
            "select",
            "selectResult",
            json!({"targets": {"project": "unknown-0002"}}),
        )
        .await?;
    assert_eq!(at(&same, "/targets/project/id"), "unknown-0002");
    Ok(())
}

/// A pinned or selected project ID and the principal reach a message quoted
/// and cut, whatever the principal holds.
#[tokio::test]
async fn a_pin_and_the_principal_are_shown_escaped_and_cut() -> TestResult {
    let dir = tempfile::tempdir()?;
    let hostile = |tail: &str| format!("\u{1b}[2J\n\u{202e}{}", tail.repeat(5000));
    // A project ID holds at most 256 visible ASCII characters; escaping
    // `"\` takes these past the cut.
    let long = |tail: &str| format!("\"\\{}", tail.repeat(254));
    let (pinned, selected) = (long("p"), long("s"));
    let principal: &'static str = format!("{}@example.com", hostile("e")).leak();
    let google = google();
    google
        .grant(
            "jwt",
            Ok(Grant {
                access_token: SA_ACCESS_TOKEN,
                email: Some(principal),
                scopes: &[CLOUD_PLATFORM],
                expires_at: Some(NOW + 3600),
            }),
        )
        .deny(&pinned, SA_ACCESS_TOKEN)
        .deny("locked-9999", SA_ACCESS_TOKEN);
    let key = sa_key(&rsa_key()?);
    let env = [
        ("GOOGLE_CREDENTIALS", key.as_str()),
        ("GOOGLE_CLOUD_PROJECT", "locked-9999"),
    ];
    let mut app = App::start(&env, &google)?;
    app.configure(dir.path()).await?;
    let signed_in = |pins: Value| json!({"method": "service_account", "fields": {"key": key}, "pins": pins, "requirements": []});
    let shown = |text: &str| quoted(text, MAX_QUOTED_CHARS);
    assert!(shown(&pinned).ends_with("…\""), "{}", shown(&pinned));

    let mut messages = Vec::new();
    let refused = app
        .error(
            "signIn",
            signed_in(json!({"project": pinned})),
            "pinMismatch",
        )
        .await?;
    messages.push((
        at(&refused, "/message"),
        vec![shown(&pinned), shown(principal)],
    ));
    let warned = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    messages.push((
        at(&warned, "/identity/warnings/0/message"),
        vec![shown(principal)],
    ));
    app.ok(
        "signIn",
        "signInResult",
        signed_in(json!({"project": long("k")})),
    )
    .await?;
    let other = json!({"targets": {"project": selected}});
    let mismatched = app.error("select", other, "pinMismatch").await?;
    messages.push((
        at(&mismatched, "/message"),
        vec![shown(&long("k")), shown(&selected)],
    ));
    let none = json!({"targets": {"project": null}});
    let unchosen = app.error("select", none, "pinMismatch").await?;
    messages.push((at(&unchosen, "/message"), vec![shown(&long("k"))]));

    let unshown: Vec<String> = messages
        .iter()
        .filter(|(message, parts)| {
            message.as_str().is_none_or(|message| {
                message.len() > 1024 || !parts.iter().all(|part| message.contains(part))
            })
        })
        .map(|(message, _)| message.to_string().chars().take(200).collect())
        .collect();
    assert!(unshown.is_empty(), "{unshown:#?}");
    Ok(())
}

#[tokio::test]
async fn targets_and_select_check_their_level_and_the_sign_in() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut app = App::start(&[], &Google::default())?;
    app.configure(dir.path()).await?;
    app.error("targets", json!({"level": "project"}), "notSignedIn")
        .await?;
    app.error(
        "select",
        json!({"targets": {"project": "p"}}),
        "notSignedIn",
    )
    .await?;
    app.error("targets", json!({"level": "account"}), "invalidParams")
        .await?;
    app.error(
        "select",
        json!({"targets": {"account": "1"}}),
        "invalidParams",
    )
    .await?;
    app.error("select", json!({"targets": {}}), "invalidParams")
        .await?;
    Ok(())
}

/// Someone with no Google Cloud project still runs the block: env answers
/// the login without project variables, before a project is chosen and once
/// none is. None is chosen with null, not an empty ID, `.` or `..`. A
/// project chosen after none, or none after a project, wins.
#[tokio::test]
async fn a_login_runs_with_no_project() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut app = App::start(&[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN)], &google())?;
    let offered = app.configure(dir.path()).await?;
    assert_eq!(at(&offered, "/levels/0/optional"), true);
    let found = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    assert_eq!(at(&found, "/identity/targets"), json!({}));
    let project_vars = [
        "GOOGLE_CLOUD_PROJECT",
        "CLOUDSDK_CORE_PROJECT",
        "GOOGLE_PROJECT",
    ];
    let project = |env: &Value| {
        assert!(
            env_value(env, "GOOGLE_OAUTH_ACCESS_TOKEN").is_some(),
            "{env}"
        );
        project_vars.map(|name| env_value(env, name).map(|value| value.0.to_owned()))
    };
    let env = app.ok("env", "envResult", json!({})).await?;
    assert_eq!(project(&env), [None, None, None]);

    for refused in ["", ".", ".."] {
        let select = json!({"targets": {"project": refused}});
        app.error("select", select, "invalidParams").await?;
    }
    let scoped = json!({"targets": {"project": "example.com:proj"}});
    let identity = app.ok("select", "selectResult", scoped).await?;
    assert_eq!(at(&identity, "/targets/project/id"), "example.com:proj");
    let chosen = Some("sandbox-1234".to_owned());
    for (choice, expected) in [
        (None, [None, None, None]),
        (
            Some("sandbox-1234"),
            [chosen.clone(), chosen.clone(), chosen],
        ),
        (None, [None, None, None]),
    ] {
        let select = json!({"targets": {"project": choice}});
        let identity = app.ok("select", "selectResult", select).await?;
        assert_eq!(at(&identity, "/targets/project/id").as_str(), choice);
        assert!(at(&identity, "/targets").get("project").is_some());
        let env = app.ok("env", "envResult", json!({})).await?;
        assert_eq!(project(&env), expected, "{choice:?}");
    }
    Ok(())
}

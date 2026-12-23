use std::error::Error;
use std::path::Path;
use std::{fs, future, io};

use runbooks_plugin_protocol::PROTOCOL_VERSION;
use runbooks_plugin_protocol::credential::{DetectParams, ErrorKind, Requirement, Source};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};

use super::cases::{CASES, Case};
use super::{Failure, Failures, Plugin, check, check_with};

type TestResult = Result<(), Box<dyn Error>>;

/// The rule the fake breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    Breaks(Case),
    KeepsRunning,
    RepeatsFields,
}

fn keeps(fault: Fault, case: Case) -> bool {
    fault != Fault::Breaks(case)
}

/// A plugin over in-memory pipes that keeps every rule but `fault`'s.
fn fake(fault: Fault, dir: &Path) -> Plugin {
    let (input, fake_input) = duplex(64 * 1024);
    let (fake_output, output) = duplex(64 * 1024);
    let answering = tokio::spawn(answer_lines(fault, fake_input, fake_output));
    let exited = async move { answering.await.map_err(io::Error::other)? };
    Plugin::new(Box::new(input), Box::new(output), Box::pin(exited), dir)
}

async fn answer_lines(
    fault: Fault,
    input: DuplexStream,
    mut output: DuplexStream,
) -> io::Result<()> {
    let mut lines = BufReader::new(input).lines();
    let mut configured = None;
    while let Some(line) = lines.next_line().await? {
        let request: Value = serde_json::from_str(&line)?;
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let fields = request.pointer("/params/fields");
        let message = match fields {
            Some(fields) if fault == Fault::RepeatsFields => fields.to_string(),
            Some(_) | None => "fake".to_owned(),
        };
        let response = match answer(fault, &mut configured, &request) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(kind) => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32000, "message": message, "data": {"kind": kind},
            }}),
        };
        output.write_all(format!("{response}\n").as_bytes()).await?;
    }
    if fault == Fault::KeepsRunning {
        future::pending::<()>().await;
    }
    Ok(())
}

/// `configured` holds the params of the first `configure` to succeed.
fn answer(
    fault: Fault,
    configured: &mut Option<Value>,
    request: &Value,
) -> Result<Value, ErrorKind> {
    let method = request.get("method").and_then(Value::as_str);
    let params = request.get("params").unwrap_or(&Value::Null);
    if method == Some("configure") {
        let version_rule = if configured.is_some() {
            Case::ConfigureAnotherProtocolVersion
        } else {
            Case::AnotherProtocolVersion
        };
        if params.pointer("/protocolVersion").and_then(Value::as_str) != Some(PROTOCOL_VERSION)
            && keeps(fault, version_rule)
        {
            return Err(ErrorKind::UnsupportedProtocolVersion);
        }
        configure(fault, params)?;
        match configured {
            Some(first) if first != params && keeps(fault, Case::ConfigureElsewhere) => {
                return Err(ErrorKind::InvalidParams);
            }
            Some(_) if !keeps(fault, Case::ConfigureAgain) => return Err(ErrorKind::InvalidParams),
            Some(_) => {}
            None => *configured = Some(params.clone()),
        }
        return Ok(configure_result());
    }
    if configured.is_none() && keeps(fault, Case::BeforeConfigure) {
        return Err(ErrorKind::NotConfigured);
    }
    let text = |pointer| params.pointer(pointer).and_then(Value::as_str);
    let names = |pointer| {
        params
            .pointer(pointer)
            .and_then(Value::as_object)
            .map_or_else(Vec::new, |object| {
                object.keys().map(String::as_str).collect()
            })
    };
    let undeclared = |levels: Vec<&str>| levels.iter().any(|level| !LEVELS.contains(level));
    match method {
        Some("signIn")
            if text("/method") != Some("key") && keeps(fault, Case::UnknownSignInMethod) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("signIn")
            if text("/method") == Some("key")
                && !names("/fields").is_empty()
                && keeps(fault, Case::UnknownSignInField) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("detect" | "signIn")
            if undeclared(names("/pins")) && keeps(fault, Case::UndeclaredLevel) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("targets")
            if undeclared(text("/level").into_iter().collect())
                && keeps(fault, Case::UndeclaredLevel) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("targets")
            if params.get("typed").is_some() && keeps(fault, Case::LevelWithoutTyped) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("select") if names("/targets").is_empty() && keeps(fault, Case::EmptySelect) => {
            Err(ErrorKind::InvalidParams)
        }
        Some("select") if undeclared(names("/targets")) && keeps(fault, Case::UndeclaredLevel) => {
            Err(ErrorKind::InvalidParams)
        }
        Some("select")
            if params
                .pointer("/targets/tenant")
                .is_some_and(Value::is_null)
                && keeps(fault, Case::NullAtRequiredLevel) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("detect") => detect(fault, params),
        Some("reach" | "signInTo")
            if text("/level") != Some("tenant") && keeps(fault, Case::LevelWithoutReach) =>
        {
            Err(ErrorKind::InvalidParams)
        }
        Some("choices") if keeps(fault, Case::UndeclaredChoiceList) => {
            Err(ErrorKind::InvalidParams)
        }
        Some("env") if !keeps(fault, Case::EnvBeforeSignIn) => Ok(json!({})),
        Some("signOut") if keeps(fault, Case::SignOutBeforeSignIn) => Ok(json!({})),
        _ => Err(ErrorKind::NotSignedIn),
    }
}

fn configure(fault: Fault, params: &Value) -> Result<(), ErrorKind> {
    let object = |pointer| params.pointer(pointer).and_then(Value::as_object);
    let zero = object("/callTimeoutsMillis")
        .is_some_and(|limits| limits.values().any(|limit| limit.as_u64() == Some(0)));
    let settings = object("/settings").is_some_and(|settings| !settings.is_empty());
    let text = |pointer| params.pointer(pointer).and_then(Value::as_str);
    let relative = !text("/stateDir").is_some_and(|dir| Path::new(dir).is_absolute());
    let unusable = text("/proxy").is_some_and(|proxy| {
        let authority = ["http://", "https://"]
            .iter()
            .find_map(|scheme| proxy.strip_prefix(scheme));
        !authority.is_some_and(|authority| {
            let (host, port) = authority.split_once(':').unwrap_or((authority, "80"));
            !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
                && port.parse::<u16>().is_ok()
        })
    });
    let ca_bundle = text("/caBundleFile");
    if (zero && keeps(fault, Case::ZeroCallTimeout))
        || (settings && keeps(fault, Case::UnknownSetting))
        || (relative && keeps(fault, Case::RelativeStateDir))
        || (unusable && keeps(fault, Case::UnusableProxy))
        || ca_bundle.is_some_and(|path| !ca_bundle_accepted(fault, Path::new(path)))
    {
        return Err(ErrorKind::InvalidParams);
    }
    Ok(())
}

fn ca_bundle_accepted(fault: Fault, path: &Path) -> bool {
    match fs::metadata(path) {
        Err(_missing) => !keeps(fault, Case::MissingCaBundle),
        Ok(found) if found.is_dir() => !keeps(fault, Case::CaBundleDirectory),
        Ok(_file) => {
            fs::read_to_string(path).is_ok_and(|pem| pem.contains("-----BEGIN CERTIFICATE-----"))
                || !keeps(fault, Case::CaBundleWithoutCertificate)
        }
    }
}

fn detect(fault: Fault, params: &Value) -> Result<Value, ErrorKind> {
    let params: DetectParams =
        serde_json::from_value(params.clone()).map_err(|_malformed| ErrorKind::InvalidParams)?;
    let unknown_source = params
        .sources
        .iter()
        .any(|source| matches!(source, Source::Named { name } if name != "cli"));
    let undeclared = params
        .requirements
        .iter()
        .any(|requirement| matches!(requirement, Requirement::Roles { .. }));
    if (unknown_source && keeps(fault, Case::UnknownNamedSource))
        || (undeclared && keeps(fault, Case::UndeclaredRequirementKind))
    {
        return Err(ErrorKind::InvalidParams);
    }
    Ok(json!({"found": false}))
}

/// The levels [`configure_result`] declares.
const LEVELS: [&str; 2] = ["tenant", "project"];

fn configure_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "driverVersion": "0",
        "methods": [{"name": "key", "label": "Key", "fields": []}],
        "levels": [
            {"name": LEVELS[0], "label": "Tenant", "chosen": "afterSignIn", "reach": true},
            {"name": LEVELS[1], "label": "Project", "chosen": "afterSignIn", "optional": true},
        ],
        "sources": ["cli"],
        "requirements": ["scopes"],
        "names": [],
    })
}

async fn check_fake(fault: Fault) -> Result<(), Failures> {
    check_with(|dir| Ok(fake(fault, dir))).await
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_keeps_every_rule_passes() -> Result<(), Failures> {
    check_fake(Fault::None).await
}

#[tokio::test(start_paused = true)]
async fn each_broken_rule_fails_its_own_case_and_no_other() {
    for case in CASES {
        let failed: Vec<Case> = match check_fake(Fault::Breaks(case)).await {
            Ok(()) => Vec::new(),
            Err(failures) => failures.0.iter().map(|(failed, _)| *failed).collect(),
        };
        assert_eq!(failed, [case]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_outlives_its_input_fails_every_case() -> TestResult {
    let Err(failures) = check_fake(Fault::KeepsRunning).await else {
        return Err("a plugin that kept running passed".into());
    };
    let kept: Vec<Case> = failures
        .0
        .iter()
        .filter(|(_, failure)| matches!(failure, Failure::KeptRunning))
        .map(|(case, _)| *case)
        .collect();
    assert_eq!(kept, CASES);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_repeats_a_sign_in_field_fails_each_case_that_sends_one() -> TestResult {
    let Err(failures) = check_fake(Fault::RepeatsFields).await else {
        return Err("a plugin that repeated a sign-in field passed".into());
    };
    let failed: Vec<(Case, bool)> = failures
        .0
        .iter()
        .map(|(case, failure)| (*case, matches!(failure, Failure::RepeatsSecret { .. })))
        .collect();
    assert_eq!(
        failed,
        [
            (Case::BeforeConfigure, true),
            (Case::UnknownSignInMethod, true),
            (Case::UnknownSignInField, true)
        ]
    );
    Ok(())
}

/// The paused clock runs out each wait in virtual time, so this shows only
/// that `check` stops waiting for its warm-up, not how the binary ends.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn check_stops_waiting_for_a_warm_up_that_never_ends() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let binary = dir.path().join("plugin");
    fs::write(&binary, "#!/bin/sh\nexec /bin/sleep 1000\n")?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
    if check(&binary).await.is_ok() {
        return Err("a binary that never ends passed".into());
    }
    Ok(())
}

#[tokio::test]
async fn a_binary_that_cannot_start_fails_every_case() -> TestResult {
    let dir = tempfile::tempdir()?;
    let Err(failures) = check(&dir.path().join("missing")).await else {
        return Err("a missing binary passed".into());
    };
    let failed: Vec<Case> = failures
        .0
        .iter()
        .filter(|(_, failure)| matches!(failure, Failure::Io(_)))
        .map(|(case, _)| *case)
        .collect();
    assert_eq!(failed, CASES);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_failure_shows_its_case_the_request_and_what_was_expected() -> TestResult {
    let Err(failures) = check_fake(Fault::Breaks(Case::UnknownSetting)).await else {
        return Err("a plugin that took an unknown setting passed".into());
    };
    let shown = failures.to_string();
    assert_eq!(format!("{failures:?}"), shown);
    for part in ["UnknownSetting", "noSuchSetting", "invalidParams"] {
        assert!(shown.contains(part), "{shown}");
    }
    Ok(())
}

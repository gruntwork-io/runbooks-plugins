//! Drives the loop as the app would, over in-memory pipes, and checks every
//! line the plugin writes against the protocol schema.

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::future::{self, Future};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jsonschema::{Draft, Registry, Validator};
use runbooks_plugin_protocol::credential::{
    Choice, ChoicesParams, ChoicesResult, ConfigureParams, ConfigureResult, DetectParams,
    DetectResult, EnvResult, ErrorKind, Field, Identity, IdentityKind, Level, LevelChosen,
    LevelTyped, Method, ReachParams, ReachResult, Requirement, SelectParams, SelectResult,
    SignInParams, SignInResult, SignInToParams, SignInToResult, SignOutResult, Target,
    TargetsParams, TargetsResult,
};
use runbooks_plugin_protocol::{MaxChars, PROTOCOL_VERSION, TooLong};
use runbooks_plugin_transport::{
    CredentialPlugin, MAX_LINE_BYTES, PluginError, Prompts, ServeError, read_ca_bundle, serve,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, duplex};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

type TestResult = Result<(), Box<dyn Error>>;

/// Longer than any answer takes on a loaded runner; a hang fails the test.
const WAIT: Duration = Duration::from_secs(10);

// The app's side.

const SCHEMAS: [&str; 2] = ["base.schema.json", "credential.schema.json"];
const ROOT: &str = "json-schema:///";

fn validator(schema: &Value) -> Result<Validator, Box<dyn Error>> {
    let mut registry = Registry::new();
    for file in SCHEMAS {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schema")
            .join(file);
        let contents: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
        registry = registry.add(format!("{ROOT}{file}"), contents)?;
    }
    let registry = registry.prepare()?;
    Ok(jsonschema::options()
        .with_draft(Draft::Draft202012)
        .with_registry(&registry)
        .should_validate_formats(true)
        .build(schema)?)
}

fn assert_valid(def: &str, value: &Value) -> TestResult {
    validator(&json!({ "$ref": format!("{ROOT}{def}") }))?
        .validate(value)
        .map_err(|e| format!("{def}: {e} in {value}"))?;
    Ok(())
}

/// The member of `value` at JSON Pointer `pointer`, or `null` if there is none.
fn at(value: &Value, pointer: &str) -> Value {
    value.pointer(pointer).cloned().unwrap_or(Value::Null)
}

/// Asserts `response` is an error answering `id`, with `code` and `kind`.
fn assert_error(response: &Value, id: &Value, code: i64, kind: &str) {
    assert_eq!(at(response, "/id"), *id, "{response}");
    assert_eq!(at(response, "/error/code"), code, "{response}");
    assert_eq!(at(response, "/error/data/kind"), kind, "{response}");
}

/// The app: it writes the plugin's input and reads its output.
struct App {
    stdin: Option<DuplexStream>,
    stdout: Lines<BufReader<DuplexStream>>,
    serve: JoinHandle<Result<(), ServeError>>,
    /// What every line the plugin writes must be.
    message: Validator,
}

impl App {
    fn start(plugin: Fake) -> Result<Self, Box<dyn Error>> {
        let (stdin, plugin_stdin) = duplex(64 * 1024);
        let (plugin_stdout, stdout) = duplex(64 * 1024);
        let message = json!({ "oneOf": [
            { "$ref": format!("{ROOT}base.schema.json#/$defs/resultResponse") },
            { "$ref": format!("{ROOT}base.schema.json#/$defs/errorResponse") },
            { "$ref": format!("{ROOT}base.schema.json#/$defs/notification") },
        ]});
        Ok(Self {
            stdin: Some(stdin),
            stdout: BufReader::new(stdout).lines(),
            serve: tokio::spawn(serve(plugin, plugin_stdin, plugin_stdout)),
            message: validator(&message)?,
        })
    }

    async fn send(&mut self, line: &[u8]) -> TestResult {
        let stdin = self.stdin.as_mut().ok_or("the plugin's input is closed")?;
        stdin.write_all(line).await?;
        stdin.write_all(b"\n").await?;
        Ok(())
    }

    async fn request(&mut self, id: Value, method: &str, params: Value) -> TestResult {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send(request.to_string().as_bytes()).await
    }

    /// The plugin's next line: a response or a notification, valid for the schema.
    async fn receive(&mut self) -> Result<Value, Box<dyn Error>> {
        let line = timeout(WAIT, self.stdout.next_line())
            .await??
            .ok_or("the plugin's output ended")?;
        let message: Value = serde_json::from_str(&line)?;
        self.message
            .validate(&message)
            .map_err(|e| format!("{line}: {e}"))?;
        Ok(message)
    }

    async fn call(
        &mut self,
        id: Value,
        method: &str,
        params: Value,
    ) -> Result<Value, Box<dyn Error>> {
        self.request(id, method, params).await?;
        self.receive().await
    }

    async fn configure(&mut self) -> TestResult {
        self.configure_with(&runbooks_limits()).await
    }

    async fn configure_with(&mut self, limits: &Value) -> TestResult {
        let params = configure_params(PROTOCOL_VERSION, CALLER, limits);
        let response = self.call(json!(0), "configure", params).await?;
        assert_eq!(
            at(&response, "/result/protocolVersion"),
            PROTOCOL_VERSION,
            "{response}"
        );
        Ok(())
    }

    /// Closes the plugin's input, and waits for `serve` to return.
    async fn close(
        mut self,
    ) -> Result<(Result<(), ServeError>, Lines<BufReader<DuplexStream>>), Box<dyn Error>> {
        self.stdin = None;
        let served = timeout(WAIT, self.serve).await??;
        Ok((served, self.stdout))
    }
}

const CALLER: &str = "runbooks/0.31.0";

/// A caller whose `configure` the fake never finishes.
const HANGING_CALLER: &str = "runbooks/hangs";

fn configure_params(protocol_version: &str, caller: &str, limits: &Value) -> Value {
    let state_dir = std::env::temp_dir().join("block-1");
    json!({"protocolVersion": protocol_version, "caller": caller, "stateDir": state_dir, "callTimeoutsMillis": limits})
}

/// What Runbooks sends in `callTimeoutsMillis`.
fn runbooks_limits() -> Value {
    json!({"configure": 30_000, "detect": 120_000, "targets": 120_000, "select": 120_000, "env": 120_000, "signOut": 60_000, "signIn": 900_000})
}

fn detect_params() -> Value {
    json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []})
}

fn sign_in_params() -> Value {
    json!({"method": "sso", "fields": {"startUrl": "https://example.awsapps.com/start"}, "pins": {}, "requirements": []})
}

// The plugin's side.

/// A plugin whose sign-in prompts, then waits until the test releases it.
#[derive(Default)]
struct Fake {
    release: Arc<Notify>,
    /// Sign-ins whose future was dropped before it finished.
    cancelled: Arc<AtomicUsize>,
    /// How long the name of level [`PADDED`]'s target is.
    padding: Arc<AtomicUsize>,
    /// The configures the fake was called for.
    configures: Arc<AtomicUsize>,
    /// The choice lists its configure declares.
    choice_lists: Vec<MaxChars<64>>,
    /// How many choices each sign-in field offers.
    field_choices: usize,
}

/// A fake whose configure declares `lists`.
fn listing(lists: &[&str]) -> Result<Fake, TooLong> {
    Ok(Fake {
        choice_lists: lists
            .iter()
            .map(|list| MaxChars::try_from((*list).to_owned()))
            .collect::<Result<_, _>>()?,
        ..Fake::default()
    })
}

/// A choice list the fake answers only once the test releases it.
const SLOW_LIST: &str = "slow";

/// A choice list of 1000 choices.
const FULL_LIST: &str = "full";

/// A choice list of 1001 choices.
const OVERFULL_LIST: &str = "overfull";

/// `count` choices, each the same region.
fn regions(count: usize) -> Vec<Choice> {
    let region = Choice {
        detail: None,
        label: "US East (N. Virginia)".to_owned(),
        unavailable: None,
        value: "us-east-1".to_owned(),
    };
    vec![region; count]
}

/// A level whose one target's name is as long as [`Fake::padding`] says.
const PADDED: &str = "padded";

/// A sign-in method whose prompt is longer than a line may be.
const OVERSIZED_PROMPT: &str = "oversized";

/// A level whose targets fail with a message longer than a line may be.
const OVERSIZED_ERROR: &str = "oversized";

/// A level where the person may choose no target.
const OPTIONAL: &str = "subscription";

/// A level where the person may type a target.
const TYPED: &str = "host";

/// The level that offers `reach` and `signInTo`.
const REACH: &str = "tenant";

struct CountIfCancelled {
    cancelled: Arc<AtomicUsize>,
    finished: bool,
}

impl Drop for CountIfCancelled {
    fn drop(&mut self) {
        if !self.finished {
            self.cancelled.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn identity(method: &str) -> Identity {
    Identity {
        expires_at: None,
        kind: IdentityKind::Role,
        method: method.to_owned(),
        principal: "arn:aws:sts::123456789012:assumed-role/dev/someone".to_owned(),
        targets: HashMap::new(),
        warnings: Vec::new(),
    }
}

impl CredentialPlugin for Fake {
    async fn configure(&self, params: ConfigureParams) -> Result<ConfigureResult, PluginError> {
        self.configures.fetch_add(1, Ordering::SeqCst);
        if params.caller == HANGING_CALLER {
            self.release.notified().await;
        }
        if let Some(path) = &params.ca_bundle_file {
            read_ca_bundle(Path::new(path)).await?;
        }
        let level = |name: &str| Level {
            chosen: LevelChosen::AfterSignIn,
            label: name.to_owned(),
            name: name.to_owned(),
            optional: None,
            reach: None,
            typed: None,
        };
        let method = |name: &str, fields: &[&str]| Method {
            fields: fields
                .iter()
                .map(|field| Field {
                    choices: regions(self.field_choices),
                    label: (*field).to_owned(),
                    name: (*field).to_owned(),
                    required: false,
                    secret: false,
                })
                .collect(),
            label: name.to_owned(),
            name: name.to_owned(),
            one_of: Vec::new(),
            unavailable: None,
        };
        Ok(ConfigureResult {
            choice_lists: self.choice_lists.clone(),
            cloud: None,
            driver_version: "0.0.0".to_owned(),
            levels: vec![
                level("account"),
                level("project"),
                level(PADDED),
                level(OVERSIZED_ERROR),
                level("panic"),
                Level {
                    optional: Some(true),
                    ..level(OPTIONAL)
                },
                Level {
                    typed: Some(LevelTyped {
                        label: "Other host".to_owned(),
                        placeholder: None,
                    }),
                    ..level(TYPED)
                },
                Level {
                    reach: Some(true),
                    ..level(REACH)
                },
            ],
            methods: vec![method("sso", &["startUrl"]), method(OVERSIZED_PROMPT, &[])],
            names: Vec::new(),
            protocol_version: PROTOCOL_VERSION.to_owned(),
            requirements: Vec::new(),
            sources: Vec::new(),
        })
    }

    fn detect(
        &self,
        _params: DetectParams,
    ) -> impl Future<Output = Result<DetectResult, PluginError>> + Send {
        future::ready(Ok(DetectResult::not_found()))
    }

    async fn sign_in(
        &self,
        params: SignInParams,
        prompts: Prompts,
    ) -> Result<SignInResult, PluginError> {
        let mut guard = CountIfCancelled {
            cancelled: Arc::clone(&self.cancelled),
            finished: false,
        };
        let url = if params.method == OVERSIZED_PROMPT {
            "x".repeat(MAX_LINE_BYTES)
        } else {
            "https://device.sso.us-east-1.amazonaws.com/".to_owned()
        };
        prompts.open_url(url, Some("ABCD-EFGH".to_owned())).await?;
        self.release.notified().await;
        guard.finished = true;
        Ok(SignInResult(identity(&params.method)))
    }

    fn targets(
        &self,
        params: TargetsParams,
    ) -> impl Future<Output = Result<TargetsResult, PluginError>> + Send {
        assert_ne!(params.level, "panic", "the test asked targets to panic");
        if params.level == OVERSIZED_ERROR {
            return future::ready(Err(PluginError::new(
                ErrorKind::Network,
                "x".repeat(MAX_LINE_BYTES),
            )));
        }
        let name = if params.level == PADDED {
            "x".repeat(self.padding.load(Ordering::SeqCst))
        } else {
            params.level.clone()
        };
        future::ready(Ok(TargetsResult {
            more: None,
            targets: vec![Target {
                id: params.level,
                name,
            }],
        }))
    }

    fn select(
        &self,
        _params: SelectParams,
    ) -> impl Future<Output = Result<SelectResult, PluginError>> + Send {
        future::ready(Err(PluginError::requirement_not_met(
            vec![Requirement::Scopes {
                scopes: vec!["https://www.googleapis.com/auth/cloud-platform".to_owned()],
            }],
            "the credential lacks a scope",
        )
        .context("GOOGLE_CREDENTIALS")))
    }

    fn env(&self) -> impl Future<Output = Result<EnvResult, PluginError>> + Send {
        future::ready(Ok(EnvResult {
            expires_at: None,
            values: Vec::new(),
        }))
    }

    fn sign_out(&self) -> impl Future<Output = Result<SignOutResult, PluginError>> + Send {
        future::ready(Ok(SignOutResult(Map::new())))
    }

    fn reach(
        &self,
        _params: ReachParams,
    ) -> impl Future<Output = Result<ReachResult, PluginError>> + Send {
        future::ready(Ok(ReachResult {
            targets: Vec::new(),
        }))
    }

    fn sign_in_to(
        &self,
        _params: SignInToParams,
        _prompts: Prompts,
    ) -> impl Future<Output = Result<SignInToResult, PluginError>> + Send {
        future::ready(Ok(SignInToResult(Map::new())))
    }

    async fn choices(&self, params: ChoicesParams) -> Result<ChoicesResult, PluginError> {
        if params.list.as_str() == SLOW_LIST {
            self.release.notified().await;
        }
        let count = match params.list.as_str() {
            FULL_LIST => 1000,
            OVERFULL_LIST => 1001,
            _ => 1,
        };
        Ok(ChoicesResult {
            choices: regions(count),
        })
    }
}

// The tests.

#[tokio::test]
async fn calls_before_configure_get_not_configured() -> TestResult {
    let mut app = App::start(Fake::default())?;
    for (id, method, params) in [
        (1, "detect", detect_params()),
        (3, "env", json!({})),
        (4, "signOut", json!({})),
        (5, "choices", json!({"list": "region"})),
    ] {
        let response = app.call(json!(id), method, params).await?;
        assert_error(&response, &json!(id), -32000, "notConfigured");
    }

    app.configure().await?;
    let response = app.call(json!(2), "detect", detect_params()).await?;
    assert_eq!(
        response,
        json!({"jsonrpc": "2.0", "id": 2, "result": {"found": false}})
    );
    Ok(())
}

#[tokio::test]
async fn an_unsupported_protocol_version_is_refused_and_configures_nothing() -> TestResult {
    let mut app = App::start(Fake::default())?;
    let response = app
        .call(
            json!(1),
            "configure",
            configure_params("2", CALLER, &runbooks_limits()),
        )
        .await?;
    assert_error(&response, &json!(1), -32000, "unsupportedProtocolVersion");

    let response = app.call(json!(2), "detect", detect_params()).await?;
    assert_error(&response, &json!(2), -32000, "notConfigured");
    Ok(())
}

#[tokio::test]
async fn a_line_that_is_not_a_request_is_answered_and_the_next_is_read() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    for (line, id, code) in [
        ("{not json", json!(null), -32700),
        ("[1, 2]", json!(null), -32600),
        (
            r#"{"jsonrpc":"2.0","method":"detect","params":{}}"#,
            json!(null),
            -32600,
        ),
        (r#"{"jsonrpc":"2.0","id":5}"#, json!(5), -32600),
        (
            r#"{"jsonrpc":"1.0","id":6,"method":"detect","params":{}}"#,
            json!(6),
            -32600,
        ),
        (
            r#"{"jsonrpc":"2.0","id":7,"method":"detect","params":[]}"#,
            json!(7),
            -32600,
        ),
    ] {
        app.send(line.as_bytes()).await?;
        assert_error(&app.receive().await?, &id, code, "invalidParams");
    }

    let response = app.call(json!(8), "detect", detect_params()).await?;
    assert_eq!(at(&response, "/result/found"), false, "{response}");
    Ok(())
}

#[tokio::test]
async fn a_line_over_the_limit_is_refused_and_the_next_is_read() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    app.send("x".repeat(MAX_LINE_BYTES + 1).as_bytes()).await?;
    assert_error(&app.receive().await?, &json!(null), -32600, "invalidParams");

    let response = app.call(json!(1), "detect", detect_params()).await?;
    assert_eq!(at(&response, "/result/found"), false, "{response}");
    Ok(())
}

#[tokio::test]
async fn an_unknown_method_is_not_found() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    let response = app.call(json!("x"), "describe", json!({})).await?;
    assert_error(&response, &json!("x"), -32601, "invalidParams");
    Ok(())
}

#[tokio::test]
async fn reach_and_sign_in_to_are_refused_at_a_level_without_reach() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    let undeclared = format!("\u{1b}\u{202e}{}", "x".repeat(400_000));
    for level in ["project", undeclared.as_str()] {
        for (id, method, params) in [
            (8, "reach", json!({"level": level, "ids": ["sandbox-1234"]})),
            (9, "signInTo", json!({"level": level, "id": "sandbox-1234"})),
        ] {
            assert_valid(
                &format!("credential.schema.json#/$defs/{method}Params"),
                &params,
            )?;
            let response = app.call(json!(id), method, params).await?;
            assert_error(&response, &json!(id), -32602, "invalidParams");
            let message = at(&response, "/error/message");
            assert!(
                message
                    .as_str()
                    .is_some_and(|message| message.len() < 200 && !message.contains("xx")),
                "{message}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_call_naming_what_configure_did_not_declare_is_invalid_params() -> TestResult {
    let mut app = App::start(listing(&["region"])?)?;
    app.configure().await?;
    let sign_in = |method: &str, fields: Value, pins: Value| json!({"method": method, "fields": fields, "pins": pins, "requirements": []});
    let undeclared = [
        (
            "detect",
            json!({"sources": [], "pins": {"noSuchLevel": "x"}, "requirements": []}),
        ),
        ("signIn", sign_in("noSuchMethod", json!({}), json!({}))),
        (
            "signIn",
            sign_in("sso", json!({"noSuchField": "x"}), json!({})),
        ),
        (
            "signIn",
            sign_in("sso", json!({}), json!({"noSuchLevel": "x"})),
        ),
        ("targets", json!({"level": "noSuchLevel"})),
        ("targets", json!({"level": "account", "typed": "x"})),
        ("select", json!({"targets": {}})),
        ("select", json!({"targets": {"noSuchLevel": "x"}})),
        ("select", json!({"targets": {"account": null}})),
        ("reach", json!({"level": "noSuchLevel", "ids": []})),
        ("signInTo", json!({"level": "noSuchLevel", "id": "x"})),
        ("choices", json!({"list": "noSuchList"})),
        ("choices", json!({"list": "account"})),
        ("choices", json!({"list": ""})),
    ];
    for (id, (method, params)) in undeclared.into_iter().enumerate() {
        let response = app.call(json!(id), method, params).await?;
        assert_error(&response, &json!(id), -32602, "invalidParams");
    }
    let many: Map<String, Value> = (0..10_000)
        .map(|n| (format!("field{n}"), json!("x")))
        .collect();
    let refused = app
        .call(json!(19), "signIn", sign_in("sso", json!(many), json!({})))
        .await?;
    assert_error(&refused, &json!(19), -32602, "invalidParams");
    assert_eq!(
        at(&refused, "/error/message"),
        "signIn: method sso has no field field0, field1, field10, field100, field1000, field1001, field1002, field1003 and 9992 more"
    );
    let unnamed = json!({"no such field": "x", "no\u{1b}field": "x"});
    let refused = app
        .call(json!(21), "signIn", sign_in("sso", unnamed, json!({})))
        .await?;
    assert_error(&refused, &json!(21), -32602, "invalidParams");
    assert_eq!(
        at(&refused, "/error/message"),
        "signIn: method sso has no field (a name that is not an identifier)"
    );
    let detect = json!({"sources": [], "pins": {"account": "x"}, "requirements": []});
    let found = app.call(json!(20), "detect", detect).await?;
    assert_eq!(at(&found, "/result/found"), false, "{found}");
    let typed = json!({"level": TYPED, "typed": "x"});
    let listed = app.call(json!(21), "targets", typed).await?;
    assert_eq!(at(&listed, "/result/targets/0/id"), TYPED, "{listed}");
    let chosen = json!({"targets": {"account": "x", OPTIONAL: null}});
    let selected = app.call(json!(22), "select", chosen).await?;
    assert_error(&selected, &json!(22), -32000, "requirementNotMet");
    let reach = json!({"level": REACH, "ids": []});
    let reached = app.call(json!(23), "reach", reach).await?;
    assert_eq!(at(&reached, "/result/targets"), json!([]), "{reached}");
    let sign_in_to = json!({"level": REACH, "id": "x"});
    let signed_in = app.call(json!(24), "signInTo", sign_in_to).await?;
    assert_eq!(at(&signed_in, "/result"), json!({}), "{signed_in}");
    let listed = app
        .call(json!(25), "choices", json!({"list": "region"}))
        .await?;
    assert_valid(
        "credential.schema.json#/$defs/choicesResult",
        &at(&listed, "/result"),
    )
}

#[tokio::test]
async fn configure_is_internal_when_a_list_name_repeats_names_a_level_or_is_empty_or_a_field_has_over_1000_choices()
-> TestResult {
    let crowded = Fake {
        field_choices: 1001,
        ..Fake::default()
    };
    for fake in [
        listing(&["region", "region"])?,
        listing(&["region", "account"])?,
        listing(&[""])?,
        crowded,
    ] {
        let mut app = App::start(fake)?;
        let params = configure_params(PROTOCOL_VERSION, CALLER, &runbooks_limits());
        let response = app.call(json!(1), "configure", params).await?;
        assert_error(&response, &json!(1), -32000, "internal");

        let response = app
            .call(json!(2), "choices", json!({"list": "region"}))
            .await?;
        assert_error(&response, &json!(2), -32000, "notConfigured");
    }
    Ok(())
}

#[tokio::test]
async fn choices_answers_up_to_1000_choices_and_more_is_internal() -> TestResult {
    let mut app = App::start(listing(&[FULL_LIST, OVERFULL_LIST])?)?;
    app.configure().await?;
    let full = app
        .call(json!(1), "choices", json!({"list": FULL_LIST}))
        .await?;
    let choices = at(&full, "/result/choices");
    assert_eq!(choices.as_array().map(Vec::len), Some(1000));
    let overfull = app
        .call(json!(2), "choices", json!({"list": OVERFULL_LIST}))
        .await?;
    assert_error(&overfull, &json!(2), -32000, "internal");
    Ok(())
}

/// The caps count characters: an astral one is four bytes and two UTF-16
/// units, and a decomposed é is two characters.
#[tokio::test]
async fn a_choices_list_or_parent_over_its_cap_is_invalid_params() -> TestResult {
    let list = "\u{1F600}".repeat(64);
    let parent = "e\u{301}".repeat(128);
    let mut app = App::start(listing(&[&list])?)?;
    app.configure().await?;
    let fits = json!({"list": list, "parent": parent});
    let listed = app.call(json!(1), "choices", fits).await?;
    assert_valid(
        "credential.schema.json#/$defs/choicesResult",
        &at(&listed, "/result"),
    )?;
    for (id, params) in [
        (2, json!({"list": format!("{list}\u{1F600}")})),
        (3, json!({"list": list, "parent": format!("{parent}e")})),
        (4, json!({"list": 5})),
        (5, json!({"parent": "us-east-1"})),
    ] {
        let response = app.call(json!(id), "choices", params).await?;
        assert_error(&response, &json!(id), -32602, "invalidParams");
        let message = at(&response, "/error/message");
        assert!(
            message
                .as_str()
                .is_some_and(|message| message.contains("#/$defs/choicesParams")),
            "{response}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_choices_line_that_is_not_unicode_is_a_parse_error_and_the_next_is_read() -> TestResult {
    let mut app = App::start(listing(&["region"])?)?;
    app.configure().await?;
    let not_utf8: &[u8] =
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"choices\",\"params\":{\"list\":\"\xff\"}}";
    let lone_surrogate: &[u8] =
        br#"{"jsonrpc":"2.0","id":2,"method":"choices","params":{"list":"\ud800"}}"#;
    for line in [not_utf8, lone_surrogate] {
        app.send(line).await?;
        assert_error(&app.receive().await?, &json!(null), -32700, "invalidParams");
    }
    let listed = app
        .call(json!(3), "choices", json!({"list": "region"}))
        .await?;
    assert_eq!(at(&listed, "/result/choices/0/value"), "us-east-1");
    Ok(())
}

#[tokio::test]
async fn choices_calls_in_flight_together_are_each_answered_by_id() -> TestResult {
    let fake = listing(&[SLOW_LIST, "region"])?;
    let release = Arc::clone(&fake.release);
    let mut app = App::start(fake)?;
    app.configure().await?;
    for id in 1..=3 {
        app.request(json!(id), "choices", json!({"list": SLOW_LIST}))
            .await?;
    }
    let listed = app
        .call(json!(4), "choices", json!({"list": "region"}))
        .await?;
    assert_eq!(at(&listed, "/id"), 4, "{listed}");

    let mut answered = Vec::new();
    for _ in 1..=3 {
        release.notify_one();
        let response = app.receive().await?;
        assert_valid(
            "credential.schema.json#/$defs/choicesResult",
            &at(&response, "/result"),
        )?;
        answered.push(at(&response, "/id").as_i64().ok_or("an integer id")?);
    }
    answered.sort_unstable();
    assert_eq!(answered, [1, 2, 3]);
    Ok(())
}

#[tokio::test]
async fn configure_refuses_a_relative_state_dir_and_a_proxy_that_is_not_an_http_url() -> TestResult
{
    let fake = Fake::default();
    let configures = Arc::clone(&fake.configures);
    let mut app = App::start(fake)?;
    for (id, (name, value)) in (1..).zip([
        ("stateDir", "state"),
        ("stateDir", ""),
        ("proxy", "proxy.example.com:3128"),
        ("proxy", "socks5://proxy.example.com:1080"),
        ("proxy", "http://"),
        ("proxy", "https://user:test-proxy-password@"),
        ("proxy", "http://:3128"),
        ("proxy", "http://user:test-proxy-password@[::1"),
        ("proxy", "http://proxy.example.com:99999"),
        ("proxy", "http://proxy.example.com:notaport"),
        ("proxy", "http://proxy.example.com:3128\n"),
        ("proxy", "http://proxy.example.com:3128 "),
        ("proxy", " http://proxy.example.com:3128"),
        ("proxy", "http://proxy.example.com:3128\0"),
        ("proxy", "http://proxy.example.com\u{1b}:3128"),
        ("proxy", "http://proxy.exa\tmple.com:3128"),
        ("proxy", "http://proxy.exa\nmple.com:3128"),
        ("proxy", "http://proxy.exa\rmple.com:3128"),
        ("proxy", "http://proxy example.com:3128"),
    ]) {
        let mut params = configure_params(PROTOCOL_VERSION, CALLER, &runbooks_limits());
        params
            .as_object_mut()
            .ok_or("params are an object")?
            .insert(name.to_owned(), json!(value));
        let response = app.call(json!(id), "configure", params).await?;
        assert_error(&response, &json!(id), -32602, "invalidParams");
        let message = at(&response, "/error/message");
        assert!(
            message
                .as_str()
                .is_some_and(|message| message.starts_with(name)),
            "{value}: {message}"
        );
    }
    assert_eq!(configures.load(Ordering::SeqCst), 0);

    for proxy in [
        "http://proxy.example.com:3128",
        "HTTPS://user:test-proxy-password@[::1]:3128/",
    ] {
        let mut app = App::start(Fake::default())?;
        let mut params = configure_params(PROTOCOL_VERSION, CALLER, &runbooks_limits());
        params
            .as_object_mut()
            .ok_or("params are an object")?
            .insert("proxy".to_owned(), json!(proxy));
        let response = app.call(json!(1), "configure", params).await?;
        assert_eq!(
            at(&response, "/result/protocolVersion"),
            PROTOCOL_VERSION,
            "{response}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn no_error_repeats_a_long_value_from_the_request() -> TestResult {
    let long = format!(
        "\u{1b}\n\u{202e}{}{}",
        "\"".repeat(200_000),
        "x".repeat(400_000)
    );
    let with = |name: &str| -> Result<Value, Box<dyn Error>> {
        let mut params = configure_params(PROTOCOL_VERSION, CALLER, &runbooks_limits());
        params
            .as_object_mut()
            .ok_or("params are an object")?
            .insert(name.to_owned(), json!(long));
        Ok(params)
    };
    for (method, params, code, kind) in [
        ("configure", with("stateDir")?, -32602, "invalidParams"),
        ("configure", with("proxy")?, -32602, "invalidParams"),
        ("configure", with("caBundleFile")?, -32602, "invalidParams"),
        (
            "configure",
            with("protocolVersion")?,
            -32000,
            "unsupportedProtocolVersion",
        ),
        (long.as_str(), json!({}), -32601, "invalidParams"),
    ] {
        let mut app = App::start(Fake::default())?;
        let response = app.call(json!(1), method, params).await?;
        assert_error(&response, &json!(1), code, kind);
        let message = at(&response, "/error/message");
        assert!(
            message
                .as_str()
                .is_some_and(|message| message.len() < 200 && !message.contains("xx")),
            "{message}"
        );
    }
    Ok(())
}

/// The plugin answers a later configure again, so it can read again what it
/// lists, but only with the params of the first to succeed.
#[tokio::test]
async fn a_later_configure_must_bring_the_first_ones_params() -> TestResult {
    let fake = Fake::default();
    let configures = Arc::clone(&fake.configures);
    let mut app = App::start(fake)?;
    app.configure().await?;
    let mut params = configure_params(PROTOCOL_VERSION, CALLER, &runbooks_limits());
    let fields = params.as_object_mut().ok_or("params are an object")?;
    // No settings are the same as empty ones.
    fields.insert("settings".to_owned(), json!({}));
    let response = app.call(json!(1), "configure", params.clone()).await?;
    assert_eq!(
        at(&response, "/result/protocolVersion"),
        PROTOCOL_VERSION,
        "{response}"
    );
    assert_eq!(configures.load(Ordering::SeqCst), 2);

    for (id, (name, value)) in (2..).zip([
        ("stateDir", json!(std::env::temp_dir().join("block-2"))),
        ("proxy", json!("http://proxy.example.com:3128")),
        ("settings", json!({"defaultRegion": "us-east-1"})),
        ("callTimeoutsMillis", json!({"configure": 1_000})),
        ("detectionOff", json!(true)),
    ]) {
        let mut other = params.clone();
        let fields = other.as_object_mut().ok_or("params are an object")?;
        fields.insert(name.to_owned(), value);
        let response = app.call(json!(id), "configure", other).await?;
        assert_error(&response, &json!(id), -32602, "invalidParams");
    }
    assert_eq!(configures.load(Ordering::SeqCst), 2);
    Ok(())
}

/// Configures run one at a time, so one sent while another runs is held to
/// that one's params once it succeeds.
#[tokio::test(start_paused = true)]
async fn a_configure_sent_while_another_runs_waits_for_it() -> TestResult {
    let fake = Fake::default();
    let release = Arc::clone(&fake.release);
    let configures = Arc::clone(&fake.configures);
    let mut app = App::start(fake)?;
    let hanging = configure_params(PROTOCOL_VERSION, HANGING_CALLER, &runbooks_limits());
    app.request(json!(1), "configure", hanging).await?;
    let other = configure_params(PROTOCOL_VERSION, CALLER, &runbooks_limits());
    app.request(json!(2), "configure", other).await?;
    // Paused time passes only once every task waits.
    let answered = timeout(Duration::from_secs(1), app.receive()).await;
    assert!(answered.is_err(), "{answered:?}");
    assert_eq!(configures.load(Ordering::SeqCst), 1);
    release.notify_one();

    let first = app.receive().await?;
    assert_eq!(
        (at(&first, "/id"), at(&first, "/result/protocolVersion")),
        (json!(1), json!(PROTOCOL_VERSION)),
        "{first}"
    );
    assert_error(&app.receive().await?, &json!(2), -32602, "invalidParams");
    assert_eq!(configures.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn unknown_fields_are_ignored() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    app.send(br#"{"jsonrpc":"2.0","id":3,"method":"targets","params":{"level":"account","addedLater":1},"trace":"t"}"#)
        .await?;
    let response = app.receive().await?;
    assert_eq!(at(&response, "/id"), 3, "{response}");
    assert_eq!(
        at(&response, "/result/targets/0/id"),
        "account",
        "{response}"
    );
    Ok(())
}

#[tokio::test]
async fn a_sign_in_prompt_names_its_request_and_comes_before_the_response() -> TestResult {
    let fake = Fake::default();
    let release = Arc::clone(&fake.release);
    let mut app = App::start(fake)?;
    app.configure().await?;
    app.request(json!("a"), "signIn", sign_in_params()).await?;

    let prompt = app.receive().await?;
    assert_eq!(at(&prompt, "/method"), "signIn.prompt", "{prompt}");
    assert_eq!(at(&prompt, "/params/request"), "a", "{prompt}");
    assert_eq!(at(&prompt, "/params/code"), "ABCD-EFGH", "{prompt}");
    assert_valid(
        "credential.schema.json#/$defs/signInPrompt",
        &at(&prompt, "/params"),
    )?;

    release.notify_one();
    let response = app.receive().await?;
    assert_eq!(at(&response, "/id"), "a", "{response}");
    assert_valid(
        "credential.schema.json#/$defs/signInResult",
        &at(&response, "/result"),
    )
}

#[tokio::test]
async fn overlapping_calls_are_answered_by_id() -> TestResult {
    let fake = Fake::default();
    let release = Arc::clone(&fake.release);
    let mut app = App::start(fake)?;
    app.configure().await?;
    app.request(json!(1), "signIn", sign_in_params()).await?;
    let prompt = app.receive().await?;
    assert_eq!(at(&prompt, "/params/request"), 1, "{prompt}");

    let targets = app
        .call(json!(2), "targets", json!({"level": "account"}))
        .await?;
    assert_eq!(at(&targets, "/id"), 2, "{targets}");

    release.notify_one();
    let signed_in = app.receive().await?;
    assert_eq!(at(&signed_in, "/id"), 1, "{signed_in}");
    assert_eq!(at(&signed_in, "/result/method"), "sso", "{signed_in}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_call_still_running_a_second_before_its_limit_is_answered_timed_out() -> TestResult {
    let fake = Fake::default();
    let cancelled = Arc::clone(&fake.cancelled);
    let mut app = App::start(fake)?;
    app.configure_with(&json!({"signIn": 1_500})).await?;
    let started = Instant::now();
    app.request(json!(1), "signIn", sign_in_params()).await?;
    app.receive().await?;

    let response = app.receive().await?;
    assert_error(&response, &json!(1), -32000, "timedOut");
    assert_eq!(started.elapsed(), Duration::from_millis(500));
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn configure_keeps_its_own_limit_and_one_that_times_out_configures_nothing() -> TestResult {
    let mut app = App::start(Fake::default())?;
    let started = Instant::now();
    let params = configure_params(
        PROTOCOL_VERSION,
        HANGING_CALLER,
        &json!({"configure": 1_200}),
    );
    let response = app.call(json!(1), "configure", params).await?;
    assert_error(&response, &json!(1), -32000, "timedOut");
    assert_eq!(started.elapsed(), Duration::from_millis(200));

    let response = app.call(json!(2), "detect", detect_params()).await?;
    assert_error(&response, &json!(2), -32000, "notConfigured");
    Ok(())
}

#[tokio::test]
async fn an_answer_up_to_the_line_limit_is_written_and_a_longer_one_is_internal() -> TestResult {
    let fake = Fake::default();
    let padding = Arc::clone(&fake.padding);
    let mut app = App::start(fake)?;
    app.configure().await?;
    let padded = json!({"level": PADDED});
    let short = app.call(json!(10), "targets", padded.clone()).await?;
    let room = MAX_LINE_BYTES - serde_json::to_string(&short)?.len();

    padding.store(room, Ordering::SeqCst);
    let full = app.call(json!(11), "targets", padded.clone()).await?;
    assert_eq!(serde_json::to_string(&full)?.len(), MAX_LINE_BYTES);
    assert_eq!(at(&full, "/id"), 11);

    padding.store(room + 1, Ordering::SeqCst);
    let over = app.call(json!(12), "targets", padded).await?;
    assert_error(&over, &json!(12), -32000, "internal");

    let failed = app
        .call(json!(13), "targets", json!({"level": OVERSIZED_ERROR}))
        .await?;
    assert_error(&failed, &json!(13), -32000, "internal");
    Ok(())
}

#[tokio::test]
async fn a_prompt_longer_than_a_line_is_not_written_and_fails_the_sign_in() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    let params = json!({"method": OVERSIZED_PROMPT, "fields": {}, "pins": {}, "requirements": []});
    let response = app.call(json!(1), "signIn", params).await?;
    assert_error(&response, &json!(1), -32000, "internal");
    Ok(())
}

#[tokio::test]
async fn closing_the_input_cancels_a_sign_in_in_flight() -> TestResult {
    let fake = Fake::default();
    let cancelled = Arc::clone(&fake.cancelled);
    let mut app = App::start(fake)?;
    app.configure().await?;
    app.request(json!(9), "signIn", sign_in_params()).await?;
    app.receive().await?;

    let (served, mut stdout) = app.close().await?;
    served?;
    assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(
        timeout(WAIT, stdout.next_line()).await??,
        None,
        "the cancelled sign-in was answered"
    );
    Ok(())
}

#[tokio::test]
async fn a_call_that_panics_is_answered_internal() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    let response = app
        .call(json!(4), "targets", json!({"level": "panic"}))
        .await?;
    assert_error(&response, &json!(4), -32000, "internal");

    let response = app
        .call(json!(5), "targets", json!({"level": "account"}))
        .await?;
    assert_eq!(
        at(&response, "/result/targets/0/id"),
        "account",
        "{response}"
    );
    Ok(())
}

#[tokio::test]
async fn invalid_params_name_the_definition_and_not_the_value() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    let params = json!({"method": "credentials", "fields": "hunter2-secret-access-key", "pins": {}, "requirements": []});
    let response = app.call(json!(6), "signIn", params).await?;
    assert_error(&response, &json!(6), -32602, "invalidParams");
    let message = response
        .pointer("/error/message")
        .and_then(Value::as_str)
        .ok_or("no message")?;
    assert!(message.contains("#/$defs/signInParams"), "{message}");
    assert!(!response.to_string().contains("hunter2"), "{response}");
    Ok(())
}

#[tokio::test]
async fn an_error_with_context_keeps_its_kinds_own_fields() -> TestResult {
    let mut app = App::start(Fake::default())?;
    app.configure().await?;
    let response = app
        .call(
            json!(7),
            "select",
            json!({"targets": {"project": "sandbox-1234"}}),
        )
        .await?;
    assert_error(&response, &json!(7), -32000, "requirementNotMet");
    assert_eq!(
        at(&response, "/error/message"),
        "GOOGLE_CREDENTIALS: the credential lacks a scope"
    );
    assert_valid(
        "credential.schema.json#/$defs/requirementNotMetData",
        &at(&response, "/error/data"),
    )
}

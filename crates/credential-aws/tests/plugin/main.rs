//! Drives the plugin as the app would: the transport's loop over in-memory
//! pipes, a fake AWS, and every line the plugin writes checked against the
//! protocol schema.

mod profile;
mod sso;
#[path = "../support/tls.rs"]
mod tls;
mod web_identity;

use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fs;
use std::future::{self, Future};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jsonschema::{Draft, Registry, Validator};
use runbooks_credential_aws::{
    AccountId, AssumeRole, AssumeRoleWithWebIdentity, Aws, AwsCredentials, AwsError, AwsErrorKind,
    AwsPlugin, CallerIdentity, Clock, Connect, CredentialSource, DeviceAuthorization, Environment,
    Network, Os, Region, SdkAws, Secret, Service, SsoAccount, SsoToken, TokenPoll,
};
use runbooks_plugin_protocol::PROTOCOL_VERSION;
use runbooks_plugin_protocol::credential::{DetectParams, ErrorKind};
use runbooks_plugin_transport::{CredentialPlugin, ServeError, serve};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, duplex};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

type TestResult = Result<(), Box<dyn Error>>;

/// Longer than any answer takes on a loaded runner; a hang fails the test.
const WAIT: Duration = Duration::from_secs(10);

const ACCOUNT: &str = "123456789012";
const OTHER_ACCOUNT: &str = "210987654321";
const ROLE_ARN: &str = "arn:aws:sts::123456789012:assumed-role/deploy/ci";
const USER_ARN: &str = "arn:aws:iam::210987654321:user/alice";
const ROOT_ARN: &str = "arn:aws:iam::210987654321:root";
/// What the fixed clock reads.
const NOW: &str = "2026-11-24T18:00:00Z";

/// A secret access key the tests type into sign-in fields and put in the
/// environment. It must leave the plugin only in `env`'s result.
const SECRET: &str = "test-secret-access-key-value";
const TOKEN: &str = "test-session-token";

// The schema.

const SCHEMAS: [&str; 2] = ["base.schema.json", "credential.schema.json"];
const ROOT: &str = "json-schema:///";

fn schema_file(file: &str) -> Result<Value, Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schema")
        .join(file);
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// How long before expiry `env` must refresh a credential: the N in
/// envResult's "within N minutes".
fn refresh_window() -> Result<time::Duration, Box<dyn Error>> {
    let schema = schema_file("credential.schema.json")?;
    let description = schema
        .pointer("/$defs/envResult/description")
        .and_then(Value::as_str)
        .ok_or("credential.schema.json has no envResult description")?;
    let unstated =
        || format!("envResult's description says no \"within N minutes\": {description}");
    let (minutes, _) = description
        .split_once("within ")
        .and_then(|(_, rest)| rest.split_once(" minutes"))
        .ok_or_else(unstated)?;
    let minutes = minutes
        .parse()
        .map_err(|error| format!("{}: {error}", unstated()))?;
    Ok(time::Duration::minutes(minutes))
}

fn validator(schema: &Value) -> Result<Validator, Box<dyn Error>> {
    let mut registry = Registry::new();
    for file in SCHEMAS {
        registry = registry.add(format!("{ROOT}{file}"), schema_file(file)?)?;
    }
    let registry = registry.prepare()?;
    Ok(jsonschema::options()
        .with_draft(Draft::Draft202012)
        .with_registry(&registry)
        .should_validate_formats(true)
        .build(schema)?)
}

fn assert_valid(def: &str, value: &Value) -> TestResult {
    validator(&json!({ "$ref": format!("{ROOT}credential.schema.json#/$defs/{def}") }))?
        .validate(value)
        .map_err(|e| format!("{def}: {e} in {value}"))?;
    Ok(())
}

/// The member of `value` at JSON Pointer `pointer`, or `null` if there is none.
fn at(value: &Value, pointer: &str) -> Value {
    value.pointer(pointer).cloned().unwrap_or(Value::Null)
}

/// What Runbooks sends in `callTimeoutsMillis`.
fn runbooks_limits() -> Value {
    json!({"configure": 30_000, "detect": 120_000, "targets": 120_000, "select": 120_000, "env": 120_000, "signOut": 60_000, "signIn": 900_000})
}

// The fake AWS.

/// What the fake answers for each access key, and the calls it got.
#[derive(Clone, Debug, Default)]
struct FakeAws {
    callers: HashMap<String, Result<CallerIdentity, AwsError>>,
    /// The secret an access key signs with, where a test names one: STS
    /// refuses a request signed with another.
    secrets: HashMap<String, String>,
    calls: Arc<Mutex<Vec<Call>>>,
    /// `AssumeRole`'s answers by role ARN, in order; the last repeats.
    assumed: Arc<Mutex<HashMap<String, VecDeque<KeysAnswer>>>>,
    sso: FakeSso,
    /// `GetRegionOptStatus`'s answers by region. Enabled when not named.
    regions: HashMap<String, Result<bool, AwsError>>,
    /// Every `GetRegionOptStatus`, as "<region> with <key> in <region>".
    region_checks: Arc<Mutex<Vec<String>>>,
    /// `ListRegions`' answer. None listed when not named.
    region_list: Option<Result<Vec<Region>, AwsError>>,
    /// Every `ListRegions`, as "<key> in <region>".
    region_lists: Arc<Mutex<Vec<String>>>,
    /// The network of the last `configure` the real client accepted.
    network: Arc<Mutex<Option<Network>>>,
    /// What each credential source answers. Unreachable when not named.
    sources: HashMap<CredentialSource, KeysAnswer>,
    /// The keys each `AssumeRole` was signed with.
    signers: Arc<Mutex<Vec<AwsCredentials>>>,
}

/// Reaches `aws` once the real client has accepted the network, which it
/// keeps for the test to read.
fn connect(aws: FakeAws) -> Connect<FakeAws> {
    Box::new(move |network| {
        SdkAws::new(network)?;
        *lock(&aws.network) = Some(network.clone());
        Ok(aws.clone())
    })
}

type KeysAnswer = Result<AwsCredentials, AwsError>;

/// IAM Identity Center, as the fake answers it.
#[derive(Clone, Debug, Default)]
struct FakeSso {
    /// `CreateToken`'s answers, in order. Pending once they run out.
    polls: Arc<Mutex<VecDeque<Result<TokenPoll, AwsError>>>>,
    accounts: Vec<SsoAccount>,
    /// Role names by account id.
    roles: HashMap<String, Vec<String>>,
    /// `GetRoleCredentials`'s answers by "account/role", in order; the last repeats.
    keys: Arc<Mutex<HashMap<String, VecDeque<KeysAnswer>>>>,
    /// Holds the next `GetRoleCredentials` until it is sent.
    gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    /// Every call but `GetCallerIdentity`, as "<call> <detail> in <region>".
    log: Arc<Mutex<Vec<String>>>,
    started: Arc<Mutex<Option<Instant>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One `GetCallerIdentity`: the key it was signed with and the region it went to.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Call {
    access_key_id: String,
    region: String,
}

impl FakeAws {
    fn caller(
        mut self,
        access_key_id: &str,
        account: &str,
        arn: &str,
    ) -> Result<Self, Box<dyn Error>> {
        let identity = CallerIdentity {
            account: AccountId::parse(account)?,
            arn: arn.to_owned(),
            alias: Some("sandbox".to_owned()),
        };
        self.callers.insert(access_key_id.to_owned(), Ok(identity));
        Ok(self)
    }

    /// `access_key_id`'s caller has no IAM alias.
    fn unaliased(mut self, access_key_id: &str) -> Self {
        if let Some(Ok(caller)) = self.callers.get_mut(access_key_id) {
            caller.alias = None;
        }
        self
    }

    fn signed_with(mut self, access_key_id: &str, secret: &str) -> Self {
        self.secrets
            .insert(access_key_id.to_owned(), secret.to_owned());
        self
    }

    fn failing(mut self, access_key_id: &str, kind: AwsErrorKind, detail: &str) -> Self {
        self.callers.insert(
            access_key_id.to_owned(),
            Err(AwsError::new(Service::Sts, kind, detail)),
        );
        self
    }

    fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `AssumeRole` for `role_arn` answers these, in order.
    fn assumes(self, role_arn: &str, keys: Vec<KeysAnswer>) -> Self {
        lock(&self.assumed).insert(role_arn.to_owned(), keys.into());
        self
    }

    fn source(mut self, source: CredentialSource, answer: KeysAnswer) -> Self {
        self.sources.insert(source, answer);
        self
    }

    /// `CreateToken` answers these, in order, then Pending.
    fn polls(self, polls: Vec<Result<TokenPoll, AwsError>>) -> Self {
        *lock(&self.sso.polls) = polls.into();
        self
    }

    fn account(mut self, id: &str, name: &str, roles: &[&str]) -> Result<Self, Box<dyn Error>> {
        self.sso.accounts.push(SsoAccount {
            id: AccountId::parse(id)?,
            name: Some(name.to_owned()),
        });
        self.sso.roles.insert(
            id.to_owned(),
            roles.iter().map(|r| (*r).to_owned()).collect(),
        );
        Ok(self)
    }

    /// The listed account `id` has no name.
    fn unnamed(mut self, id: &str) -> Self {
        if let Some(account) = self.sso.accounts.iter_mut().find(|a| a.id.as_str() == id) {
            account.name = None;
        }
        self
    }

    /// `GetRoleCredentials` for `role` in `account` answers these, in order.
    fn role_keys(self, account: &str, role: &str, keys: Vec<KeysAnswer>) -> Self {
        lock(&self.sso.keys).insert(format!("{account}/{role}"), keys.into());
        self
    }

    /// The next `GetRoleCredentials` waits until the returned sender is used.
    fn hold_next_keys(&self) -> oneshot::Sender<()> {
        let (open, gate) = oneshot::channel();
        *lock(&self.sso.gate) = Some(gate);
        open
    }

    fn sso_log(&self) -> Vec<String> {
        lock(&self.sso.log).clone()
    }

    /// `GetRegionOptStatus` for `region` answers this.
    fn region(mut self, region: &str, answer: Result<bool, AwsError>) -> Self {
        self.regions.insert(region.to_owned(), answer);
        self
    }

    fn network(&self) -> Option<Network> {
        lock(&self.network).clone()
    }

    fn region_checks(&self) -> Vec<String> {
        lock(&self.region_checks).clone()
    }

    /// `ListRegions` answers these regions, or fails.
    fn lists_regions(mut self, answer: Result<&[&str], AwsError>) -> Result<Self, Box<dyn Error>> {
        self.region_list = Some(match answer {
            Ok(names) => Ok(names
                .iter()
                .map(|name| Region::parse(name))
                .collect::<Result<_, _>>()?),
            Err(error) => Err(error),
        });
        Ok(self)
    }

    fn region_lists(&self) -> Vec<String> {
        lock(&self.region_lists).clone()
    }

    fn record(&self, entry: String) {
        lock(&self.sso.log).push(entry);
    }

    /// The keys each `AssumeRole` was signed with, as "<key> <secret> <token>".
    fn assumed_with(&self) -> Vec<String> {
        lock(&self.signers)
            .iter()
            .map(|keys| {
                format!(
                    "{} {} {}",
                    keys.access_key_id,
                    keys.secret_access_key.expose(),
                    keys.session_token.as_ref().map_or("-", Secret::expose)
                )
            })
            .collect()
    }
}

/// What every fake device authorization is.
const START_URL: &str = "https://my-org.awsapps.com/start";
const VERIFICATION_URL: &str = "https://device.sso.eu-west-1.amazonaws.com/?user_code=WDDD-HRQV";
const USER_CODE: &str = "WDDD-HRQV";
/// The secrets of the device flow: none may leave the plugin at all.
const CLIENT_SECRET: &str = "test-sso-client-secret";
const DEVICE_CODE: &str = "d3v1c3-c0d3-HrlZ8ptW0HgK";
const ACCESS_TOKEN: &str = "test-sso-access-token";

impl FakeSso {
    fn device() -> DeviceAuthorization {
        DeviceAuthorization {
            client_id: "client-id".to_owned(),
            client_secret: Secret::new(CLIENT_SECRET),
            device_code: Secret::new(DEVICE_CODE),
            user_code: USER_CODE.to_owned(),
            verification_url: VERIFICATION_URL.to_owned(),
            expires_in: Duration::from_secs(600),
            interval: Duration::from_secs(5),
        }
    }
}

/// The token a person's approval gives, good for eight hours.
fn approved() -> TokenPoll {
    TokenPoll::Approved(SsoToken {
        access_token: Secret::new(ACCESS_TOKEN),
        expires_in: Some(Duration::from_hours(8)),
    })
}

/// The next of a queue of answers: the last one repeats.
fn next_answer(queue: Option<&mut VecDeque<KeysAnswer>>) -> Option<KeysAnswer> {
    match queue {
        Some(queue) if queue.len() > 1 => queue.pop_front(),
        Some(queue) => queue.front().cloned(),
        None => None,
    }
}

fn sso_failure(kind: AwsErrorKind, detail: &str) -> AwsError {
    AwsError::new(Service::Sso, kind, detail)
}

impl Aws for FakeAws {
    fn caller_identity(
        &self,
        credentials: &AwsCredentials,
        region: &Region,
    ) -> impl Future<Output = Result<CallerIdentity, AwsError>> + Send {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Call {
                access_key_id: credentials.access_key_id.clone(),
                region: region.to_string(),
            });
        let signed_otherwise = self
            .secrets
            .get(&credentials.access_key_id)
            .is_some_and(|secret| secret != credentials.secret_access_key.expose());
        if signed_otherwise {
            return future::ready(Err(AwsError::new(
                Service::Sts,
                AwsErrorKind::Refused,
                "SignatureDoesNotMatch: The request signature we calculated does not match the signature you provided.",
            )));
        }
        future::ready(
            self.callers
                .get(&credentials.access_key_id)
                .cloned()
                .unwrap_or_else(|| {
                    Err(AwsError::new(
                        Service::Sts,
                        AwsErrorKind::Refused,
                        "InvalidClientTokenId: The security token included in the request is invalid.",
                    ))
                }),
        )
    }

    fn assume_role(
        &self,
        credentials: &AwsCredentials,
        request: &AssumeRole,
        region: &Region,
    ) -> impl Future<Output = Result<AwsCredentials, AwsError>> + Send {
        let external = request
            .external_id
            .as_ref()
            .map_or_else(String::new, |external_id| {
                format!(" external {external_id}")
            });
        let duration = request.duration.map_or_else(String::new, |duration| {
            format!(" for {}s", duration.as_secs())
        });
        lock(&self.signers).push(credentials.clone());
        self.record(format!(
            "assume {} as {} with {} in {region}{external}{duration}",
            request.role_arn, request.session_name, credentials.access_key_id
        ));
        future::ready(
            next_answer(lock(&self.assumed).get_mut(&request.role_arn)).unwrap_or_else(|| {
                Err(AwsError::new(
                    Service::Sts,
                    AwsErrorKind::Refused,
                    "AccessDenied: not authorized to perform sts:AssumeRole",
                ))
            }),
        )
    }

    /// Answers from the same queue `assumes` fills for the role.
    fn assume_role_with_web_identity(
        &self,
        request: &AssumeRoleWithWebIdentity,
        region: &Region,
    ) -> impl Future<Output = Result<AwsCredentials, AwsError>> + Send {
        let duration = request.duration.map_or_else(String::new, |duration| {
            format!(" for {}s", duration.as_secs())
        });
        self.record(format!(
            "assume {} as {} with token {} in {region}{duration}",
            request.role_arn,
            request.session_name,
            request.token.expose()
        ));
        future::ready(
            next_answer(lock(&self.assumed).get_mut(&request.role_arn)).unwrap_or_else(|| {
                Err(AwsError::new(
                    Service::Sts,
                    AwsErrorKind::Refused,
                    "InvalidIdentityToken: the token is not valid",
                ))
            }),
        )
    }

    fn start_device_authorization(
        &self,
        start_url: &str,
        region: &Region,
    ) -> impl Future<Output = Result<DeviceAuthorization, AwsError>> + Send {
        *lock(&self.sso.started) = Some(Instant::now());
        self.record(format!("start {start_url} in {region}"));
        future::ready(Ok(FakeSso::device()))
    }

    fn create_token(
        &self,
        device: &DeviceAuthorization,
        region: &Region,
    ) -> impl Future<Output = Result<TokenPoll, AwsError>> + Send {
        assert_eq!(device.device_code.expose(), DEVICE_CODE);
        let started = (*lock(&self.sso.started)).ok_or("polled before starting");
        let after = started.map_or(0, |at| at.elapsed().as_secs());
        self.record(format!("poll at {after}s in {region}"));
        future::ready(
            lock(&self.sso.polls)
                .pop_front()
                .unwrap_or(Ok(TokenPoll::Pending)),
        )
    }

    fn sso_accounts(
        &self,
        token: &SsoToken,
        region: &Region,
    ) -> impl Future<Output = Result<Vec<SsoAccount>, AwsError>> + Send {
        assert_eq!(token.access_token.expose(), ACCESS_TOKEN);
        self.record(format!("accounts in {region}"));
        future::ready(Ok(self.sso.accounts.clone()))
    }

    fn sso_roles(
        &self,
        token: &SsoToken,
        account: &AccountId,
        region: &Region,
    ) -> impl Future<Output = Result<Vec<String>, AwsError>> + Send {
        assert_eq!(token.access_token.expose(), ACCESS_TOKEN);
        self.record(format!("roles {account} in {region}"));
        future::ready(Ok(self
            .sso
            .roles
            .get(account.as_str())
            .cloned()
            .unwrap_or_default()))
    }

    async fn role_credentials(
        &self,
        token: &SsoToken,
        account: &AccountId,
        role: &str,
        region: &Region,
    ) -> Result<AwsCredentials, AwsError> {
        assert_eq!(token.access_token.expose(), ACCESS_TOKEN);
        self.record(format!("keys {account}/{role} in {region}"));
        let gate = lock(&self.sso.gate).take();
        if let Some(gate) = gate {
            let _opened = gate.await;
        }
        next_answer(lock(&self.sso.keys).get_mut(&format!("{account}/{role}"))).unwrap_or_else(
            || {
                Err(sso_failure(
                    AwsErrorKind::Refused,
                    "ForbiddenException: No access",
                ))
            },
        )
    }

    fn region_enabled(
        &self,
        credentials: &AwsCredentials,
        target: &Region,
        region: &Region,
    ) -> impl Future<Output = Result<bool, AwsError>> + Send {
        lock(&self.region_checks).push(format!(
            "{target} with {} in {region}",
            credentials.access_key_id
        ));
        future::ready(
            self.regions
                .get(target.as_str())
                .cloned()
                .unwrap_or(Ok(true)),
        )
    }

    fn enabled_regions(
        &self,
        credentials: &AwsCredentials,
        region: &Region,
    ) -> impl Future<Output = Result<Vec<Region>, AwsError>> + Send {
        lock(&self.region_lists).push(format!("{} in {region}", credentials.access_key_id));
        future::ready(self.region_list.clone().unwrap_or(Ok(Vec::new())))
    }

    fn source_credentials(
        &self,
        source: CredentialSource,
    ) -> impl Future<Output = Result<AwsCredentials, AwsError>> + Send {
        future::ready(self.sources.get(&source).cloned().unwrap_or_else(|| {
            Err(AwsError::new(
                Service::from(source),
                AwsErrorKind::Network,
                "unreachable",
            ))
        }))
    }
}

#[derive(Debug)]
struct FixedClock(OffsetDateTime);

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

fn environment(pairs: &[(&str, &str)]) -> Environment {
    Environment::new(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    )
}

// The app's side.

struct App {
    stdin: Option<DuplexStream>,
    stdout: Lines<BufReader<DuplexStream>>,
    _serve: JoinHandle<Result<(), ServeError>>,
    message: Validator,
    next_id: i64,
    /// The method of each request sent, by id.
    methods: HashMap<i64, String>,
    /// Responses read while waiting for another, by id.
    early: HashMap<i64, Value>,
    /// Every notification's params, in order.
    notifications: Vec<Value>,
    /// Every line the plugin wrote, with the method of the request it
    /// answers or the notification's method.
    written: Vec<(String, String)>,
    /// How long to wait for a response. Tests with paused time wait for
    /// longer than the sign-in they drive takes.
    wait: Duration,
}

impl App {
    /// The plugin on Unix, configured with no settings.
    async fn start(aws: FakeAws, env: Environment) -> Result<Self, Box<dyn Error>> {
        let mut app = Self::serving(aws, env, Os::Unix)?;
        let configured = app
            .call(
                "configure",
                json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(), "callTimeoutsMillis": runbooks_limits()}),
            )
            .await?;
        assert_valid("configureResult", &at(&configured, "/result"))?;
        Ok(app)
    }

    /// The plugin on `os`, not yet configured.
    fn serving(aws: FakeAws, env: Environment, os: Os) -> Result<Self, Box<dyn Error>> {
        let (stdin, plugin_stdin) = duplex(64 * 1024);
        let (plugin_stdout, stdout) = duplex(64 * 1024);
        let message = json!({ "oneOf": [
            { "$ref": format!("{ROOT}base.schema.json#/$defs/resultResponse") },
            { "$ref": format!("{ROOT}base.schema.json#/$defs/errorResponse") },
            { "$ref": format!("{ROOT}base.schema.json#/$defs/notification") },
        ]});
        let clock = FixedClock(OffsetDateTime::parse(NOW, &Rfc3339)?);
        let plugin = AwsPlugin::new(connect(aws), clock, env, os);
        Ok(Self {
            stdin: Some(stdin),
            stdout: BufReader::new(stdout).lines(),
            _serve: tokio::spawn(serve(plugin, plugin_stdin, plugin_stdout)),
            message: validator(&message)?,
            next_id: 0,
            methods: HashMap::new(),
            early: HashMap::new(),
            notifications: Vec::new(),
            written: Vec::new(),
            wait: WAIT,
        })
    }

    /// Sends a request without waiting for its response.
    async fn send(&mut self, method: &str, params: Value) -> Result<i64, Box<dyn Error>> {
        self.next_id += 1;
        let id = self.next_id;
        self.methods.insert(id, method.to_owned());
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let stdin = self.stdin.as_mut().ok_or("the plugin's input is closed")?;
        stdin.write_all(format!("{request}\n").as_bytes()).await?;
        Ok(id)
    }

    /// The response to request `id`, valid for the schema. Lines before it
    /// are kept: notifications, and responses to other requests.
    async fn response(&mut self, id: i64) -> Result<Value, Box<dyn Error>> {
        loop {
            if let Some(response) = self.early.remove(&id) {
                return Ok(response);
            }
            let line = timeout(self.wait, self.stdout.next_line())
                .await??
                .ok_or("the plugin's output ended")?;
            let message: Value = serde_json::from_str(&line)?;
            self.message
                .validate(&message)
                .map_err(|e| format!("{line}: {e}"))?;
            if let Some(answered) = message.get("id").and_then(Value::as_i64) {
                let method = self.methods.get(&answered).cloned().unwrap_or_default();
                assert_identity_names(&method, &message)?;
                self.written.push((method, line));
                self.early.insert(answered, message);
            } else {
                let method = message
                    .get("method")
                    .and_then(Value::as_str)
                    .ok_or("method")?
                    .to_owned();
                assert_eq!(method, "signIn.prompt", "{line}");
                let params = at(&message, "/params");
                assert_valid("signInPrompt", &params)?;
                self.written.push((method, line));
                self.notifications.push(params);
            }
        }
    }

    /// Sends a request and returns its response, valid for the schema.
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, Box<dyn Error>> {
        let id = self.send(method, params).await?;
        self.response(id).await
    }

    /// The result of a call that should succeed, valid for `def`.
    async fn ok(
        &mut self,
        method: &str,
        params: Value,
        def: &str,
    ) -> Result<Value, Box<dyn Error>> {
        let response = self.call(method, params).await?;
        let result = response
            .get("result")
            .ok_or_else(|| format!("{method} failed: {response}"))?
            .clone();
        assert_valid(def, &result)?;
        Ok(result)
    }

    /// The error of a call that should fail with `kind`.
    async fn fails(
        &mut self,
        method: &str,
        params: Value,
        kind: &str,
    ) -> Result<Value, Box<dyn Error>> {
        let response = self.call(method, params).await?;
        let error = response
            .get("error")
            .ok_or_else(|| format!("{method} succeeded: {response}"))?
            .clone();
        assert_eq!(at(&error, "/data/kind"), kind, "{response}");
        Ok(error)
    }

    async fn detect(&mut self, sources: Value, pins: Value) -> Result<Value, Box<dyn Error>> {
        self.call(
            "detect",
            json!({"sources": sources, "pins": pins, "requirements": []}),
        )
        .await
    }
}

/// `configure`'s params, with the block's `settings`.
fn configure_params(settings: &Value) -> Value {
    json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(), "callTimeoutsMillis": runbooks_limits(), "settings": settings})
}

fn keys_sign_in(access_key_id: &str, extra: &[(&str, &str)]) -> Result<Value, Box<dyn Error>> {
    let mut fields = json!({"accessKeyId": access_key_id, "secretAccessKey": SECRET});
    for (name, value) in extra {
        fields
            .as_object_mut()
            .ok_or("not an object")?
            .insert((*name).to_owned(), json!(value));
    }
    Ok(json!({"method": "credentials", "fields": fields, "pins": {}, "requirements": []}))
}

/// One of `env`'s values: the value, whether it is sensitive, and where it goes.
type Delivered = (String, bool, Vec<String>);

/// The env values by name.
fn values_of(env: &Value) -> Result<HashMap<String, Delivered>, Box<dyn Error>> {
    let values = env["values"].as_array().ok_or("values")?;
    let mut out = HashMap::new();
    for value in values {
        let to = value["to"]
            .as_array()
            .ok_or("to")?
            .iter()
            .filter_map(|t| t.as_str().map(str::to_owned))
            .collect();
        out.insert(
            value["name"].as_str().ok_or("name")?.to_owned(),
            (
                value["value"].as_str().ok_or("value")?.to_owned(),
                value["sensitive"].as_bool().ok_or("sensitive")?,
                to,
            ),
        );
    }
    Ok(out)
}

/// Every `env` result has each identity name, not sensitive, even when empty,
/// and one of the four auth types.
fn assert_identity_names(method: &str, response: &Value) -> TestResult {
    let Some(env) = response.get("result").filter(|_| method == "env") else {
        return Ok(());
    };
    let values = values_of(env)?;
    for name in [
        "AWS_ACCOUNT_ID",
        "AWS_ACCOUNT_NAME",
        "AWS_PRINCIPAL_ARN",
        "AWS_ROLE_NAME",
        "AWS_AUTH_TYPE",
    ] {
        let sensitive = values.get(name).map(|(_, sensitive, _)| *sensitive);
        assert_eq!(sensitive, Some(false), "{name}");
    }
    let auth = values.get("AWS_AUTH_TYPE").map(|(auth, ..)| auth.as_str());
    assert!(
        matches!(
            auth,
            Some("credentials" | "sso" | "profile" | "web_identity")
        ),
        "{auth:?}"
    );
    Ok(())
}

/// `env`'s identity values, none sensitive: the account id as env and
/// output, then the account name, principal ARN, role name and auth type as
/// outputs only.
fn assert_identity_values(env: &Value, [account, name, arn, role, auth]: [&str; 5]) -> TestResult {
    let values = values_of(env)?;
    let both = || vec!["env".to_owned(), "output".to_owned()];
    let output = || vec!["output".to_owned()];
    for (variable, value, to) in [
        ("AWS_ACCOUNT_ID", account, both()),
        ("AWS_ACCOUNT_NAME", name, output()),
        ("AWS_PRINCIPAL_ARN", arn, output()),
        ("AWS_ROLE_NAME", role, output()),
        ("AWS_AUTH_TYPE", auth, output()),
    ] {
        assert_eq!(
            values.get(variable),
            Some(&(value.to_owned(), false, to)),
            "{variable}"
        );
    }
    Ok(())
}

// configure.

#[tokio::test]
async fn configure_offers_static_keys_the_levels_and_every_name_it_sets_or_keeps_out() -> TestResult
{
    let mut app = App::start(FakeAws::default(), Environment::default()).await?;
    // App::start configured once; a second answer is the same.
    let result = app
        .ok(
            "configure",
            json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(), "callTimeoutsMillis": runbooks_limits()}),
            "configureResult",
        )
        .await?;
    assert_eq!(at(&result, "/cloud"), "aws");
    assert_eq!(
        at(&result, "/names"),
        json!([
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_REGION",
            "AWS_DEFAULT_REGION",
            "AWS_CREDENTIAL_EXPIRATION",
            "AWS_ACCOUNT_ID",
            "AWS_ACCOUNT_NAME",
            "AWS_PRINCIPAL_ARN",
            "AWS_ROLE_NAME",
            "AWS_AUTH_TYPE",
            // Declared, never returned by env.
            "AWS_PROFILE",
            "AWS_DEFAULT_PROFILE",
            "AWS_SECURITY_TOKEN"
        ])
    );
    let levels: Vec<&str> = result
        .get("levels")
        .and_then(Value::as_array)
        .ok_or("levels")?
        .iter()
        .filter_map(|l| l["name"].as_str())
        .collect();
    assert_eq!(levels, ["account", "role"]);
    assert_eq!(at(&result, "/choiceLists"), json!(["region"]));

    let credentials = result
        .get("methods")
        .and_then(Value::as_array)
        .ok_or("methods")?
        .iter()
        .find(|m| m["name"] == "credentials")
        .ok_or("a credentials method")?;
    let secret_fields: Vec<&str> = credentials["fields"]
        .as_array()
        .ok_or("fields")?
        .iter()
        .filter(|f| f["secret"] == true)
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert_eq!(secret_fields, ["secretAccessKey", "sessionToken"]);

    let sso = result
        .get("methods")
        .and_then(Value::as_array)
        .ok_or("methods")?
        .iter()
        .find(|m| m["name"] == "sso")
        .ok_or("an sso method")?;
    assert_eq!(sso["label"], "AWS SSO");
    let fields: Vec<(&str, bool)> = sso["fields"]
        .as_array()
        .ok_or("fields")?
        .iter()
        .filter_map(|f| Some((f["name"].as_str()?, f["required"].as_bool()?)))
        .collect();
    assert_eq!(
        fields,
        [
            ("ssoStartUrl", true),
            ("ssoRegion", false),
            ("defaultRegion", false)
        ]
    );
    Ok(())
}

/// For keys that never expire, and for keys that do, which add
/// `AWS_CREDENTIAL_EXPIRATION`.
#[tokio::test]
async fn every_name_env_returns_is_one_configure_declares() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?
        .caller("ASIAOUT", ACCOUNT, ROLE_ARN)?;
    let mut app = App::start(aws, Environment::default()).await?;
    let configured = app
        .ok("configure", configure_params(&json!({})), "configureResult")
        .await?;
    let declared = configured
        .get("names")
        .and_then(Value::as_array)
        .ok_or("names")?;

    app.ok("signIn", keys_sign_in("AKIAKEYS", &[])?, "signInResult")
        .await?;
    let keys = app.ok("env", json!({}), "envResult").await?;
    let expiring = json!({
        "AWS_ACCESS_KEY_ID": "ASIAOUT",
        "AWS_SECRET_ACCESS_KEY": SECRET,
        "AWS_SESSION_TOKEN": TOKEN,
        "AWS_CREDENTIAL_EXPIRATION": "2026-11-24T19:00:00Z",
    });
    app.detect(
        json!([{"kind": "values", "from": "keys", "values": expiring}]),
        json!({}),
    )
    .await?;
    let expiring = app.ok("env", json!({}), "envResult").await?;
    assert!(values_of(&expiring)?.contains_key("AWS_CREDENTIAL_EXPIRATION"));

    for env in [keys, expiring] {
        for name in values_of(&env)?.keys() {
            assert!(declared.contains(&json!(name)), "{name} is not declared");
        }
    }
    Ok(())
}

/// The block's `defaultRegion` is the run's region when the credential and
/// the sign-in name none, and decides the partition the keys are checked in.
#[tokio::test]
async fn the_blocks_default_region_is_the_runs_when_nothing_else_names_one() -> TestResult {
    let aws = FakeAws::default().caller("AKIAGOV", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIAGOV"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
    ]);
    let mut app = App::serving(aws.clone(), env, Os::Unix)?;
    app.ok(
        "configure",
        configure_params(&json!({"defaultRegion": "us-gov-east-1"})),
        "configureResult",
    )
    .await?;
    let region = async |app: &mut App| -> Result<String, Box<dyn Error>> {
        let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
        Ok(values.get("AWS_REGION").ok_or("no region")?.0.clone())
    };

    let response = app.detect(json!([{"kind": "env"}]), json!({})).await?;
    assert_eq!(at(&response, "/result/source"), "env", "{response}");
    assert_eq!(region(&mut app).await?, "us-gov-east-1");

    app.ok(
        "signIn",
        keys_sign_in("AKIAGOV", &[("defaultRegion", "")])?,
        "signInResult",
    )
    .await?;
    assert_eq!(region(&mut app).await?, "us-gov-east-1");

    // The person's pick is over the block's.
    app.ok(
        "signIn",
        keys_sign_in("AKIAGOV", &[("defaultRegion", "us-gov-west-1")])?,
        "signInResult",
    )
    .await?;
    assert_eq!(region(&mut app).await?, "us-gov-west-1");

    let checked_in: Vec<String> = aws.calls().into_iter().map(|call| call.region).collect();
    assert_eq!(checked_in, ["us-gov-west-1"; 3]);
    Ok(())
}

/// Every problem with the settings at once, each by name.
#[tokio::test]
async fn settings_aws_does_not_have_or_a_bad_region_are_refused_by_name() -> TestResult {
    let mut app = App::serving(FakeAws::default(), Environment::default(), Os::Unix)?;
    let hidden =
        "AWS has no setting (a name that is not an identifier): its only setting is defaultRegion";
    for (settings, says, never) in [
        (
            json!({"defaultZone": "us-east-1a", "projectId": "p", "defaultRegion": "Ohio"}),
            vec![
                "AWS has no setting defaultZone, projectId",
                "settings.defaultRegion is invalid: \"Ohio\"",
            ],
            None,
        ),
        (
            json!({"defaultRegion": "Ohio"}),
            vec!["settings.defaultRegion is invalid: \"Ohio\""],
            Some("no setting"),
        ),
        (
            json!({"region": "us-west-2"}),
            vec!["AWS has no setting region: its only setting is defaultRegion"],
            Some("invalid"),
        ),
        (json!({"a".repeat(65): "x"}), vec![hidden], Some("aaaa")),
        (
            json!({"SENTINEL VALUE": "x"}),
            vec![hidden],
            Some("SENTINEL"),
        ),
    ] {
        let error = app
            .fails("configure", configure_params(&settings), "invalidParams")
            .await?;
        let message = at(&error, "/message");
        let message = message.as_str().ok_or("message")?;
        for part in says {
            assert!(message.contains(part), "{message} should say {part}");
        }
        if let Some(never) = never {
            assert!(!message.contains(never), "{message}");
        }
    }
    Ok(())
}

/// `configure`'s params, with the network the app passes.
fn network_params(network: &[(&str, &str)]) -> Result<Value, Box<dyn Error>> {
    let mut params = configure_params(&json!({}));
    let object = params.as_object_mut().ok_or("not an object")?;
    for (name, value) in network {
        object.insert((*name).to_owned(), json!(value));
    }
    Ok(params)
}

/// The CA bundle and the proxy reach the AWS client. A bundle that cannot
/// be read or holds no good certificate is refused by its path, and a proxy
/// that is not an http or https URL is refused without repeating it.
#[tokio::test]
async fn configure_refuses_a_ca_bundle_or_proxy_it_cannot_use_by_name() -> TestResult {
    let aws = FakeAws::default();
    App::start(aws.clone(), Environment::default()).await?;
    assert_eq!(
        aws.network()
            .map(|network| (network.ca_bundle, network.proxy)),
        Some((None, None))
    );
    let mut app = App::serving(aws.clone(), Environment::default(), Os::Unix)?;

    let dir = tempfile::tempdir()?;
    let file = |name: &str, bytes: &[u8]| -> Result<String, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, bytes)?;
        Ok(path.to_str().ok_or("a UTF-8 path")?.to_owned())
    };
    let missing = dir.path().join("missing.pem");
    let missing = missing.to_str().ok_or("a UTF-8 path")?;
    let folder = dir.path().to_str().ok_or("a UTF-8 path")?;
    let large = file("large.pem", &vec![b'#'; 1024 * 1024 + 1])?;
    let text = file("text.pem", b"not a certificate")?;
    let bad = file(
        "bad.pem",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )?;
    for (network, says) in [
        (vec![("caBundleFile", missing)], "does not exist"),
        (vec![("caBundleFile", folder)], "not a regular file"),
        (vec![("caBundleFile", large.as_str())], "larger than"),
        (vec![("caBundleFile", text.as_str())], "no PEM certificate"),
        (vec![("caBundleFile", bad.as_str())], "does not parse"),
        (
            vec![(
                "proxy",
                "socks5://user:test-proxy-password@proxy.example.com",
            )],
            "http or https",
        ),
        (
            vec![("proxy", "http://user:test-proxy-password@[::1")],
            "http or https",
        ),
    ] {
        let error = app
            .fails("configure", network_params(&network)?, "invalidParams")
            .await?;
        let message = at(&error, "/message");
        let message = message.as_str().ok_or("message")?;
        assert!(message.contains(says), "{message} should say {says}");
        assert!(!message.contains("test-proxy-password"), "{message}");
    }

    tls::make_certificates(dir.path())?;
    let bundle = dir.path().join("ca.pem");
    let bundle = bundle.to_str().ok_or("a UTF-8 path")?;
    let proxy = "http://user:test-proxy-password@proxy.example.com:3128";
    app.ok(
        "configure",
        network_params(&[("caBundleFile", bundle), ("proxy", proxy)])?,
        "configureResult",
    )
    .await?;
    let network = aws.network().ok_or("no network")?;
    assert_eq!(network.ca_bundle, Some(fs::read(bundle)?));
    assert_eq!(network.proxy.as_deref(), Some(proxy));
    assert!(!format!("{network:?}").contains("test-proxy-password"));

    // A bundle of exactly the largest size is read.
    let mut padded = fs::read(bundle)?;
    padded.resize(1024 * 1024, b'\n');
    let padded = file("padded.pem", &padded)?;
    App::serving(aws, Environment::default(), Os::Unix)?
        .ok(
            "configure",
            network_params(&[("caBundleFile", padded.as_str())])?,
            "configureResult",
        )
        .await?;
    Ok(())
}

// detect.

#[tokio::test]
async fn detect_finds_env_keys_and_checks_them_in_the_partition_of_their_region() -> TestResult {
    let aws = FakeAws::default().caller("AKIAGOV", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIAGOV"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_SESSION_TOKEN", TOKEN),
        ("AWS_REGION", "us-gov-east-1"),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    let response = app.detect(json!([{"kind": "env"}]), json!({})).await?;
    let result = &at(&response, "/result");
    assert_valid("detectResult", result)?;
    assert_eq!(result["found"], true, "{response}");
    assert_eq!(result["source"], "env");
    assert_eq!(at(result, "/identity/method"), "env");
    assert_eq!(at(result, "/identity/principal"), ROLE_ARN);
    assert_eq!(at(result, "/identity/kind"), "role");
    assert_eq!(at(result, "/identity/targets/account/id"), ACCOUNT);
    assert_eq!(at(result, "/identity/targets/account/name"), "sandbox");
    assert_eq!(at(result, "/identity/targets/role/id"), "deploy");
    assert_eq!(
        aws.calls(),
        [Call {
            access_key_id: "AKIAGOV".to_owned(),
            region: "us-gov-west-1".to_owned(),
        }]
    );

    // The run gets the detected keys and the environment's region, the
    // secret ones marked sensitive.
    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?;
    let both = vec!["env".to_owned(), "output".to_owned()];
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID"),
        Some(&("AKIAGOV".to_owned(), false, both.clone()))
    );
    assert_eq!(
        values.get("AWS_SECRET_ACCESS_KEY"),
        Some(&(SECRET.to_owned(), true, both.clone()))
    );
    assert_eq!(
        values.get("AWS_SESSION_TOKEN"),
        Some(&(TOKEN.to_owned(), true, both.clone()))
    );
    assert_eq!(
        values.get("AWS_REGION"),
        Some(&("us-gov-east-1".to_owned(), false, both.clone()))
    );
    assert_eq!(
        values.get("AWS_DEFAULT_REGION"),
        Some(&("us-gov-east-1".to_owned(), false, both))
    );
    assert_identity_values(
        &env,
        [ACCOUNT, "sandbox", ROLE_ARN, "deploy", "credentials"],
    )?;
    assert_eq!(values.len(), 10);
    Ok(())
}

/// `AWS_DEFAULT_REGION` stands in for an unset `AWS_REGION`, and the run
/// gets the region detection took in both names.
#[tokio::test]
async fn detection_takes_aws_region_over_aws_default_region() -> TestResult {
    let keys = [
        ("AWS_ACCESS_KEY_ID", "AKIAKEYS"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
    ];
    for (host, region) in [
        (&[("AWS_DEFAULT_REGION", "eu-west-1")][..], "eu-west-1"),
        (
            &[
                ("AWS_REGION", "ap-southeast-2"),
                ("AWS_DEFAULT_REGION", "eu-west-1"),
            ][..],
            "ap-southeast-2",
        ),
    ] {
        let aws = FakeAws::default().caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?;
        let mut app = App::start(aws, environment(&[&keys[..], host].concat())).await?;
        let found = app.detect(json!([{"kind": "env"}]), json!({})).await?;
        assert_eq!(at(&found, "/result/found"), true, "{found}");
        let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
        let both = ["AWS_REGION", "AWS_DEFAULT_REGION"]
            .map(|name| values.get(name).map(|(value, ..)| value.as_str()));
        assert_eq!(both, [Some(region); 2], "{host:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_prefixed_source_reads_only_its_own_names_and_an_unset_region_is_us_east_1() -> TestResult
{
    let aws = FakeAws::default()
        .caller("AKIADEV", OTHER_ACCOUNT, USER_ARN)?
        .caller("AKIAPROD", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIADEV"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("PROD_AWS_ACCESS_KEY_ID", "AKIAPROD"),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    // PROD_ has no secret key, and the unprefixed keys are never used for it.
    let response = app
        .detect(json!([{"kind": "env", "prefix": "PROD_"}]), json!({}))
        .await?;
    assert_eq!(
        at(&response, "/result"),
        json!({"found": false}),
        "{response}"
    );
    assert_eq!(aws.calls(), []);

    let env = environment(&[
        ("PROD_AWS_ACCESS_KEY_ID", "AKIAPROD"),
        ("PROD_AWS_SECRET_ACCESS_KEY", SECRET),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    let response = app
        .detect(json!([{"kind": "env", "prefix": "PROD_"}]), json!({}))
        .await?;
    assert_eq!(
        (
            at(&response, "/result/source"),
            at(&response, "/result/identity/method")
        ),
        (json!("env"), json!("env:PROD_")),
        "{response}"
    );
    assert_eq!(aws.calls().first().ok_or("no call")?.region, "us-east-1");
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID").ok_or("no key")?.0,
        "AKIAPROD"
    );
    assert_eq!(values.get("AWS_REGION").ok_or("no region")?.0, "us-east-1");
    assert_eq!(
        values.get("AWS_AUTH_TYPE").ok_or("no auth type")?.0,
        "credentials"
    );
    // No session token: the output is empty and the variable unset.
    assert_eq!(
        values.get("AWS_SESSION_TOKEN"),
        Some(&(String::new(), true, vec!["output".to_owned()]))
    );
    Ok(())
}

#[tokio::test]
async fn detect_reads_an_earlier_blocks_values() -> TestResult {
    let aws = FakeAws::default().caller("ASIAOUT", ACCOUNT, ROLE_ARN)?;
    let mut app = App::start(aws, Environment::default()).await?;
    let values = json!({
        "AWS_ACCESS_KEY_ID": "ASIAOUT",
        "AWS_SECRET_ACCESS_KEY": SECRET,
        "AWS_SESSION_TOKEN": TOKEN,
        "AWS_REGION": "eu-west-1",
        "AWS_CREDENTIAL_EXPIRATION": "2026-11-24T19:00:00Z",
    });
    let response = app
        .detect(
            json!([{"kind": "values", "from": "keys", "values": values}]),
            json!({}),
        )
        .await?;
    assert_eq!(at(&response, "/result/source"), "keys", "{response}");
    assert_eq!(at(&response, "/result/identity/method"), "values");
    assert_eq!(
        at(&response, "/result/identity/expiresAt"),
        "2026-11-24T19:00:00Z"
    );
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_eq!(at(&env, "/expiresAt"), "2026-11-24T19:00:00Z");
    let values = values_of(&env)?;
    assert_eq!(values.get("AWS_REGION").ok_or("no region")?.0, "eu-west-1");
    assert_eq!(
        values.get("AWS_AUTH_TYPE").ok_or("no auth type")?.0,
        "credentials"
    );
    Ok(())
}

#[tokio::test]
async fn a_credential_the_pins_rule_out_is_skipped_for_the_next_source() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIADEV", OTHER_ACCOUNT, USER_ARN)?
        .caller("AKIAPROD", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIADEV"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("PROD_AWS_ACCESS_KEY_ID", "AKIAPROD"),
        ("PROD_AWS_SECRET_ACCESS_KEY", SECRET),
    ]);
    let mut app = App::start(aws, env).await?;
    let both = json!([{"kind": "env"}, {"kind": "env", "prefix": "PROD_"}]);
    let response = app
        .detect(both.clone(), json!({"account": ACCOUNT, "role": "deploy"}))
        .await?;
    assert_eq!(
        (
            at(&response, "/result/source"),
            at(&response, "/result/identity/method")
        ),
        (json!("env"), json!("env:PROD_")),
        "{response}"
    );

    // With only the unprefixed source, the block learns why nothing matched.
    let error = app
        .fails(
            "detect",
            json!({"sources": [{"kind": "env"}], "pins": {"account": ACCOUNT}, "requirements": []}),
            "pinMismatch",
        )
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .ok_or("message")?;
    assert!(
        message.contains(OTHER_ACCOUNT) && message.contains(ACCOUNT),
        "{message}"
    );

    let error = app
        .fails(
            "detect",
            json!({"sources": [{"kind": "env"}], "pins": {"role": "deploy"}, "requirements": []}),
            "pinMismatch",
        )
        .await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .ok_or("message")?
            .contains(USER_ARN),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn keys_aws_refuses_fail_detect_with_its_reason() -> TestResult {
    let aws = FakeAws::default().failing(
        "AKIAOLD",
        AwsErrorKind::Expired,
        "ExpiredToken: The security token included in the request is expired",
    );
    let env = environment(&[
        ("PROD_AWS_ACCESS_KEY_ID", "AKIAOLD"),
        ("PROD_AWS_SECRET_ACCESS_KEY", SECRET),
    ]);
    let mut app = App::start(aws, env).await?;
    let error = app
        .fails(
            "detect",
            json!({"sources": [{"kind": "env", "prefix": "PROD_"}], "pins": {}, "requirements": []}),
            "expired",
        )
        .await?;
    let message = at(&error, "/message");
    let message = message.as_str().ok_or("message")?;
    assert!(
        message.starts_with("PROD_AWS_*: ") && message.contains("ExpiredToken"),
        "{error}"
    );

    let mut app = App::start(
        FakeAws::default().failing("AKIA", AwsErrorKind::Network, "dispatch failure"),
        environment(&[
            ("AWS_ACCESS_KEY_ID", "AKIA"),
            ("AWS_SECRET_ACCESS_KEY", SECRET),
        ]),
    )
    .await?;
    let error = app
        .fails(
            "detect",
            json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
            "network",
        )
        .await?;
    let message = at(&error, "/message");
    assert!(
        message.as_str().ok_or("message")?.starts_with("AWS_*: "),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn detect_refuses_bad_params_before_calling_aws() -> TestResult {
    let aws = FakeAws::default().caller("AKIA", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIA"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    for (params, names) in [
        (
            json!({"sources": [{"kind": "env"}, {"kind": "env", "prefix": "prod"}], "pins": {}, "requirements": []}),
            "\"prod\"",
        ),
        (
            json!({"sources": [{"kind": "env"}, {"kind": "named", "name": "cli"}], "pins": {}, "requirements": []}),
            "\"cli\"",
        ),
        (
            json!({"sources": [{"kind": "env"}], "pins": {"project": "p"}, "requirements": []}),
            "no level project",
        ),
        (
            json!({"sources": [{"kind": "env"}], "pins": {"account": "12345"}, "requirements": []}),
            "\"12345\"",
        ),
        (
            json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": [{"kind": "scopes", "scopes": ["s"]}]}),
            "requirements",
        ),
    ] {
        let error = app.fails("detect", params, "invalidParams").await?;
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .ok_or("message")?;
        assert!(message.contains(names), "{message} should name {names}");
    }
    assert_eq!(aws.calls(), []);
    Ok(())
}

#[tokio::test]
async fn a_region_that_is_not_one_names_its_variable() -> TestResult {
    let aws = FakeAws::default().caller("AKIA", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("PROD_AWS_ACCESS_KEY_ID", "AKIA"),
        ("PROD_AWS_SECRET_ACCESS_KEY", SECRET),
        ("PROD_AWS_REGION", "Oregon"),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    let error = app
        .fails(
            "detect",
            json!({"sources": [{"kind": "env", "prefix": "PROD_"}], "pins": {}, "requirements": []}),
            "invalidParams",
        )
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .ok_or("message")?;
    assert!(
        message.contains("PROD_AWS_REGION") && message.contains("\"Oregon\""),
        "{message}"
    );
    assert_eq!(aws.calls(), []);
    Ok(())
}

// signIn with static keys.

#[tokio::test]
async fn static_keys_sign_in_and_a_run_gets_them_with_the_chosen_region() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?
        .unaliased("AKIAKEYS");
    let mut app = App::start(aws.clone(), Environment::default()).await?;
    let identity = app
        .ok(
            "signIn",
            keys_sign_in(
                "AKIAKEYS",
                &[("defaultRegion", "ca-central-1"), ("sessionToken", "")],
            )?,
            "signInResult",
        )
        .await?;
    assert_eq!(at(&identity, "/principal"), USER_ARN);
    assert_eq!(at(&identity, "/kind"), "user");
    assert_eq!(at(&identity, "/method"), "credentials");
    assert!(identity.get("expiresAt").is_none(), "{identity}");
    assert_eq!(aws.calls().first().ok_or("no call")?.region, "us-east-1");

    let env = app.ok("env", json!({}), "envResult").await?;
    let values = values_of(&env)?;
    let both = vec!["env".to_owned(), "output".to_owned()];
    assert_eq!(
        values.get("AWS_ACCESS_KEY_ID"),
        Some(&("AKIAKEYS".to_owned(), false, both.clone()))
    );
    assert_eq!(
        values.get("AWS_SECRET_ACCESS_KEY"),
        Some(&(SECRET.to_owned(), true, both.clone()))
    );
    assert_eq!(
        values.get("AWS_REGION"),
        Some(&("ca-central-1".to_owned(), false, both.clone()))
    );
    assert_eq!(
        values.get("AWS_DEFAULT_REGION"),
        Some(&("ca-central-1".to_owned(), false, both))
    );
    // No session token: the output is empty and the variable unset.
    assert_eq!(
        values.get("AWS_SESSION_TOKEN"),
        Some(&(String::new(), true, vec!["output".to_owned()]))
    );
    assert_eq!(
        values.get("AWS_CREDENTIAL_EXPIRATION"),
        None,
        "keys that never expire"
    );
    // An IAM user with no alias: no role and no account name.
    assert_identity_values(&env, [OTHER_ACCOUNT, "", USER_ARN, "", "credentials"])?;
    Ok(())
}

#[tokio::test]
async fn root_keys_give_a_run_an_empty_role_name() -> TestResult {
    let aws = FakeAws::default().caller("AKIAROOT", OTHER_ACCOUNT, ROOT_ARN)?;
    let mut app = App::start(aws, Environment::default()).await?;
    app.ok("signIn", keys_sign_in("AKIAROOT", &[])?, "signInResult")
        .await?;
    let env = app.ok("env", json!({}), "envResult").await?;
    assert_identity_values(
        &env,
        [OTHER_ACCOUNT, "sandbox", ROOT_ARN, "", "credentials"],
    )?;
    Ok(())
}

#[tokio::test]
async fn a_sign_in_without_a_region_gives_both_names_us_east_1_whatever_the_host_has() -> TestResult
{
    let aws = FakeAws::default().caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?;
    let host = environment(&[
        ("AWS_REGION", "ap-southeast-2"),
        ("AWS_DEFAULT_REGION", "eu-west-1"),
    ]);
    let mut app = App::start(aws, host).await?;
    app.ok("signIn", keys_sign_in("AKIAKEYS", &[])?, "signInResult")
        .await?;
    let values = values_of(&app.ok("env", json!({}), "envResult").await?)?;
    let both = ["AWS_REGION", "AWS_DEFAULT_REGION"]
        .map(|name| values.get(name).map(|(value, ..)| value.as_str()));
    assert_eq!(both, [Some("us-east-1"); 2]);
    Ok(())
}

#[tokio::test]
async fn a_sign_in_names_every_missing_field() -> TestResult {
    let mut app = App::start(FakeAws::default(), Environment::default()).await?;
    let params = json!({"method": "credentials", "fields": {"accessKeyId": ""}, "pins": {}, "requirements": []});
    let error = app.fails("signIn", params, "invalidParams").await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .ok_or("message")?;
    for name in ["accessKeyId", "secretAccessKey"] {
        assert!(message.contains(name), "{message} should name {name}");
    }

    let error = app
        .fails(
            "signIn",
            keys_sign_in("AKIA", &[("defaultRegion", "Ohio")])?,
            "invalidParams",
        )
        .await?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .ok_or("message")?;
    assert!(
        message.contains("defaultRegion") && message.contains("\"Ohio\""),
        "{message}"
    );

    let error = app
        .fails(
            "signIn",
            json!({"method": "oauth", "fields": {}, "pins": {}, "requirements": []}),
            "invalidParams",
        )
        .await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .ok_or("message")?
            .contains("no sign-in method oauth"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn static_keys_for_another_account_than_the_pin_are_refused() -> TestResult {
    let aws = FakeAws::default().caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws.clone(), Environment::default()).await?;
    let mut params = keys_sign_in("AKIAKEYS", &[])?;
    params
        .as_object_mut()
        .ok_or("not an object")?
        .insert("pins".to_owned(), json!({"account": ACCOUNT}));
    app.fails("signIn", params, "pinMismatch").await?;
    app.fails("env", json!({}), "notSignedIn").await?;
    // Keys that are refused are never asked about the region.
    assert_eq!(aws.region_checks(), Vec::<String>::new());
    Ok(())
}

// The run's region.

/// As today's block warns: AWS asked in the region's partition, with the
/// keys, and only "not enabled" warns. A check that fails says nothing.
#[tokio::test]
async fn a_region_the_account_has_not_enabled_is_a_warning_never_an_error() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAKEYS", ACCOUNT, ROLE_ARN)?
        .region("ap-east-1", Ok(false))
        .region("us-gov-east-1", Ok(false))
        .region(
            "me-south-1",
            Err(AwsError::new(
                Service::Account,
                AwsErrorKind::Refused,
                "AccessDeniedException: not authorized to perform account:GetRegionOptStatus",
            )),
        );
    let mut app = App::start(aws.clone(), Environment::default()).await?;
    let mut warnings = Vec::new();
    for region in ["ap-east-1", "eu-west-1", "me-south-1", "us-gov-east-1"] {
        let identity = app
            .ok(
                "signIn",
                keys_sign_in("AKIAKEYS", &[("defaultRegion", region)])?,
                "signInResult",
            )
            .await?;
        assert_valid("identity", &identity)?;
        warnings.push(at(&identity, "/warnings"));
    }
    assert_eq!(
        warnings,
        [
            json!([{"message": "Region ap-east-1 is not enabled for this AWS account"}]),
            Value::Null,
            Value::Null,
            json!([{"message": "Region us-gov-east-1 is not enabled for this AWS account"}]),
        ]
    );
    assert_eq!(
        aws.region_checks(),
        [
            "ap-east-1 with AKIAKEYS in us-east-1",
            "eu-west-1 with AKIAKEYS in us-east-1",
            "me-south-1 with AKIAKEYS in us-east-1",
            "us-gov-east-1 with AKIAKEYS in us-gov-west-1",
        ]
    );
    Ok(())
}

/// Detected keys warn as signed-in ones do.
#[tokio::test]
async fn detected_keys_in_a_region_not_enabled_warn() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAENV", ACCOUNT, ROLE_ARN)?
        .region("ap-east-1", Ok(false));
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIAENV"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_REGION", "ap-east-1"),
    ]);
    let mut app = App::start(aws, env).await?;
    let response = app.detect(json!([{"kind": "env"}]), json!({})).await?;
    assert_eq!(
        at(&response, "/result/identity/warnings"),
        json!([{"message": "Region ap-east-1 is not enabled for this AWS account"}]),
        "{response}"
    );
    Ok(())
}

// choices.

/// Asked in the partition's home region with the run's keys.
#[tokio::test]
async fn the_region_list_is_the_regions_aws_lists_for_the_runs_keys_by_label() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAKEYS", ACCOUNT, ROLE_ARN)?
        .lists_regions(Ok(&["us-gov-west-1", "us-gov-east-1"]))?;
    let mut app = App::start(aws.clone(), Environment::default()).await?;
    app.ok(
        "signIn",
        keys_sign_in("AKIAKEYS", &[("defaultRegion", "us-gov-east-1")])?,
        "signInResult",
    )
    .await?;
    let listed = app
        .ok("choices", json!({"list": "region"}), "choicesResult")
        .await?;
    assert_eq!(
        listed,
        json!({"choices": [
            {"value": "us-gov-east-1", "label": "us-gov-east-1"},
            {"value": "us-gov-west-1", "label": "us-gov-west-1"},
        ]})
    );
    assert_eq!(aws.region_lists(), ["AKIAKEYS in us-gov-west-1"]);
    Ok(())
}

#[tokio::test]
async fn the_region_list_needs_a_live_sign_in() -> TestResult {
    let aws = FakeAws::default().caller("ASIA", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "ASIA"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_CREDENTIAL_EXPIRATION", "2026-11-24T17:59:59Z"),
    ]);
    let mut app = App::start(aws.clone(), env).await?;
    app.fails("choices", json!({"list": "region"}), "notSignedIn")
        .await?;
    let response = app.detect(json!([{"kind": "env"}]), json!({})).await?;
    assert_eq!(at(&response, "/result/found"), true, "{response}");
    app.fails("choices", json!({"list": "region"}), "expired")
        .await?;
    assert_eq!(aws.region_lists(), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn the_region_list_takes_no_parent() -> TestResult {
    let mut app = App::start(FakeAws::default(), Environment::default()).await?;
    let error = app
        .fails(
            "choices",
            json!({"list": "region", "parent": "us-east-1"}),
            "invalidParams",
        )
        .await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .ok_or("message")?
            .contains("takes no parent"),
        "{error}"
    );
    Ok(())
}

/// The keys work: AWS denies only the list.
#[tokio::test]
async fn a_region_list_aws_denies_is_access_denied() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAKEYS", ACCOUNT, ROLE_ARN)?
        .lists_regions(Err(AwsError::new(
            Service::Account,
            AwsErrorKind::Denied,
            "AccessDeniedException",
        )))?;
    let mut app = App::start(aws, Environment::default()).await?;
    app.ok("signIn", keys_sign_in("AKIAKEYS", &[])?, "signInResult")
        .await?;
    let error = app
        .fails("choices", json!({"list": "region"}), "accessDenied")
        .await?;
    assert_eq!(
        at(&error, "/message"),
        "AWS denied account:ListRegions (AccessDeniedException): a region typed in still works",
        "{error}"
    );
    Ok(())
}

// env and signOut.

#[tokio::test]
async fn env_needs_a_sign_in_and_sign_out_drops_it() -> TestResult {
    let aws = FakeAws::default().caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws, Environment::default()).await?;
    app.fails("env", json!({}), "notSignedIn").await?;
    app.ok("signIn", keys_sign_in("AKIAKEYS", &[])?, "signInResult")
        .await?;
    app.ok("env", json!({}), "envResult").await?;
    app.ok("signOut", json!({}), "signOutResult").await?;
    app.fails("env", json!({}), "notSignedIn").await?;
    Ok(())
}

#[tokio::test]
async fn the_plugins_debug_shows_its_credential_but_never_a_secret() -> TestResult {
    let aws = FakeAws::default().caller("AKIADEBUG", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIADEBUG"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_SESSION_TOKEN", TOKEN),
    ]);
    let plugin = AwsPlugin::new(
        connect(aws),
        FixedClock(OffsetDateTime::parse(NOW, &Rfc3339)?),
        env,
        Os::Unix,
    );
    let params: DetectParams = serde_json::from_value(
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )?;
    plugin
        .configure(serde_json::from_value(configure_params(&json!({})))?)
        .await?;
    plugin.detect(params).await?;
    let shown = format!("{plugin:?}");
    // Only the detected credential's keys show as redacted secrets.
    assert!(shown.contains("Secret(redacted)"), "{shown}");
    assert!(!shown.contains(SECRET) && !shown.contains(TOKEN), "{shown}");
    Ok(())
}

/// Called directly, not through the transport, the plugin still needs
/// `configure` first.
#[tokio::test]
async fn an_unconfigured_plugin_refuses_detect() -> TestResult {
    let plugin = AwsPlugin::new(
        connect(FakeAws::default()),
        FixedClock(OffsetDateTime::parse(NOW, &Rfc3339)?),
        Environment::default(),
        Os::Unix,
    );
    let params: DetectParams = serde_json::from_value(
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )?;
    let refused = plugin.detect(params).await.err();
    assert_eq!(
        refused.map(|error| error.kind()),
        Some(ErrorKind::NotConfigured)
    );
    Ok(())
}

#[tokio::test]
async fn keys_past_their_expiration_are_expired() -> TestResult {
    let aws = FakeAws::default().caller("ASIA", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "ASIA"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_CREDENTIAL_EXPIRATION", "2026-11-24T17:59:59Z"),
    ]);
    let mut app = App::start(aws, env).await?;
    let response = app.detect(json!([{"kind": "env"}]), json!({})).await?;
    assert_eq!(at(&response, "/result/found"), true, "{response}");
    let error = app.fails("env", json!({}), "expired").await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .ok_or("message")?
            .contains("2026-11-24T17:59:59Z"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn targets_and_select_have_nothing_to_choose_for_static_keys() -> TestResult {
    let aws = FakeAws::default().caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws, Environment::default()).await?;
    app.fails("targets", json!({"level": "account"}), "notSignedIn")
        .await?;
    let signed_in = app
        .ok("signIn", keys_sign_in("AKIAKEYS", &[])?, "signInResult")
        .await?;
    // An IAM user has no role, settled, so Runbooks asks no targets for it.
    assert_eq!(
        at(&signed_in, "/targets"),
        json!({"account": {"id": OTHER_ACCOUNT, "name": "sandbox"}, "role": null})
    );
    app.fails("targets", json!({"level": "account"}), "invalidParams")
        .await?;
    let error = app
        .fails("targets", json!({"level": "project"}), "invalidParams")
        .await?;
    assert!(
        at(&error, "/message")
            .as_str()
            .ok_or("message")?
            .contains("no level project"),
        "{error}"
    );
    app.fails(
        "select",
        json!({"targets": {"account": ACCOUNT}}),
        "invalidParams",
    )
    .await?;
    Ok(())
}

/// No AWS level is optional, so a null is refused, before the plugin looks
/// for a sign-in to choose in.
#[tokio::test]
async fn select_refuses_a_null_at_either_level() -> TestResult {
    let mut app = App::start(FakeAws::default(), Environment::default()).await?;
    for targets in [
        json!({"account": null}),
        json!({"account": ACCOUNT, "role": null}),
    ] {
        let error = app
            .fails("select", json!({"targets": targets}), "invalidParams")
            .await?;
        assert!(
            at(&error, "/message")
                .as_str()
                .ok_or("message")?
                .contains("is null, but level"),
            "{error}"
        );
    }
    Ok(())
}

// Secrets.

#[tokio::test]
async fn a_secret_leaves_the_plugin_only_in_envs_result() -> TestResult {
    let aws = FakeAws::default()
        .caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?
        .caller("AKIAENV", ACCOUNT, ROLE_ARN)?;
    let env = environment(&[
        ("AWS_ACCESS_KEY_ID", "AKIAENV"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_SESSION_TOKEN", TOKEN),
        ("BAD_AWS_ACCESS_KEY_ID", "AKIABAD"),
        ("BAD_AWS_SECRET_ACCESS_KEY", SECRET),
        ("BAD_AWS_REGION", SECRET),
    ]);
    let mut app = App::start(aws, env).await?;
    // Every path that handles a secret: detection that finds, refuses and
    // cannot read one; sign-ins that succeed and fail; each error.
    app.detect(json!([{"kind": "env", "prefix": "BAD_"}]), json!({}))
        .await?;
    app.detect(json!([{"kind": "env"}]), json!({"account": OTHER_ACCOUNT}))
        .await?;
    app.detect(
        json!([{"kind": "values", "from": "keys", "values": {"AWS_ACCESS_KEY_ID": "AKIAWHO", "AWS_SECRET_ACCESS_KEY": SECRET, "AWS_SESSION_TOKEN": TOKEN}}]),
        json!({}),
    )
    .await?;
    app.detect(json!([{"kind": "env"}]), json!({})).await?;
    app.call(
        "signIn",
        keys_sign_in("AKIAWHO", &[("sessionToken", TOKEN)])?,
    )
    .await?;
    app.call(
        "signIn",
        keys_sign_in("AKIAKEYS", &[("sessionToken", TOKEN), ("nope", SECRET)])?,
    )
    .await?;
    app.call(
        "signIn",
        keys_sign_in("AKIAKEYS", &[("sessionToken", TOKEN)])?,
    )
    .await?;
    app.call("env", json!({})).await?;

    let mut env_lines = 0;
    for (method, line) in &app.written {
        if method == "env" {
            env_lines += 1;
            assert!(line.contains(SECRET) && line.contains(TOKEN), "{line}");
        } else {
            assert!(
                !line.contains(SECRET) && !line.contains(TOKEN),
                "{method} wrote a secret: {line}"
            );
        }
    }
    assert_eq!(env_lines, 1);
    Ok(())
}

/// Each refusal says which it is: a level AWS has, fixed for these keys, or
/// a level AWS does not have. Before a sign-in there is nothing to choose.
#[tokio::test]
async fn targets_says_whether_aws_has_the_level() -> TestResult {
    let aws = FakeAws::default().caller("AKIAKEYS", OTHER_ACCOUNT, USER_ARN)?;
    let mut app = App::start(aws, Environment::default()).await?;
    app.fails("targets", json!({"level": "account"}), "notSignedIn")
        .await?;
    app.ok("signIn", keys_sign_in("AKIAKEYS", &[])?, "signInResult")
        .await?;
    for (level, message) in [
        (
            "account",
            "AWS has no account to choose for these credentials: their account and role are fixed",
        ),
        (
            "role",
            "AWS has no role to choose for these credentials: their account and role are fixed",
        ),
        ("project", "targets: this plugin has no level project"),
    ] {
        let error = app
            .fails("targets", json!({"level": level}), "invalidParams")
            .await?;
        assert_eq!(at(&error, "/message"), message, "{level}");
    }
    Ok(())
}

/// What the form shows for static keys: the method's label, and each field's
/// name, label and whether it is required.
#[tokio::test]
async fn the_static_keys_method_is_labelled_for_the_form() -> TestResult {
    let mut app = App::start(FakeAws::default(), Environment::default()).await?;
    let result = app
        .ok(
            "configure",
            json!({"protocolVersion": PROTOCOL_VERSION, "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(), "callTimeoutsMillis": runbooks_limits()}),
            "configureResult",
        )
        .await?;
    let credentials = result
        .get("methods")
        .and_then(Value::as_array)
        .ok_or("methods")?
        .iter()
        .find(|m| m["name"] == "credentials")
        .ok_or("a credentials method")?;
    assert_eq!(credentials["label"], "Static Credentials");
    let fields: Vec<(&str, &str, bool)> = credentials["fields"]
        .as_array()
        .ok_or("fields")?
        .iter()
        .filter_map(|f| {
            Some((
                f["name"].as_str()?,
                f["label"].as_str()?,
                f["required"].as_bool()?,
            ))
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("accessKeyId", "Access Key ID", true),
            ("secretAccessKey", "Secret Access Key", true),
            ("sessionToken", "Session Token", false),
            ("defaultRegion", "Default Region", false),
        ]
    );
    Ok(())
}

/// A field the method doesn't have refuses a sign-in even when every field
/// it needs is set, and each refusal says only what is wrong.
#[tokio::test]
async fn an_unknown_field_alone_refuses_a_sign_in() -> TestResult {
    let mut app = App::start(FakeAws::default(), Environment::default()).await?;
    let error = app
        .fails(
            "signIn",
            keys_sign_in("AKIA", &[("nope", "x")])?,
            "invalidParams",
        )
        .await?;
    let says = |error: &Value, words: &str| {
        at(error, "/message")
            .as_str()
            .is_some_and(|message| message.contains(words) && !message.contains("needs"))
    };
    assert!(says(&error, "no field nope"), "{error}");
    let error = app
        .fails(
            "signIn",
            keys_sign_in("AKIA", &[("SENTINEL VALUE", "x")])?,
            "invalidParams",
        )
        .await?;
    assert!(says(&error, "not an identifier"), "{error}");
    assert!(!error.to_string().contains("SENTINEL"), "{error}");
    let missing = json!({"method": "credentials", "fields": {"accessKeyId": "AKIA"}, "pins": {}, "requirements": []});
    let error = app.fails("signIn", missing, "invalidParams").await?;
    assert_eq!(
        at(&error, "/message"),
        "the credentials method needs secretAccessKey"
    );
    Ok(())
}

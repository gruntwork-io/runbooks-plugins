//! Runs the binary that ships, with the real AWS SDK, and no network: AWS's
//! endpoints are reached only through the proxy `configure` names, on a
//! loopback port that refuses every tunnel, and the instance's and
//! container's credential endpoints are loopback servers.

use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};

#[path = "support/tls.rs"]
mod tls;

type TestResult = Result<(), Box<dyn Error>>;

/// Longer than a refused loopback connection takes, even on Windows.
const WAIT: Duration = Duration::from_secs(30);

const SECRET: &str = "test-secret-access-key-as-long-as-a-real";

const TOKEN: &str = "test-oidc-token";

/// The member of `value` at JSON Pointer `pointer`, or `null` if there is none.
fn at(value: &Value, pointer: &str) -> Value {
    value.pointer(pointer).cloned().unwrap_or(Value::Null)
}

/// What Runbooks sends in `callTimeoutsMillis`.
fn runbooks_limits() -> Value {
    json!({"configure": 30_000, "detect": 120_000, "targets": 120_000, "select": 120_000, "env": 120_000, "signOut": 60_000, "signIn": 900_000})
}

/// A proxy on a loopback port that refuses every tunnel, and the first line
/// of each request it got.
fn refusing_proxy() -> std::io::Result<(String, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let _refused: std::io::Result<()> = stream.and_then(|stream| refuse(&stream, &seen));
        }
    });
    Ok((url, asked))
}

fn refuse(stream: &TcpStream, seen: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.trim_end().is_empty() {
            break;
        }
        head.push(line.trim_end().to_owned());
    }
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(head.join("\n"));
    let mut stream = reader.into_inner();
    stream.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
}

/// The hosts the proxy was asked to tunnel to, a retry's repeats once.
/// Fails if any request showed the secret or the token.
fn tunnels(asked: &Mutex<Vec<String>>) -> Vec<String> {
    let asked = asked.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(
        asked
            .iter()
            .all(|head| !head.contains(SECRET) && !head.contains(TOKEN)),
        "{asked:?}"
    );
    let mut hosts: Vec<String> = asked
        .iter()
        .map(|head| head.strip_prefix("CONNECT ").unwrap_or(head))
        .filter_map(|target| Some(target.split(' ').next()?.to_owned()))
        .collect();
    hosts.dedup();
    hosts
}

/// Whether `answer` is a network error whose message holds each of `names`.
fn is_network_naming(answer: &Value, names: &[&str]) -> bool {
    at(answer, "/error/data/kind") == "network"
        && answer
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|message| names.iter().all(|name| message.contains(name)))
}

/// A loopback server that answers as the EC2 instance metadata service and
/// as a container credentials endpoint at `/container`, over HTTPS with
/// `tls`, with `keys` giving the body each answers for a key id, and each
/// request it got as "<method> <path>", with its Authorization header if
/// any.
fn credential_endpoints(
    keys: fn(&str) -> String,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<(String, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    let url = format!("{scheme}://{}", listener.local_addr()?);
    let got = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&got);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let _answered: std::io::Result<()> = stream.and_then(|stream| match &tls {
                Some(config) => {
                    let connection =
                        ServerConnection::new(Arc::clone(config)).map_err(std::io::Error::other)?;
                    let mut tls = StreamOwned::new(connection, stream);
                    give_keys(&mut tls, keys, &seen)?;
                    tls.conn.send_close_notify();
                    tls.flush()
                }
                None => give_keys(stream, keys, &seen),
            });
        }
    });
    Ok((url, got))
}

/// Serves the test certificate `tls::make_certificates` wrote in `dir`.
fn tls_server(dir: &Path) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    let chain =
        CertificateDer::pem_file_iter(dir.join("localhost.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(dir.join("localhost-key.pem"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    Ok(Arc::new(config))
}

fn keys(id: &str) -> String {
    json!({"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": id, "SecretAccessKey": SECRET,
        "Token": TOKEN, "Expiration": "2099-01-01T00:00:00Z"})
    .to_string()
}

fn give_keys(
    stream: impl Read + Write,
    keys: fn(&str) -> String,
    seen: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    let mut asked = request.split(' ').take(2).collect::<Vec<_>>().join(" ");
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.trim_end().split_once(": ") else {
            break;
        };
        if name.eq_ignore_ascii_case("authorization") {
            asked = format!("{asked} {value}");
        }
    }
    let (headers, body) = match asked.as_str() {
        "PUT /latest/api/token" => (
            "x-aws-ec2-metadata-token-ttl-seconds: 21600\r\n",
            "imds-session".to_owned(),
        ),
        "GET /latest/meta-data/iam/security-credentials/" => ("", "instance-role".to_owned()),
        "GET /latest/meta-data/iam/security-credentials/instance-role" => {
            ("", keys("test-instance-key-id"))
        }
        "GET /container container-auth" => ("", keys("test-container-key-id")),
        _ => ("", String::new()),
    };
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(asked);
    write!(
        reader.get_mut(),
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Starts the binary once, untimed, with its input closed, which ends it, so
/// no test times its first start.
fn warm_up() -> std::io::Result<()> {
    let status = Command::new(env!("CARGO_BIN_EXE_runbooks-credential-aws"))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("warmed up with {status}")))
    }
}

/// The binary that ships, with `vars` its whole environment.
fn plugin(vars: &[(&str, &str)]) -> std::io::Result<Child> {
    warm_up()?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_runbooks-credential-aws"));
    command
        .env_clear()
        .envs(vars.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Windows cannot open a socket without SystemRoot.
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command.spawn()
}

type Answer = Result<Value, Box<dyn Error>>;

/// A call to `child`: it writes the request and reads one answer.
fn speak(child: &mut Child) -> Result<impl FnMut(i64, &str, Value) -> Answer, Box<dyn Error>> {
    let mut stdin = child.stdin.take().ok_or("stdin")?;
    let stdout = child.stdout.take().ok_or("stdout")?;
    let (lines, received) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    Ok(move |id: i64, method: &str, params: Value| {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{request}")?;
        let line = received.recv_timeout(WAIT)??;
        Ok(serde_json::from_str(&line)?)
    })
}

/// A config file in `dir` whose profile `ci` assumes `ci-role` with a token
/// file beside it.
fn web_identity_profile(dir: &Path) -> std::io::Result<PathBuf> {
    let token = dir.join("token");
    std::fs::write(&token, TOKEN)?;
    let config = dir.join("config");
    let role = "arn:aws:iam::111122223333:role/ci-role";
    let profile = format!(
        "[profile ci]\nrole_arn = {role}\nweb_identity_token_file = {}\n",
        token.display()
    );
    std::fs::write(&config, profile)?;
    Ok(config)
}

#[test]
fn the_binary_answers_over_stdio_and_reports_an_unreachable_aws_as_network() -> TestResult {
    let (proxy, asked) = refusing_proxy()?;
    // The environment's proxy and endpoints, on a port that was free a
    // moment ago, are not the plugin's: only the app's `proxy` is, to AWS's
    // own endpoints.
    let closed_port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let elsewhere = format!("http://127.0.0.1:{closed_port}");
    let elsewhere = elsewhere.as_str();
    let files = tempfile::tempdir()?;
    let config = web_identity_profile(files.path())?;
    let mut child = plugin(&[
        ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_CONFIG_FILE", config.to_str().ok_or("a UTF-8 path")?),
        ("HTTPS_PROXY", elsewhere),
        ("ALL_PROXY", elsewhere),
        ("AWS_ENDPOINT_URL", elsewhere),
        ("AWS_ENDPOINT_URL_STS", elsewhere),
    ])?;
    let mut call = speak(&mut child)?;

    // A CA bundle the real client cannot use is refused by name, and a
    // proxy is never repeated.
    let not_a_bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let not_a_bundle = not_a_bundle.to_str().ok_or("a UTF-8 path")?;
    let refused = call(
        1,
        "configure",
        json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
            "callTimeoutsMillis": runbooks_limits(), "caBundleFile": not_a_bundle, "proxy": proxy}),
    )?;
    assert_eq!(
        at(&refused, "/error/data/kind"),
        "invalidParams",
        "{refused}"
    );
    assert!(
        at(&refused, "/error/message")
            .as_str()
            .is_some_and(|message| message.contains("no PEM certificate")),
        "{refused}"
    );
    let certificates = tempfile::tempdir()?;
    tls::make_certificates(certificates.path())?;
    let bundle = certificates.path().join("ca.pem");
    let configured = call(
        2,
        "configure",
        json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
            "callTimeoutsMillis": runbooks_limits(),
            "caBundleFile": bundle.to_str().ok_or("a UTF-8 path")?, "proxy": proxy}),
    )?;
    assert_eq!(at(&configured, "/result/cloud"), "aws", "{configured}");

    let detected = call(
        3,
        "detect",
        json!({"sources": [{"kind": "env"}], "pins": {}, "requirements": []}),
    )?;
    assert!(
        is_network_naming(&detected, &["STS", "us-east-1"]),
        "{detected}"
    );

    // Each sign-in's first call takes the same route out.
    let signed_in = call(
        4,
        "signIn",
        json!({"method": "sso", "fields": {"ssoStartUrl": "https://my-org.awsapps.com/start", "ssoRegion": "eu-west-1"}, "pins": {}, "requirements": []}),
    )?;
    assert!(
        is_network_naming(&signed_in, &["SSO OIDC", "eu-west-1"]),
        "{signed_in}"
    );
    let signed_in = call(
        5,
        "signIn",
        json!({"method": "profile", "fields": {"profile": "ci"}, "pins": {}, "requirements": []}),
    )?;
    assert!(
        is_network_naming(&signed_in, &["STS", "ci-role"]),
        "{signed_in}"
    );

    assert_eq!(
        tunnels(&asked),
        [
            "sts.us-east-1.amazonaws.com:443",
            "oidc.eu-west-1.amazonaws.com:443",
            "sts.us-east-1.amazonaws.com:443"
        ]
    );

    // Closing standard input, which `call` owns, stops the plugin.
    drop(call);
    let (exited, status) = mpsc::channel();
    thread::spawn(move || {
        // The test has already failed if nothing is waiting for this.
        let _unwatched = exited.send(child.wait());
    });
    assert!(status.recv_timeout(WAIT)??.success());
    Ok(())
}

/// A role's source keys come from the instance metadata service or the
/// container endpoint the environment names, straight from the plugin, and
/// only the role's call goes through the proxy.
#[test]
fn a_role_takes_its_keys_from_the_instance_or_container_endpoint_past_the_proxy() -> TestResult {
    let (proxy, asked) = refusing_proxy()?;
    let (endpoints, got) = credential_endpoints(keys, None)?;
    let files = tempfile::tempdir()?;
    let config = files.path().join("config");
    std::fs::write(
        &config,
        "[profile instance]\nrole_arn = arn:aws:iam::111122223333:role/instance-deploy\ncredential_source = Ec2InstanceMetadata\n\n\
         [profile container]\nrole_arn = arn:aws:iam::111122223333:role/container-deploy\ncredential_source = EcsContainer\n",
    )?;
    // A host name, which aws-config resolves to check it is loopback.
    let container = format!("{}/container", endpoints.replace("127.0.0.1", "localhost"));
    let mut child = plugin(&[
        ("AWS_CONFIG_FILE", config.to_str().ok_or("a UTF-8 path")?),
        ("AWS_EC2_METADATA_SERVICE_ENDPOINT", &endpoints),
        ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &container),
        ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "container-auth"),
    ])?;
    let mut call = speak(&mut child)?;
    let configured = call(
        1,
        "configure",
        json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
            "callTimeoutsMillis": runbooks_limits(), "proxy": proxy}),
    )?;
    assert_eq!(at(&configured, "/result/cloud"), "aws", "{configured}");

    for (id, profile) in [(2, "instance"), (3, "container")] {
        let signed_in = call(
            id,
            "signIn",
            json!({"method": "profile", "fields": {"profile": profile}, "pins": {}, "requirements": []}),
        )?;
        assert!(
            is_network_naming(&signed_in, &["STS", &format!("{profile}-deploy")]),
            "{signed_in}"
        );
    }
    assert_eq!(
        *got.lock().unwrap_or_else(PoisonError::into_inner),
        [
            "PUT /latest/api/token",
            "GET /latest/meta-data/iam/security-credentials/",
            "GET /latest/meta-data/iam/security-credentials/instance-role",
            "GET /container container-auth",
        ]
    );
    assert_eq!(tunnels(&asked), ["sts.us-east-1.amazonaws.com:443"]);
    Ok(())
}

/// A container endpoint served over HTTPS is trusted through `caBundleFile`,
/// as AWS's own endpoints are, and not without it.
#[test]
fn the_container_endpoint_trusts_the_ca_bundle() -> TestResult {
    let (proxy, _asked) = refusing_proxy()?;
    let certificates = tempfile::tempdir()?;
    tls::make_certificates(certificates.path())?;
    let (endpoint, got) = credential_endpoints(keys, Some(tls_server(certificates.path())?))?;
    let files = tempfile::tempdir()?;
    let config = files.path().join("config");
    std::fs::write(
        &config,
        "[profile container]\nrole_arn = arn:aws:iam::111122223333:role/container-deploy\ncredential_source = EcsContainer\n",
    )?;
    let container = format!("{}/container", endpoint.replace("127.0.0.1", "localhost"));
    let bundle = certificates.path().join("ca.pem");
    let bundle = bundle.to_str().ok_or("a UTF-8 path")?;
    for (configure, reached) in [
        (
            json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
                "callTimeoutsMillis": runbooks_limits(), "proxy": proxy}),
            "container credentials",
        ),
        (
            json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
                "callTimeoutsMillis": runbooks_limits(), "proxy": proxy, "caBundleFile": bundle}),
            "STS",
        ),
    ] {
        let mut child = plugin(&[
            ("AWS_CONFIG_FILE", config.to_str().ok_or("a UTF-8 path")?),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &container),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "container-auth"),
        ])?;
        let mut call = speak(&mut child)?;
        let configured = call(1, "configure", configure)?;
        assert_eq!(at(&configured, "/result/cloud"), "aws", "{configured}");
        let signed_in = call(
            2,
            "signIn",
            json!({"method": "profile", "fields": {"profile": "container"}, "pins": {}, "requirements": []}),
        )?;
        assert!(is_network_naming(&signed_in, &[reached]), "{signed_in}");
    }
    assert_eq!(
        *got.lock().unwrap_or_else(PoisonError::into_inner),
        ["GET /container container-auth"]
    );
    Ok(())
}

/// A source's failure says which source failed, and repeats neither what
/// the endpoint answered nor the endpoint's URL.
#[test]
fn a_source_that_gives_no_keys_never_repeats_the_endpoint() -> TestResult {
    const MARKER: &str = "endpoint-said-this";
    fn refusal(_id: &str) -> String {
        json!({"Code": "AssumeRoleUnauthorizedAccess", "Message": format!("{MARKER} denied")})
            .to_string()
    }
    let (endpoints, got) = credential_endpoints(refusal, None)?;
    let files = tempfile::tempdir()?;
    let config = files.path().join("config");
    std::fs::write(
        &config,
        "[profile instance]\nrole_arn = arn:aws:iam::111122223333:role/instance-deploy\ncredential_source = Ec2InstanceMetadata\n\n\
         [profile container]\nrole_arn = arn:aws:iam::111122223333:role/container-deploy\ncredential_source = EcsContainer\n",
    )?;
    // Not loopback, so aws-config refuses it without a request.
    let container = format!("http://user:{MARKER}@10.255.255.1/creds");
    let mut child = plugin(&[
        ("AWS_CONFIG_FILE", config.to_str().ok_or("a UTF-8 path")?),
        ("AWS_EC2_METADATA_SERVICE_ENDPOINT", &endpoints),
        ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &container),
    ])?;
    let mut call = speak(&mut child)?;
    call(
        1,
        "configure",
        json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
            "callTimeoutsMillis": runbooks_limits()}),
    )?;
    for (id, profile, source) in [
        (2, "instance", "EC2 instance metadata"),
        (3, "container", "container credentials"),
    ] {
        let signed_in = call(
            id,
            "signIn",
            json!({"method": "profile", "fields": {"profile": profile}, "pins": {}, "requirements": []}),
        )?;
        assert!(is_network_naming(&signed_in, &[source]), "{signed_in}");
        let message = at(&signed_in, "/error/message").to_string();
        assert!(!message.contains(MARKER), "{message}");
        assert!(!message.contains("10.255.255.1"), "{message}");
    }
    let asked = got.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(
        asked.contains(&"GET /latest/meta-data/iam/security-credentials/instance-role".to_owned()),
        "{asked:?}"
    );
    Ok(())
}

/// With keys, an SSO profile and an instance role to ask about, neither the
/// proxy nor the instance's and container's endpoints get a request. The
/// sign-in after `configure` shows that both record one.
#[test]
fn with_detection_off_configure_lists_the_profiles_and_sends_nothing() -> TestResult {
    let (proxy, asked) = refusing_proxy()?;
    let (endpoints, got) = credential_endpoints(keys, None)?;
    let files = tempfile::tempdir()?;
    let config = files.path().join("config");
    std::fs::write(
        &config,
        format!(
            "[profile dev]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = {SECRET}\n\n\
             [profile instance]\nrole_arn = arn:aws:iam::111122223333:role/instance-deploy\ncredential_source = Ec2InstanceMetadata\n\n\
             [profile sso-dev]\nsso_start_url = https://my-org.awsapps.com/start\nsso_region = eu-west-1\nsso_account_id = 111122223333\nsso_role_name = Admin\n"
        ),
    )?;
    let container = format!("{}/container", endpoints.replace("127.0.0.1", "localhost"));
    let mut child = plugin(&[
        ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        ("AWS_SECRET_ACCESS_KEY", SECRET),
        ("AWS_CONFIG_FILE", config.to_str().ok_or("a UTF-8 path")?),
        ("AWS_EC2_METADATA_SERVICE_ENDPOINT", &endpoints),
        ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &container),
        ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "container-auth"),
    ])?;
    let mut call = speak(&mut child)?;
    let configured = call(
        1,
        "configure",
        json!({"protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": std::env::temp_dir(),
            "callTimeoutsMillis": runbooks_limits(), "proxy": proxy, "detectionOff": true}),
    )?;
    let methods = at(&configured, "/result/methods");
    let listed: Vec<&Value> = methods
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|method| method["fields"].as_array())
        .flatten()
        .filter_map(|field| field["choices"].as_array())
        .flatten()
        .map(|choice| &choice["value"])
        .collect();
    assert_eq!(listed, ["dev", "instance"], "{configured}");
    let requests = || got.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(tunnels(&asked).is_empty(), "{asked:?}");
    assert!(requests().is_empty(), "{got:?}");

    call(
        2,
        "signIn",
        json!({"method": "profile", "fields": {"profile": "instance"}, "pins": {}, "requirements": []}),
    )?;
    assert_eq!(tunnels(&asked), ["sts.us-east-1.amazonaws.com:443"]);
    assert_eq!(
        requests(),
        [
            "PUT /latest/api/token",
            "GET /latest/meta-data/iam/security-credentials/",
            "GET /latest/meta-data/iam/security-credentials/instance-role",
        ]
    );
    Ok(())
}

#[test]
fn the_binary_exits_with_failure_when_it_cannot_write_its_output_or_its_error() -> TestResult {
    warm_up()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_runbooks-credential-aws"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // With both readers gone, writing the answer fails, and so does writing
    // that failure to standard error.
    drop(child.stdout.take());
    drop(child.stderr.take());
    let mut stdin = child.stdin.take().ok_or("stdin")?;
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "configure", "params": {
        "protocolVersion": "1", "caller": "runbooks/0.31.0", "stateDir": "/unused",
        "callTimeoutsMillis": runbooks_limits()}});
    writeln!(stdin, "{request}")?;

    let (exited, status) = mpsc::channel();
    thread::spawn(move || {
        // The test has already failed if nothing is waiting for this.
        let _unwatched = exited.send(child.wait());
    });
    // Standard input stays open: the failed write alone ends the plugin.
    let status = status.recv_timeout(WAIT)??;
    drop(stdin);
    assert_eq!(status.code(), Some(1), "{status}");
    Ok(())
}

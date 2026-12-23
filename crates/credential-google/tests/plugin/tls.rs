//! The real HTTPS client through a proxy that inspects TLS, as some networks
//! run: it opens each tunnel itself and answers inside it with a certificate
//! its own CA signed. The plugin trusts it only when `caBundleFile` holds
//! that CA. Every connection stays on loopback.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Url;
use runbooks_credential_google::{
    ApiError, FetchError, GoogleApi, GooglePlugin, HttpApi, MAX_RESPONSE_BYTES,
    MAX_SUBJECT_TOKEN_BYTES, Network, OAuthError, Secret, StsHost, SubjectRequest, TokenExchange,
    TokenRequest,
};
use runbooks_plugin_protocol::PROTOCOL_VERSION;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Map, Value, json};

use crate::support::{
    App, BARE_TOKEN, CLOUD_PLATFORM, NOW, TestResult, USER_EMAIL, WAIT, at, detect, host,
    openssl_output, runbooks_limits,
};

/// A self-signed CA. Made fresh each time, no platform trusts it.
const CA_CONFIG: &str = "\
[req]
prompt = no
distinguished_name = dn
x509_extensions = ext
[dn]
CN = Runbooks Google plugin test CA (tests only)
[ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
";

/// The certificate the proxy answers with, for Google's API hosts and the
/// host of [`TOKEN_REQUEST_URL`].
const GOOGLE_CONFIG: &str = "\
[req]
prompt = no
distinguished_name = dn
[dn]
CN = oauth2.googleapis.com
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:oauth2.googleapis.com,DNS:cloudresourcemanager.googleapis.com,DNS:compute.googleapis.com,DNS:sts.googleapis.com,DNS:sts.us-east1.rep.googleapis.com,DNS:iamcredentials.googleapis.com,DNS:token.actions.example.invalid
";

/// An OIDC token request URL, as GitHub Actions gives one.
const TOKEN_REQUEST_URL: &str = "https://token.actions.example.invalid/idtoken?audience=sts";
const REQUEST_TOKEN: &str = "SENTINEL-REQUEST-TOKEN";
const URL_SUBJECT_TOKEN: &str = "eyJ.from-url";

/// An EC P-256 key, its curve named: rustls takes only a named curve, and
/// macOS's openssl writes the curve's parameters out in full unless told.
const P256: [&str; 6] = [
    "-algorithm",
    "EC",
    "-pkeyopt",
    "ec_paramgen_curve:P-256",
    "-pkeyopt",
    "ec_param_enc:named_curve",
];

/// The longest request the proxy reads.
const MAX_HEAD: u64 = 64 * 1024;

const FEDERATED_TOKEN: &str = "ya29.SENTINEL-FEDERATED";
const IMPERSONATED_TOKEN: &str = "ya29.impersonated";
const WORKFORCE_TOKEN: &str = "ya29.workforce";
/// `client:secret`, as HTTP Basic sends it.
const WORKFORCE_CLIENT: &str = "Basic Y2xpZW50OnNlY3JldA==";
const WORKFORCE_PRINCIPAL: &str =
    "principal://iam.googleapis.com/locations/global/workforcePools/pool/subject/ana";

/// zones.list's two pages, in the shape of
/// <https://docs.cloud.google.com/compute/docs/reference/rest/v1/zones/list>
/// and <https://docs.cloud.google.com/compute/docs/reference/rest/v1/zones>.
const ZONES_PAGE_1: &str = r#"{
  "kind": "compute#zoneList",
  "id": "projects/sandbox-1234/zones",
  "items": [
    {
      "kind": "compute#zone",
      "id": "2000",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-central1-a",
      "description": "us-central1-a",
      "status": "UP",
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/us-central1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-central1-a",
      "availableCpuPlatforms": ["Intel Cascade Lake", "AMD Milan"],
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2001",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-central1-b",
      "description": "us-central1-b",
      "status": "DOWN",
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/us-central1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-central1-b",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2002",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "europe-west9-a",
      "description": "europe-west9-a",
      "status": "DOWN",
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/europe-west9",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/europe-west9-a",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2003",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-east1-a",
      "description": "us-east1-a",
      "status": "UP",
      "deprecated": {
        "state": "DELETED",
        "replacement": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-east1-b",
        "deleted": "2025-01-01T00:00:00.000-08:00"
      },
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/us-east1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-east1-a",
      "supportsPzs": false
    }
  ],
  "nextPageToken": "page-2",
  "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones"
}"#;

const ZONES_PAGE_2: &str = r#"{
  "kind": "compute#zoneList",
  "id": "projects/sandbox-1234/zones",
  "items": [
    {
      "kind": "compute#zone",
      "id": "2004",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-east1-b",
      "description": "us-east1-b",
      "status": "UP",
      "deprecated": {"state": "DEPRECATED"},
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/us-east1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-east1-b",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2005",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-east1-c",
      "description": "us-east1-c",
      "status": "UP",
      "deprecated": {"state": "OBSOLETE"},
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/us-east1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-east1-c",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2006",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "asia-east1-a",
      "description": "asia-east1-a",
      "status": "UP",
      "deprecated": {"state": "ACTIVE"},
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/asia-east1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/asia-east1-a",
      "availableCpuPlatforms": ["Intel Broadwell"],
      "supportsPzs": true
    },
    {
      "kind": "compute#zone",
      "id": "2007",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "me-west1-a\u001b",
      "description": "me-west1-a",
      "status": "UP",
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/me-west1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/me-west1-a",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2008",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "me-central1-a",
      "description": "me-central1-a",
      "status": "UP",
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/me-central1\u001b",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/me-central1-a",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2009",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-west1-a",
      "description": "us-west1-a",
      "status": "UP",
      "region": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/regions/us-west1/",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-west1-a",
      "supportsPzs": false
    },
    {
      "kind": "compute#zone",
      "id": "2010",
      "creationTimestamp": "1969-12-31T16:00:00.000-08:00",
      "name": "us-south1-a",
      "description": "us-south1-a",
      "status": "UP",
      "region": "us-south1",
      "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones/us-south1-a",
      "supportsPzs": false
    }
  ],
  "selfLink": "https://www.googleapis.com/compute/v1/projects/sandbox-1234/zones"
}"#;

/// zones.list's 403 in Compute Engine's older format, with no `ErrorInfo`.
const ZONES_REFUSED: &str = r#"{"error":{"code":403,"message":"Required 'compute.zones.list' permission for 'projects/sandbox-1234'","errors":[{"message":"Required 'compute.zones.list' permission for 'projects/sandbox-1234'","domain":"global","reason":"forbidden"}]}}"#;

fn global_sts() -> Result<StsHost, &'static str> {
    StsHost::of_token_url("https://sts.googleapis.com/v1/oauthtoken").ok_or("not an STS token URL")
}

/// Writes to `dir` a new test CA, `ca.pem`, and a certificate it signs for
/// Google's API hosts, `google.pem`, with its key, `google-key.pem`. All are
/// EC P-256 and valid for two days. A missing `openssl` fails the test.
fn make_certificates(dir: &Path) -> TestResult {
    fs::write(dir.join("ca.cnf"), CA_CONFIG)?;
    fs::write(dir.join("google.cnf"), GOOGLE_CONFIG)?;
    let openssl = |args: &[&str]| openssl_output(dir, args, b"");
    openssl(&[&["genpkey"], &P256[..], &["-out", "ca-key.pem"]].concat())?;
    openssl(&[
        "req",
        "-new",
        "-x509",
        "-config",
        "ca.cnf",
        "-key",
        "ca-key.pem",
        "-sha256",
        "-days",
        "2",
        "-out",
        "ca.pem",
    ])?;
    openssl(&[&["genpkey"], &P256[..], &["-out", "google-key.pem"]].concat())?;
    openssl(&[
        "req",
        "-new",
        "-config",
        "google.cnf",
        "-key",
        "google-key.pem",
        "-sha256",
        "-out",
        "google.csr",
    ])?;
    openssl(&[
        "x509",
        "-req",
        "-in",
        "google.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca-key.pem",
        "-set_serial",
        "2",
        "-sha256",
        "-days",
        "2",
        "-extfile",
        "google.cnf",
        "-extensions",
        "ext",
        "-out",
        "google.pem",
    ])?;
    Ok(())
}

/// A proxy on a loopback port that inspects TLS, with the certificates in
/// `dir`. Its URL, and the request line of every request it reads, the
/// tunnel's `CONNECT` among them.
fn inspecting_proxy(dir: &Path) -> TestResult<(String, Arc<Mutex<Vec<String>>>)> {
    let chain =
        CertificateDer::pem_file_iter(dir.join("google.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(dir.join("google-key.pem"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?,
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lines);
    thread::spawn(move || {
        for stream in listener.incoming() {
            // A connection that fails fails only its own call.
            let _served: io::Result<()> = stream.and_then(|stream| tunnel(stream, &config, &seen));
        }
    });
    Ok((url, lines))
}

/// STS's refresh of a workforce pool user, or its introspection: active for
/// [`WORKFORCE_TOKEN`] alone. Both take the client in a Basic header.
fn workforce_answer(request: &Head) -> (&'static str, String) {
    if request.header("authorization") != Some(WORKFORCE_CLIENT) {
        return (
            "401 Unauthorized",
            json!({"error": "invalid_client"}).to_string(),
        );
    }
    if request.line.starts_with("POST /v1/oauthtoken ") {
        let token = json!({
            "access_token": WORKFORCE_TOKEN,
            "expires_in": 3599,
            "token_type": "Bearer",
        });
        return ("200 OK", token.to_string());
    }
    let body = String::from_utf8_lossy(&request.body);
    let token = body
        .split('&')
        .next()
        .and_then(|field| field.strip_prefix("token="));
    let info = match token {
        Some(WORKFORCE_TOKEN) => json!({
            "active": true,
            "client_id": "client",
            "exp": NOW + 3599,
            "scope": CLOUD_PLATFORM,
            "username": WORKFORCE_PRINCIPAL,
        }),
        Some("ya29.nameless") => json!({"active": true, "scope": CLOUD_PLATFORM}),
        Some("ya29.scopeless") => json!({"active": true, "username": WORKFORCE_PRINCIPAL}),
        Some("ya29.escape") => json!({"active": true, "username": "ana\u{1b}[2J\nroot"}),
        _ => json!({"active": false}),
    };
    ("200 OK", info.to_string())
}

/// Accepts the tunnel `stream` asks for but reaches nowhere: it answers the
/// one request inside itself as Google would, from the answers in Google's
/// reference docs.
fn tunnel(
    stream: TcpStream,
    config: &Arc<ServerConfig>,
    seen: &Mutex<Vec<String>>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(WAIT))?;
    let connect = read_request((&stream).take(MAX_HEAD))?;
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(connect.line);
    (&stream).write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;

    let connection = ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(connection, stream);
    let request = read_request((&mut tls).take(MAX_HEAD))?;
    let (status, body) = answer(&request);
    {
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.push(request.line.clone());
        if let Some(basic) = request
            .header("authorization")
            .filter(|value| value.starts_with("Basic "))
        {
            seen.push(format!("authorization: {basic}"));
        }
        if !request.body.is_empty() {
            seen.push(String::from_utf8_lossy(&request.body).into_owned());
        }
    }
    write!(
        tls,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    tls.conn.send_close_notify();
    tls.flush()
}

/// What Google answers `request`: STS's token exchange, IAM Credentials'
/// `generateAccessToken` for the federated token, Resource Manager's
/// `searchProjects`, its first project's ID `..`, a page of zones.list (a 403
/// for project `sandbox-1234`), or tokeninfo. Or, for the token request URL,
/// GitHub's answer to its request token, and for `GET /bytes/N`, N bytes.
fn answer(request: &Head) -> (&'static str, String) {
    if request.lacks_length() {
        return (
            "411 Length Required",
            "POST requests require a Content-length header.".to_owned(),
        );
    }
    if request
        .line
        .starts_with("GET /compute/v1/projects/sandbox-1234/zones?")
    {
        return ("403 Forbidden", ZONES_REFUSED.to_owned());
    }
    if request.line.starts_with("GET /compute/v1/projects/") {
        let page = if request.line.contains("&pageToken=page-2 ") {
            ZONES_PAGE_2
        } else {
            ZONES_PAGE_1
        };
        return ("200 OK", page.to_owned());
    }
    if let Some(bytes) = request
        .line
        .strip_prefix("GET /bytes/")
        .and_then(|rest| rest.split(' ').next()?.parse().ok())
    {
        return ("200 OK", "e".repeat(bytes));
    }
    let bearer = request.header("authorization");
    if request.line.starts_with("GET /idtoken?") {
        if bearer != Some(&format!("Bearer {REQUEST_TOKEN}")) {
            return ("401 Unauthorized", String::new());
        }
        let token = json!({"count": 1, "value": URL_SUBJECT_TOKEN});
        return ("200 OK", token.to_string());
    }
    if request.line.starts_with("POST /v1/token ") {
        // STS refuses a request with an Authorization header.
        if bearer.is_some() {
            return (
                "400 Bad Request",
                json!({"error": "invalid_request"}).to_string(),
            );
        }
        let token = json!({
            "access_token": FEDERATED_TOKEN,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 3599,
        });
        return ("200 OK", token.to_string());
    }
    if request.line.starts_with("POST /v1/oauthtoken ")
        || request.line.starts_with("POST /v1/introspect ")
    {
        return workforce_answer(request);
    }
    if request.line.contains(":generateAccessToken ") {
        if bearer != Some(&format!("Bearer {FEDERATED_TOKEN}")) {
            let denied = json!({"error": {"code": 401, "status": "UNAUTHENTICATED"}});
            return ("401 Unauthorized", denied.to_string());
        }
        let token =
            json!({"accessToken": IMPERSONATED_TOKEN, "expireTime": "2027-01-15T09:00:00Z"});
        return ("200 OK", token.to_string());
    }
    if request.line.starts_with("GET /v3/projects:search?") {
        let project = |number: u64, id: &str, name: &str| {
            json!({
                "name": format!("projects/{number}"),
                "parent": "organizations/123456789012",
                "projectId": id,
                "state": "ACTIVE",
                "displayName": name,
                "createTime": "2026-01-15T09:00:00.000Z",
                "updateTime": "2026-01-15T09:00:00.000Z",
                "etag": "W/\"9c3e7f12a4d8\"",
            })
        };
        let page = json!({"projects": [
            project(415_104_041_261, "..", "Dot segment"),
            project(415_104_041_262, "sandbox-1234", "Sandbox"),
        ]});
        return ("200 OK", page.to_string());
    }
    let mut info = json!({
        "email": USER_EMAIL,
        "sub": "1234567890",
        "scope": CLOUD_PLATFORM,
        "exp": (NOW + 1800).to_string(),
    })
    .to_string();
    // A `Bearer pad-N` token's answer is padded with spaces to N bytes.
    if let Some(size) = bearer
        .and_then(|bearer| bearer.strip_prefix("Bearer pad-"))
        .and_then(|size| size.parse::<usize>().ok())
    {
        info.push_str(&" ".repeat(size.saturating_sub(info.len())));
    }
    ("200 OK", info)
}

/// A request: its request line, its header lines and its body.
struct Head {
    line: String,
    headers: Vec<String>,
    body: Vec<u8>,
}

impl Head {
    /// Google answers 411 to a POST that gives its body no length.
    fn lacks_length(&self) -> bool {
        self.line.starts_with("POST ")
            && self.header("content-length").is_none()
            && self.header("transfer-encoding").is_none()
    }

    fn header(&self, wanted: &str) -> Option<&str> {
        self.headers.iter().find_map(|header| {
            let (name, value) = header.split_once(':')?;
            name.eq_ignore_ascii_case(wanted).then_some(value.trim())
        })
    }
}

/// The request `stream` starts with, its body read to its Content-Length.
/// The client sends nothing past a tunnel's head until it is answered, so
/// nothing past the request is lost.
fn read_request(stream: impl Read) -> io::Result<Head> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim_end().is_empty() {
            break;
        }
        headers.push(header.trim_end().to_owned());
    }
    let mut head = Head {
        line: line.trim_end().to_owned(),
        headers,
        body: Vec::new(),
    };
    let length = head
        .header("content-length")
        .and_then(|length| length.parse().ok())
        .unwrap_or(0);
    head.body = vec![0; length];
    reader.read_exact(&mut head.body)?;
    Ok(head)
}

/// Starts the plugin with its real HTTPS client and a bare access token in
/// the environment, and configures it with the `network` params, such as
/// `proxy`.
async fn start(dir: &Path, network: &[(&str, &str)]) -> TestResult<App> {
    let params = configure_params(dir, network)?;
    let mut app = serving()?;
    app.ok("configure", "configureResult", params).await?;
    Ok(app)
}

fn serving() -> TestResult<App> {
    App::serving(GooglePlugin::new(
        host(&[("GOOGLE_OAUTH_ACCESS_TOKEN", BARE_TOKEN)]),
        Box::new(HttpApi::new),
    ))
}

/// `configure`'s params, with a `stateDir` under `dir` and the `network`
/// params.
fn configure_params(dir: &Path, network: &[(&str, &str)]) -> TestResult<Value> {
    let state_dir = dir.join("state");
    let mut params = Map::from_iter([
        ("protocolVersion".to_owned(), json!(PROTOCOL_VERSION)),
        ("caller".to_owned(), json!("runbooks/0.31.0")),
        ("callTimeoutsMillis".to_owned(), runbooks_limits()),
        (
            "stateDir".to_owned(),
            json!(state_dir.to_str().ok_or("a temp dir is UTF-8")?),
        ),
    ]);
    params.extend(
        network
            .iter()
            .map(|(name, value)| ((*name).to_owned(), json!(value))),
    );
    Ok(Value::Object(params))
}

/// A CA bundle past 1 MiB is refused even when it holds a CA the plugin
/// could use, and so is a FIFO, whose read would wait for a writer.
#[tokio::test]
async fn configure_refuses_a_ca_bundle_past_1_mib_or_that_is_no_regular_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let mut pem = fs::read(dir.path().join("ca.pem"))?;
    pem.resize(1024 * 1024 + 1, b'\n');
    let large = dir.path().join("large.pem");
    fs::write(&large, pem)?;
    let mut refused = vec![large];
    if cfg!(unix) {
        let fifo = dir.path().join("fifo.pem");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(made.success(), "mkfifo: {made}");
        refused.push(fifo);
    }
    for bundle in refused {
        let shown = bundle.to_str().ok_or("a temp dir is UTF-8")?;
        let params = configure_params(dir.path(), &[("caBundleFile", shown)])?;
        let mut app = serving()?;
        let refusal = app.error("configure", params, "invalidParams");
        // Shorter than the app's own wait, so this one ends the read.
        match tokio::time::timeout(Duration::from_secs(5), refusal).await {
            Ok(refused) => refused?,
            Err(_waiting) => {
                // Opening the FIFO to write ends a read waiting for a writer.
                drop(fs::OpenOptions::new().write(true).open(&bundle)?);
                return Err(format!("configure was still reading {shown} after 5 s").into());
            }
        };
    }
    Ok(())
}

/// A CA bundle is bytes: a comment that is not UTF-8 is not refused.
#[tokio::test]
async fn a_ca_bundle_with_a_comment_that_is_not_utf8_is_accepted() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let bundle = dir.path().join("latin-1.pem");
    let ca = fs::read(dir.path().join("ca.pem"))?;
    fs::write(
        &bundle,
        [b"# Autorit\xe9 de test\n".as_slice(), &ca].concat(),
    )?;
    let bundle = bundle.to_str().ok_or("a temp dir is UTF-8")?;
    start(dir.path(), &[("caBundleFile", bundle)]).await?;
    Ok(())
}

#[tokio::test]
async fn without_its_ca_a_proxy_that_inspects_tls_is_a_tls_error() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, seen) = inspecting_proxy(dir.path())?;
    let mut app = start(dir.path(), &[("proxy", &proxy)]).await?;

    app.error("detect", detect(&json!([{"kind": "env"}])), "tlsError")
        .await?;
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        ["CONNECT oauth2.googleapis.com:443 HTTP/1.1"],
        "the handshake fails before any request"
    );
    for (method, line) in app.close().await? {
        assert!(!line.contains(BARE_TOKEN), "{method}: {line}");
    }
    Ok(())
}

#[tokio::test]
async fn with_its_ca_in_ca_bundle_file_the_plugin_reaches_google_through_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, seen) = inspecting_proxy(dir.path())?;
    let bundle = dir.path().join("ca.pem");
    let bundle = bundle.to_str().ok_or("a temp dir is UTF-8")?;
    let mut app = start(dir.path(), &[("proxy", &proxy), ("caBundleFile", bundle)]).await?;

    let found = app
        .ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    assert_eq!(at(&found, "/identity/principal"), USER_EMAIL, "{found}");
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        [
            "CONNECT oauth2.googleapis.com:443 HTTP/1.1",
            "POST /tokeninfo HTTP/1.1"
        ]
    );
    Ok(())
}

/// Both lists read every page of the selected project's zones.list, keeping
/// the zones that are up, not deprecated, and whose name and region's are
/// Compute Engine names. A region's name is its URL's last segment, empty
/// after a trailing slash. A project ID holding `/`, `?` and `#` stays one
/// path segment.
#[tokio::test]
async fn the_zone_lists_read_every_page_of_compute_engines_zones() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, seen) = inspecting_proxy(dir.path())?;
    let bundle = dir.path().join("ca.pem");
    let bundle = bundle.to_str().ok_or("a temp dir is UTF-8")?;
    let mut app = start(dir.path(), &[("proxy", &proxy), ("caBundleFile", bundle)]).await?;
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    let project = json!({"targets": {"project": "sandbox-1234/x?y#z"}});
    app.ok("select", "selectResult", project).await?;

    let zones = app
        .ok("choices", "choicesResult", json!({"list": "zone"}))
        .await?;
    assert_eq!(
        zones,
        json!({"choices": [
            {"value": "asia-east1-a", "label": "asia-east1-a"},
            {"value": "us-central1-a", "label": "us-central1-a"},
            {"value": "us-south1-a", "label": "us-south1-a"},
        ]})
    );
    let regions = app
        .ok("choices", "choicesResult", json!({"list": "region"}))
        .await?;
    assert_eq!(
        regions,
        json!({"choices": [
            {"value": "asia-east1", "label": "asia-east1"},
            {"value": "us-central1", "label": "us-central1"},
            {"value": "us-south1", "label": "us-south1"},
        ]})
    );
    let connect = "CONNECT compute.googleapis.com:443 HTTP/1.1";
    let path = "GET /compute/v1/projects/sandbox-1234%2Fx%3Fy%23z/zones?maxResults=500";
    let pages = [
        connect.to_owned(),
        format!("{path} HTTP/1.1"),
        connect.to_owned(),
        format!("{path}&pageToken=page-2 HTTP/1.1"),
    ];
    let detected = [
        "CONNECT oauth2.googleapis.com:443 HTTP/1.1".to_owned(),
        "POST /tokeninfo HTTP/1.1".to_owned(),
    ];
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        [&detected[..], &pages, &pages].concat()
    );
    Ok(())
}

/// A 403 that names no reason lists everything zones.list needs.
#[tokio::test]
async fn a_zones_list_refused_without_a_reason_names_all_it_needs() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, _seen) = inspecting_proxy(dir.path())?;
    let bundle = dir.path().join("ca.pem");
    let bundle = bundle.to_str().ok_or("a temp dir is UTF-8")?;
    let mut app = start(dir.path(), &[("proxy", &proxy), ("caBundleFile", bundle)]).await?;
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;
    let project = json!({"targets": {"project": "sandbox-1234"}});
    app.ok("select", "selectResult", project).await?;

    let error = app
        .error("choices", json!({"list": "zone"}), "accessDenied")
        .await?;
    assert_eq!(
        at(&error, "/message"),
        "Google refused to list Compute Engine zones in project \"sandbox-1234\". That needs the Compute Engine API enabled there, a compute or cloud-platform scope, and compute.zones.list on the project."
    );
    Ok(())
}

#[tokio::test]
async fn a_project_google_lists_with_an_id_a_url_path_drops_is_left_out() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, _seen) = inspecting_proxy(dir.path())?;
    let bundle = dir.path().join("ca.pem");
    let bundle = bundle.to_str().ok_or("a temp dir is UTF-8")?;
    let mut app = start(dir.path(), &[("proxy", &proxy), ("caBundleFile", bundle)]).await?;
    app.ok("detect", "detectResult", detect(&json!([{"kind": "env"}])))
        .await?;

    let listed = app
        .ok("targets", "targetsResult", json!({"level": "project"}))
        .await?;
    assert_eq!(
        listed,
        json!({"targets": [{"id": "sandbox-1234", "name": "Sandbox"}]})
    );
    Ok(())
}

#[tokio::test]
async fn a_subject_token_is_exchanged_at_sts_and_impersonates_at_iam_credentials() -> TestResult {
    const SA: &str = "ci@sandbox-1234.iam.gserviceaccount.com";
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    let audience = "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/ci/providers/github";
    let exchange = TokenExchange {
        audience: audience.to_owned(),
        subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_owned(),
        subject_token: Secret::new("eyJ.subject"),
        scope: CLOUD_PLATFORM,
    };
    let federated = api.exchange(&exchange).await?;
    assert_eq!(federated.expose(), FEDERATED_TOKEN);
    let delegate = "projects/-/serviceAccounts/hop@sandbox-1234.iam.gserviceaccount.com";
    let impersonated = api
        .impersonate(&federated, SA, &[delegate.to_owned()], CLOUD_PLATFORM)
        .await?;
    assert_eq!(impersonated.expose(), IMPERSONATED_TOKEN);

    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let [sts, exchanged, form, iam, impersonating, body] = seen.as_slice() else {
        return Err(format!("{seen:?}").into());
    };
    assert_eq!(
        [sts, exchanged, iam, impersonating],
        [
            "CONNECT sts.googleapis.com:443 HTTP/1.1",
            "POST /v1/token HTTP/1.1",
            "CONNECT iamcredentials.googleapis.com:443 HTTP/1.1",
            &format!("POST /v1/projects/-/serviceAccounts/{SA}:generateAccessToken HTTP/1.1"),
        ]
    );
    let form: BTreeMap<String, String> = Url::parse(&format!("http://form.invalid/?{form}"))?
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(
        form,
        BTreeMap::from(
            [
                ("audience", audience),
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange"
                ),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:access_token"
                ),
                ("scope", CLOUD_PLATFORM),
                ("subject_token", "eyJ.subject"),
                ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        )
    );
    assert_eq!(
        serde_json::from_str::<Value>(body)?,
        json!({"delegates": [delegate], "scope": [CLOUD_PLATFORM]})
    );
    Ok(())
}

/// Both calls go to the STS host the login config's `token_url` names.
#[tokio::test]
async fn a_workforce_login_is_refreshed_and_introspected_at_its_sts() -> TestResult {
    for host in ["sts.googleapis.com", "sts.us-east1.rep.googleapis.com"] {
        let sts = StsHost::of_token_url(&format!("https://{host}/v1/oauthtoken"))
            .ok_or("not an STS token URL")?;
        let dir = tempfile::tempdir()?;
        make_certificates(dir.path())?;
        let (proxy, seen) = inspecting_proxy(dir.path())?;
        let api = HttpApi::new(&Network {
            ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
            proxy: Some(proxy),
        })?;
        let client_secret = Secret::new("secret");
        let token = api
            .token(TokenRequest::WorkforceRefresh {
                sts: sts.clone(),
                client_id: "client".to_owned(),
                client_secret: client_secret.clone(),
                refresh_token: Secret::new("1//refresh"),
            })
            .await?;
        assert_eq!(token.access_token.expose(), WORKFORCE_TOKEN);
        let info = api
            .introspect(&sts, &token.access_token, "client", &client_secret)
            .await?;
        assert_eq!(
            (info.subject.as_deref(), info.scopes),
            (Some(WORKFORCE_PRINCIPAL), vec![CLOUD_PLATFORM.to_owned()])
        );
        let inactive = api
            .introspect(&sts, &Secret::new("ya29.expired"), "client", &client_secret)
            .await;
        assert!(
            matches!(inactive, Err(ApiError::Refused(OAuthError::InvalidToken))),
            "{inactive:?}"
        );

        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let connect = format!("CONNECT {host}:443 HTTP/1.1");
        let client = format!("authorization: {WORKFORCE_CLIENT}");
        let introspect = "POST /v1/introspect HTTP/1.1".to_owned();
        let hint = "token_type_hint=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token";
        assert_eq!(
            seen,
            [
                connect.clone(),
                "POST /v1/oauthtoken HTTP/1.1".to_owned(),
                client.clone(),
                "grant_type=refresh_token&refresh_token=1%2F%2Frefresh".to_owned(),
                connect.clone(),
                introspect.clone(),
                client.clone(),
                format!("token={WORKFORCE_TOKEN}&{hint}"),
                connect,
                introspect,
                client,
                format!("token=ya29.expired&{hint}"),
            ]
        );
    }
    Ok(())
}

/// Introspection names the user, so an answer naming none, or one that
/// can't be shown as is, is refused.
#[tokio::test]
async fn an_introspection_naming_no_plain_user_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, _seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    for token in ["ya29.nameless", "ya29.escape"] {
        let info = api
            .introspect(
                &global_sts()?,
                &Secret::new(token),
                "client",
                &Secret::new("secret"),
            )
            .await;
        assert!(matches!(info, Err(ApiError::Unnamed)), "{token}: {info:?}");
    }
    Ok(())
}

/// RFC 7662 makes `scope` optional. An introspection without one grants none.
#[tokio::test]
async fn an_introspection_without_a_scope_grants_none() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, _seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    let info = api
        .introspect(
            &global_sts()?,
            &Secret::new("ya29.scopeless"),
            "client",
            &Secret::new("secret"),
        )
        .await?;
    assert_eq!(
        (info.subject.as_deref(), info.scopes.len()),
        (Some(WORKFORCE_PRINCIPAL), 0)
    );
    Ok(())
}

/// A client ID and refresh token holding separators reach STS encoded, as
/// one Basic header and one form field each.
#[tokio::test]
async fn a_workforce_logins_hostile_values_stay_inside_their_fields() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    let refused = api
        .token(TokenRequest::WorkforceRefresh {
            sts: global_sts()?,
            client_id: "a:b\nc\u{e9}".to_owned(),
            client_secret: Secret::new("secret"),
            refresh_token: Secret::new("r&grant_type=x"),
        })
        .await;
    assert!(
        matches!(refused, Err(ApiError::Refused(OAuthError::InvalidClient))),
        "{refused:?}"
    );
    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let basic = format!(
        "authorization: Basic {}",
        STANDARD.encode("a:b\nc\u{e9}:secret")
    );
    assert_eq!(
        seen,
        [
            "CONNECT sts.googleapis.com:443 HTTP/1.1",
            "POST /v1/oauthtoken HTTP/1.1",
            basic.as_str(),
            "grant_type=refresh_token&refresh_token=r%26grant_type%3Dx",
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_url_source_is_fetched_through_the_proxy_with_its_headers() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    let bearer = format!("Bearer {REQUEST_TOKEN}");
    let request = SubjectRequest::new(TOKEN_REQUEST_URL, [("Authorization", bearer.as_str())])?;
    let body = api.subject_token(&request).await?;
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"count": 1, "value": URL_SUBJECT_TOKEN})
    );

    let unauthorized = SubjectRequest::new(TOKEN_REQUEST_URL, [])?;
    let refused = api.subject_token(&unauthorized).await;
    assert!(
        matches!(refused, Err(FetchError::Status(401))),
        "{refused:?}"
    );
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        [
            "CONNECT token.actions.example.invalid:443 HTTP/1.1",
            "GET /idtoken?audience=sts HTTP/1.1",
        ]
        .repeat(2)
    );
    Ok(())
}

#[tokio::test]
async fn a_google_answer_is_read_up_to_max_response_bytes() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, _seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    let padded = |size: usize| Secret::new(format!("pad-{size}"));
    api.token_info(&padded(MAX_RESPONSE_BYTES)).await?;
    let larger = api.token_info(&padded(MAX_RESPONSE_BYTES + 1)).await;
    assert!(matches!(larger, Err(ApiError::TooLarge)), "{larger:?}");
    Ok(())
}

#[tokio::test]
async fn a_subject_tokens_answer_is_read_up_to_max_subject_token_bytes() -> TestResult {
    let dir = tempfile::tempdir()?;
    make_certificates(dir.path())?;
    let (proxy, _seen) = inspecting_proxy(dir.path())?;
    let api = HttpApi::new(&Network {
        ca_bundle: Some(fs::read(dir.path().join("ca.pem"))?),
        proxy: Some(proxy),
    })?;
    let bytes = |count: usize| {
        SubjectRequest::new(
            &format!("https://token.actions.example.invalid/bytes/{count}"),
            [],
        )
    };
    let body = api.subject_token(&bytes(MAX_SUBJECT_TOKEN_BYTES)?).await?;
    assert_eq!(body.len(), MAX_SUBJECT_TOKEN_BYTES);
    let larger = api
        .subject_token(&bytes(MAX_SUBJECT_TOKEN_BYTES + 1)?)
        .await;
    assert!(matches!(larger, Err(FetchError::TooLarge)), "{larger:?}");
    Ok(())
}

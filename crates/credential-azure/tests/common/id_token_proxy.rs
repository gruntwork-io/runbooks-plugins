//! A proxy on loopback that inspects TLS, as some networks run: it opens
//! each tunnel itself and answers the request inside it as a CI provider's
//! ID token endpoint, with a certificate its own CA signed. A client
//! reaches it only through `proxy`, and trusts it only with that CA.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The endpoint's host. `.example` never resolves, so only the proxy
/// reaches it.
pub(crate) const HOST: &str = "ids.example";

/// A self-signed CA, made fresh each time: no platform trusts it.
const CA_CONFIG: &str = "\
[req]
prompt = no
distinguished_name = dn
x509_extensions = ext
[dn]
CN = Runbooks Azure plugin test CA (tests only)
[ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
";

/// The certificate the proxy answers with, for [`HOST`].
const HOST_CONFIG: &str = "\
[req]
prompt = no
distinguished_name = dn
[dn]
CN = ids.example
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:ids.example
";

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

/// The longest request head the proxy reads.
const MAX_HEAD: u64 = 64 * 1024;

/// How long the proxy waits to read a request.
const WAIT: Duration = Duration::from_secs(10);

/// How long a stalled answer holds its tunnel open: longer than a test
/// waits for a call.
const STALL: Duration = Duration::from_secs(60);

/// What the proxy saw of one tunnel: its `CONNECT` line, then the request
/// line and `Authorization` header inside it.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) connect: String,
    pub(crate) request: String,
    pub(crate) authorization: Option<String>,
}

pub(crate) struct IdTokenProxy {
    /// The proxy's own URL, for `proxy`.
    pub(crate) url: String,
    /// The CA that signs its certificate, for `caBundleFile`.
    pub(crate) ca: PathBuf,
    answer: Arc<Mutex<Answer>>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

#[derive(Clone)]
struct Answer {
    status: String,
    body: Vec<u8>,
    /// Declares one byte more than `body` and holds the tunnel open for
    /// [`STALL`].
    stall: bool,
}

impl IdTokenProxy {
    /// Makes its certificates in `dir` and starts it, answering `200 OK`
    /// with an empty JSON object until told otherwise. Every answer
    /// redirects to another path on [`HOST`].
    pub(crate) fn start(dir: &Path) -> TestResult<Self> {
        make_certificates(dir)?;
        let chain =
            CertificateDer::pem_file_iter(dir.join("host.pem"))?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(dir.join("host-key.pem"))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(chain, key)?,
        );
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = Self {
            url: format!("http://{}", listener.local_addr()?),
            ca: dir.join("ca.pem"),
            answer: Arc::new(Mutex::new(Answer {
                status: "200 OK".to_owned(),
                body: b"{}".to_vec(),
                stall: false,
            })),
            seen: Arc::new(Mutex::new(Vec::new())),
        };
        let (answer, seen) = (Arc::clone(&proxy.answer), Arc::clone(&proxy.seen));
        thread::spawn(move || {
            for stream in listener.incoming() {
                // A connection that fails fails only its own call.
                let _served: io::Result<()> =
                    stream.and_then(|stream| tunnel(stream, &config, &answer, &seen));
            }
        });
        Ok(proxy)
    }

    /// Answers each request from now on with `status` and `body`.
    pub(crate) fn answer(&self, status: &str, body: impl Into<Vec<u8>>) {
        *lock(&self.answer) = Answer {
            status: status.to_owned(),
            body: body.into(),
            stall: false,
        };
    }

    /// Stops partway through each answer from now on.
    pub(crate) fn stall(&self) {
        lock(&self.answer).stall = true;
    }

    /// Every tunnel so far, oldest first.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        lock(&self.seen).clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Accepts the tunnel `stream` asks for but reaches nowhere: it answers
/// the one request inside it.
fn tunnel(
    stream: TcpStream,
    config: &Arc<ServerConfig>,
    answer: &Mutex<Answer>,
    seen: &Mutex<Vec<Seen>>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(WAIT))?;
    let (connect, _) = read_head((&stream).take(MAX_HEAD))?;
    (&stream).write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;

    let connection = ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(connection, stream);
    let (request, headers) = read_head((&mut tls).take(MAX_HEAD))?;
    let authorization = headers.iter().find_map(|header| {
        let (name, value) = header.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim().to_owned())
    });
    lock(seen).push(Seen {
        connect,
        request,
        authorization,
    });
    let Answer {
        status,
        body,
        stall,
    } = lock(answer).clone();
    write!(
        tls,
        "HTTP/1.1 {status}\r\nLocation: https://{HOST}/redirected\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len() + usize::from(stall)
    )?;
    tls.write_all(&body)?;
    tls.flush()?;
    if stall {
        thread::sleep(STALL);
    }
    tls.conn.send_close_notify();
    tls.flush()
}

/// The request line and header lines `stream` starts with. The client sends
/// nothing past a tunnel's head until it is answered, and a GET has no body,
/// so nothing past the head is lost.
fn read_head(stream: impl Read) -> io::Result<(String, Vec<String>)> {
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
    Ok((line.trim_end().to_owned(), headers))
}

/// Writes to `dir` a new test CA, `ca.pem`, and a certificate it signs for
/// [`HOST`], `host.pem`, with its key, `host-key.pem`. All are EC P-256 and
/// valid for two days. A missing `openssl` fails the test.
fn make_certificates(dir: &Path) -> TestResult {
    fs::write(dir.join("ca.cnf"), CA_CONFIG)?;
    fs::write(dir.join("host.cnf"), HOST_CONFIG)?;
    let openssl = |args: &[&str]| openssl(dir, args);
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
    openssl(&[&["genpkey"], &P256[..], &["-out", "host-key.pem"]].concat())?;
    openssl(&[
        "req",
        "-new",
        "-config",
        "host.cnf",
        "-key",
        "host-key.pem",
        "-sha256",
        "-out",
        "host.csr",
    ])?;
    openssl(&[
        "x509",
        "-req",
        "-in",
        "host.csr",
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
        "host.cnf",
        "-extensions",
        "ext",
        "-out",
        "host.pem",
    ])
}

/// Runs `openssl` in `dir` with `args`. Its seed file, if it keeps one,
/// goes in `dir` too.
fn openssl(dir: &Path, args: &[&str]) -> TestResult {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env("RANDFILE", dir.join("rnd"))
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "openssl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

//! The rules every credential plugin keeps alike, checked against a plugin's
//! own binary. Each plugin's `tests/conformance.rs` passes
//! `env!("CARGO_BIN_EXE_<binary>")` to [`check`].
//!
//! A case asserts error kinds and result shapes, never message text. Each
//! `signIn` a case sends is one the plugin refuses, and no answer may carry
//! the value it sends in a field. Standard error is not read.

mod cases;
#[cfg(test)]
mod tests;

use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use runbooks_plugin_protocol::PROTOCOL_VERSION;
use runbooks_plugin_protocol::credential::{ConfigureResult, ErrorKind};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::error::Elapsed;
use tokio::time::timeout;

use crate::MAX_LINE_BYTES;
use crate::line::{Line, LineReader};
use cases::{CASES, Case};

/// How long a case waits for one answer, and for the plugin to exit once its
/// input closes.
const WAIT: Duration = Duration::from_secs(30);

/// The `stateDir` in a case's temporary directory.
const STATE_DIR: &str = "state";

/// The value of every sign-in field a case sends.
const SECRET: &str = "conformance-sign-in-field-value";

type Input = Box<dyn AsyncWrite + Send + Unpin>;
type Output = Box<dyn AsyncRead + Send + Unpin>;
type Exited = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// Runs every case against `binary`, each in a new process with an empty
/// environment but for a home directory of its own.
///
/// # Errors
///
/// [`Failures`], naming each case the binary failed.
pub async fn check(binary: &Path) -> Result<(), Failures> {
    // Started once with its input closed, which ends it, so no case times its
    // first start, and killed if still running after WAIT. How it ends, or
    // that it can't start, is for the cases to judge.
    if let Ok(mut warm_up) = Command::new(binary)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        let _ended: Result<io::Result<ExitStatus>, Elapsed> = timeout(WAIT, warm_up.wait()).await;
    }
    check_with(|dir| spawn(binary, dir)).await
}

async fn check_with<S>(start: S) -> Result<(), Failures>
where
    S: Fn(&Path) -> Result<Plugin, Failure> + Sync,
{
    let mut failed = Vec::new();
    for case in CASES {
        failed.extend(
            run(&start, case)
                .await
                .into_iter()
                .map(|failure| (case, failure)),
        );
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(Failures(failed))
    }
}

/// Runs `case` in a plugin `start` begins in a new temporary directory, with
/// its `stateDir` there, then closes the plugin's input and waits for it to
/// exit.
async fn run<S>(start: &S, case: Case) -> Vec<Failure>
where
    S: Fn(&Path) -> Result<Plugin, Failure> + Sync,
{
    let made = tempfile::tempdir()
        .and_then(|dir| std::fs::create_dir_all(dir.path().join(STATE_DIR)).map(|()| dir));
    let dir = match made {
        Ok(dir) => dir,
        Err(error) => return vec![Failure::Io(error)],
    };
    let mut failures = Vec::new();
    match start(dir.path()) {
        Ok(mut plugin) => {
            failures.extend(case.run(&mut plugin).await.err());
            failures.extend(plugin.stop().await.err());
        }
        Err(failure) => failures.push(failure),
    }
    failures.extend(dir.close().map_err(Failure::Io).err());
    failures
}

/// `binary` in `dir/home`, with that as its home directory.
fn spawn(binary: &Path, dir: &Path) -> Result<Plugin, Failure> {
    let home = dir.join("home");
    std::fs::create_dir_all(&home).map_err(Failure::Io)?;
    let mut command = Command::new(binary);
    command
        .env_clear()
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .current_dir(&home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // Windows cannot open a socket without it.
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    let mut child = command.spawn().map_err(Failure::Io)?;
    let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(Failure::Io(io::ErrorKind::BrokenPipe.into()));
    };
    let exited = async move { child.wait().await.map(|_status| ()) };
    Ok(Plugin::new(
        Box::new(input),
        Box::new(output),
        Box::pin(exited),
        dir,
    ))
}

/// A plugin under test, and the temporary directory its case runs in.
struct Plugin {
    input: Input,
    output: LineReader<BufReader<Output>>,
    exited: Exited,
    dir: PathBuf,
}

impl Plugin {
    fn new(input: Input, output: Output, exited: Exited, dir: &Path) -> Self {
        Self {
            input,
            output: LineReader::new(BufReader::new(output), MAX_LINE_BYTES),
            exited,
            dir: dir.to_owned(),
        }
    }

    /// `configure`'s params, with `changes` over a valid set.
    fn configure_params(
        &self,
        changes: impl IntoIterator<Item = (&'static str, Value)>,
    ) -> Result<Value, Failure> {
        let state = self.dir.join(STATE_DIR);
        let mut params = Map::new();
        params.insert("protocolVersion".to_owned(), json!(PROTOCOL_VERSION));
        params.insert("caller".to_owned(), json!("conformance/0"));
        params.insert("callTimeoutsMillis".to_owned(), json!({}));
        params.insert("stateDir".to_owned(), json!(text(&state)?));
        params.extend(
            changes
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        );
        Ok(Value::Object(params))
    }

    /// A valid `configure`, and what the plugin declared in answer.
    async fn configure(&mut self) -> Result<ConfigureResult, Failure> {
        let params = self.configure_params([])?;
        let result = self.answers("configure", params).await?;
        serde_json::from_value(Value::Object(result)).map_err(Failure::NotConfigureResult)
    }

    /// The request, and the next line the plugin writes as its answer: no
    /// case starts a sign-in, so nothing prompts in between.
    async fn call(
        &mut self,
        method: &'static str,
        params: Value,
    ) -> Result<(Value, Value), Failure> {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.input
            .write_all(format!("{request}\n").as_bytes())
            .await
            .map_err(Failure::Io)?;
        self.input.flush().await.map_err(Failure::Io)?;
        let line = timeout(WAIT, self.output.next_line())
            .await
            .map_err(|_elapsed| Failure::NoAnswer { method })?
            .map_err(Failure::Io)?
            .ok_or(Failure::OutputEnded { method })?;
        let Line::Complete(line) = line else {
            return Err(Failure::TooLong { method });
        };
        if line
            .windows(SECRET.len())
            .any(|window| window == SECRET.as_bytes())
        {
            return Err(Failure::RepeatsSecret { method });
        }
        let response =
            serde_json::from_slice(&line).map_err(|error| Failure::NotJson { method, error })?;
        Ok((request, response))
    }

    /// The result `method` answers with.
    async fn answers(
        &mut self,
        method: &'static str,
        params: Value,
    ) -> Result<Map<String, Value>, Failure> {
        let (request, response) = self.call(method, params).await?;
        match response.get("result") {
            Some(Value::Object(result)) => Ok(result.clone()),
            _ => Err(Failure::NoResult { request, response }),
        }
    }

    /// `method` fails with error kind `expected`.
    async fn refuses(
        &mut self,
        method: &'static str,
        params: Value,
        expected: ErrorKind,
    ) -> Result<(), Failure> {
        let (request, response) = self.call(method, params).await?;
        let kind = response.pointer("/error/data/kind").and_then(Value::as_str);
        if kind == Some(expected.to_string().as_str()) {
            Ok(())
        } else {
            Err(Failure::WrongError {
                request,
                response,
                expected,
            })
        }
    }

    /// Closes the plugin's input, and waits for it to exit.
    async fn stop(self) -> Result<(), Failure> {
        let Self {
            input,
            output,
            exited,
            dir: _,
        } = self;
        drop((input, output));
        timeout(WAIT, exited)
            .await
            .map_err(|_elapsed| Failure::KeptRunning)?
            .map_err(Failure::Io)
    }
}

fn text(path: &Path) -> Result<&str, Failure> {
    path.to_str()
        .ok_or_else(|| Failure::NotUtf8(path.to_owned()))
}

/// Why a case failed.
#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error(transparent)]
    Io(io::Error),
    #[error("{} is not UTF-8", .0.display())]
    NotUtf8(PathBuf),
    #[error("{method} got no answer within {WAIT:?}")]
    NoAnswer { method: &'static str },
    #[error("the plugin's output ended before it answered {method}")]
    OutputEnded { method: &'static str },
    #[error("the plugin's answer to {method} is over {MAX_LINE_BYTES} bytes")]
    TooLong { method: &'static str },
    #[error("the plugin's answer to {method} is not JSON: {error}")]
    NotJson {
        method: &'static str,
        error: serde_json::Error,
    },
    #[error("{request} got {response}, not a result")]
    NoResult { request: Value, response: Value },
    #[error("{request} got {response}, not error kind {expected}")]
    WrongError {
        request: Value,
        response: Value,
        expected: ErrorKind,
    },
    #[error("configure's result is not a configureResult: {0}")]
    NotConfigureResult(serde_json::Error),
    #[error("signOut answered {0}, not an empty object")]
    NotEmpty(Value),
    #[error("the plugin kept running {WAIT:?} after its input closed")]
    KeptRunning,
    #[error("the plugin's answer to {method} repeats a sign-in field's value")]
    RepeatsSecret { method: &'static str },
}

/// The cases a plugin failed, with what each got.
pub struct Failures(Vec<(Case, Failure)>);

impl fmt::Display for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the plugin breaks these shared rules:")?;
        for (case, failure) in &self.0 {
            write!(f, "\n{case:?}: {failure}")?;
        }
        Ok(())
    }
}

/// The same as `Display`: a test that returns this error prints `Debug`.
impl fmt::Debug for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Failures {}

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use runbooks_plugin_protocol::PROTOCOL_VERSION;
use runbooks_plugin_protocol::base::Id;
use runbooks_plugin_protocol::credential::{ConfigureParams, ErrorKind};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, mpsc};
use tokio::task::{self, JoinError, JoinSet};
use tokio::time;

use crate::declared::{Declared, Named, few_enough};
use crate::line::{Line, LineReader};
use crate::wire::{self, Rejection, Request, RpcMethod};
use crate::{CredentialPlugin, PluginError, Prompts, ServeError, configure};

/// The longest line the plugin reads or writes, without its newline.
///
/// A longer request is answered as an invalid request and skipped. The app
/// reads no longer line either, so a longer answer is replaced by error kind
/// `internal`.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// `line`, if the app can read it.
///
/// # Errors
///
/// Kind `internal`, naming `what`, if `line` is longer than [`MAX_LINE_BYTES`].
pub(crate) fn fit(line: String, what: &str) -> Result<String, PluginError> {
    if line.len() <= MAX_LINE_BYTES {
        Ok(line)
    } else {
        Err(PluginError::new(
            ErrorKind::Internal,
            format!(
                "{what} is {} bytes, over the {MAX_LINE_BYTES} a line may hold",
                line.len()
            ),
        ))
    }
}

/// Calls answered at once. With this many in flight, the plugin reads no
/// further line until one finishes.
pub(crate) const MAX_CALLS: usize = 16;

/// Lines waiting to be written to the output.
const OUTPUT_QUEUE: usize = 64;

/// How long before the app's limit on its method a call still running is
/// cancelled, to be answered `timedOut`.
///
/// The answer is written once the call's future has been dropped, so a drop
/// that blocks uses up this time.
pub const ANSWER_BEFORE_LIMIT: Duration = Duration::from_secs(1);

/// Answers requests from `input` with `plugin` until `input` ends.
///
/// Writes responses and notifications to `output`. Returns `Ok` once `input`
/// has ended, every call still in flight has been cancelled, and every line
/// already answered has been written.
///
/// # Errors
///
/// [`ServeError`] if reading `input` or writing `output` fails.
pub async fn serve<P, R, W>(plugin: P, input: R, output: W) -> Result<(), ServeError>
where
    P: CredentialPlugin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (lines, queue) = mpsc::channel(OUTPUT_QUEUE);
    let calls = Calls {
        plugin: Arc::new(plugin),
        lines,
        running: JoinSet::new(),
        open: HashMap::new(),
        configured: Arc::default(),
    };
    let write = async { write_lines(queue, output).await.map_err(ServeError::Write) };
    tokio::try_join!(calls.run(BufReader::new(input)), write)?;
    Ok(())
}

/// Runs `plugin` on this process's standard input and output.
///
/// # Errors
///
/// [`ServeError`] if reading standard input or writing standard output fails.
pub async fn serve_stdio<P: CredentialPlugin>(plugin: P) -> Result<(), ServeError> {
    serve(plugin, tokio::io::stdin(), tokio::io::stdout()).await
}

/// The only writer of the output: one line per message, flushed as it goes.
async fn write_lines<W: AsyncWrite + Unpin>(
    mut queue: mpsc::Receiver<String>,
    mut output: W,
) -> io::Result<()> {
    while let Some(line) = queue.recv().await {
        output.write_all(line.as_bytes()).await?;
        output.write_all(b"\n").await?;
        output.flush().await?;
    }
    Ok(())
}

type Outcome = Result<Map<String, Value>, PluginError>;

/// The app's limit on each method's answer: `configure`'s `callTimeoutsMillis`.
type Limits = HashMap<String, NonZeroU64>;

#[derive(Default)]
struct Configured {
    /// Set by the first `configure` that succeeds, before its response is
    /// written, so the app cannot send a call that finds it unset after
    /// reading that response.
    first: OnceLock<First>,
    /// Held through each `configure`, so each is held to the params of the
    /// first to succeed.
    one_at_a_time: Mutex<()>,
}

/// The first `configure` that succeeded: what it brought and what it
/// declared.
struct First {
    params: ConfigureParams,
    declared: Declared,
}

impl Configured {
    fn limits(&self) -> Option<&Limits> {
        self.first
            .get()
            .map(|first| &first.params.call_timeouts_millis)
    }
}

struct Calls<P> {
    plugin: Arc<P>,
    lines: mpsc::Sender<String>,
    running: JoinSet<Outcome>,
    /// The request id of every task in `running`, so a call whose task
    /// panicked is still answered.
    open: HashMap<task::Id, Id>,
    configured: Arc<Configured>,
}

impl<P: CredentialPlugin> Calls<P> {
    async fn run<R: AsyncBufRead + Unpin>(mut self, input: R) -> Result<(), ServeError> {
        let mut reader = LineReader::new(input, MAX_LINE_BYTES);
        loop {
            tokio::select! {
                line = reader.next_line(), if self.running.len() < MAX_CALLS => {
                    match line.map_err(ServeError::Read)? {
                        Some(line) => self.answer(line).await?,
                        None => break,
                    }
                }
                Some(joined) = self.running.join_next_with_id() => self.finish(joined).await?,
            }
        }
        // The input has ended: cancel every call still in flight. Their
        // responses would have no reader.
        self.running.shutdown().await;
        Ok(())
    }

    async fn answer(&mut self, line: Line) -> Result<(), ServeError> {
        let request = match line {
            Line::Complete(bytes) => wire::read_request(&bytes),
            Line::TooLong => Err(Rejection::too_long(MAX_LINE_BYTES)),
        };
        match request {
            Err(rejection) => self.write(wire::rejection_line(rejection)?).await,
            Ok(Request { id, method, .. })
                if self.configured.first.get().is_none() && method != RpcMethod::Configure =>
            {
                self.write(wire::plugin_error_line(id, &not_configured(method))?)
                    .await
            }
            Ok(Request { id, method, params }) => {
                let prompts = Prompts::new(id.clone(), self.lines.clone());
                let task = self.running.spawn(call(
                    Arc::clone(&self.plugin),
                    Arc::clone(&self.configured),
                    method,
                    params,
                    prompts,
                ));
                self.open.insert(task.id(), id);
                Ok(())
            }
        }
    }

    async fn finish(
        &mut self,
        joined: Result<(task::Id, Outcome), JoinError>,
    ) -> Result<(), ServeError> {
        let (task, outcome) = match joined {
            Ok(finished) => finished,
            // Aborts happen only after the loop, so this is a panic. Its
            // message stays on standard error: it may hold anything.
            Err(failed) => (
                failed.id(),
                Err(PluginError::new(
                    ErrorKind::Internal,
                    "the plugin failed while answering",
                )),
            ),
        };
        // Every task in `running` was recorded when `answer` spawned it.
        let Some(id) = self.open.remove(&task) else {
            return Ok(());
        };
        let line = match outcome {
            Ok(result) => wire::result_line(id.clone(), result)?,
            Err(error) => wire::plugin_error_line(id.clone(), &error)?,
        };
        let line = match fit(line, "the answer") {
            Ok(line) => line,
            Err(error) => wire::plugin_error_line(id, &error)?,
        };
        self.write(line).await
    }

    async fn write(&self, line: String) -> Result<(), ServeError> {
        // The queue closes only when `write_lines` has failed, and `serve`
        // returns that error, not this one.
        self.lines
            .send(line)
            .await
            .map_err(|_closed| ServeError::Write(io::ErrorKind::BrokenPipe.into()))
    }
}

fn not_configured(method: RpcMethod) -> PluginError {
    PluginError::new(
        ErrorKind::NotConfigured,
        format!("{method} was called before configure"),
    )
}

/// One call, within the app's limit on its method: its params parsed into
/// the method's type, the plugin's answer, and that answer as the response's
/// `result`.
async fn call<P: CredentialPlugin>(
    plugin: Arc<P>,
    configured: Arc<Configured>,
    method: RpcMethod,
    params: Map<String, Value>,
    prompts: Prompts,
) -> Outcome {
    let answer = Box::pin(async {
        let first = &configured.first;
        match method {
            RpcMethod::Configure => {
                answer_configure(&*plugin, &configured, parse(method, params)?).await
            }
            RpcMethod::Detect => {
                result(method, plugin.detect(named(method, params, first)?).await?)
            }
            RpcMethod::SignIn => result(
                method,
                plugin
                    .sign_in(named(method, params, first)?, prompts)
                    .await?,
            ),
            RpcMethod::Targets => {
                result(method, plugin.targets(named(method, params, first)?).await?)
            }
            RpcMethod::Select => {
                result(method, plugin.select(named(method, params, first)?).await?)
            }
            RpcMethod::Reach => result(method, plugin.reach(named(method, params, first)?).await?),
            RpcMethod::SignInTo => result(
                method,
                plugin
                    .sign_in_to(named(method, params, first)?, prompts)
                    .await?,
            ),
            RpcMethod::Choices => {
                let answer = plugin.choices(named(method, params, first)?).await?;
                few_enough(&answer.choices, "the choices result")?;
                result(method, answer)
            }
            RpcMethod::Env => result(method, plugin.env().await?),
            RpcMethod::SignOut => result(method, plugin.sign_out().await?),
        }
    });
    within(configured.limits(), method, answer).await
}

/// A `configure`, held to the limits it brings. Once one has succeeded, a
/// later one must bring the same params, and the plugin answers it again.
async fn answer_configure<P: CredentialPlugin>(
    plugin: &P,
    configured: &Configured,
    params: ConfigureParams,
) -> Outcome {
    if params.protocol_version != PROTOCOL_VERSION {
        return Err(PluginError::new(
            ErrorKind::UnsupportedProtocolVersion,
            format!("this plugin speaks only protocol version {PROTOCOL_VERSION:?}"),
        ));
    }
    configure::check(&params)?;
    let _alone = configured.one_at_a_time.lock().await;
    if configured
        .first
        .get()
        .is_some_and(|first| first.params != params)
    {
        return Err(PluginError::new(
            ErrorKind::InvalidParams,
            "this plugin is already configured with other params: start a new process for another block",
        ));
    }
    let asked = params.clone();
    let method = RpcMethod::Configure;
    let answer = within(
        Some(&asked.call_timeouts_millis),
        method,
        Box::pin(plugin.configure(params)),
    )
    .await?;
    let declared = Declared::new(&answer)?;
    let result = result(method, answer)?;
    configured.first.get_or_init(|| First {
        params: asked,
        declared,
    });
    Ok(result)
}

/// `params` as `method`'s type, once they name only what the first
/// `configure` declared.
fn named<T: DeserializeOwned + Named>(
    method: RpcMethod,
    params: Map<String, Value>,
    first: &OnceLock<First>,
) -> Result<T, PluginError> {
    let params: T = parse(method, params)?;
    let first = first.get().ok_or_else(|| not_configured(method))?;
    params.check(method, &first.declared)?;
    Ok(params)
}

/// A method's answer, boxed so the futures and stack frames that wait on it
/// hold a pointer rather than a copy.
type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, PluginError>> + Send + 'a>>;

/// `answer`, or `timedOut` once it has run until a second before the app's
/// limit on `method`. A method with no limit waits for its answer.
async fn within<T>(
    limits: Option<&Limits>,
    method: RpcMethod,
    answer: Answer<'_, T>,
) -> Result<T, PluginError> {
    let Some(limit) = limits.and_then(|limits| limits.get(method.name())) else {
        return answer.await;
    };
    let wait = Duration::from_millis(limit.get()).saturating_sub(ANSWER_BEFORE_LIMIT);
    time::timeout(wait, answer)
        .await
        .unwrap_or_else(|_elapsed| {
            Err(PluginError::new(
                ErrorKind::TimedOut,
                format!("{method} did not finish in time: the app waits {limit} ms for it"),
            ))
        })
}

fn parse<T: DeserializeOwned>(
    method: RpcMethod,
    params: Map<String, Value>,
) -> Result<T, PluginError> {
    // serde's message can quote the value it refused, which may be a secret
    // typed into a sign-in field, so it is dropped.
    serde_json::from_value(Value::Object(params)).map_err(|_refused| {
        PluginError::new(
            ErrorKind::InvalidParams,
            format!(
                "the params of {method} do not match credential.schema.json#/$defs/{method}Params"
            ),
        )
    })
}

fn result<T: Serialize>(method: RpcMethod, answer: T) -> Outcome {
    match serde_json::to_value(answer) {
        Ok(Value::Object(result)) => Ok(result),
        Ok(_) | Err(_) => Err(PluginError::new(
            ErrorKind::Internal,
            format!("the plugin's {method} result is not a JSON object"),
        )),
    }
}

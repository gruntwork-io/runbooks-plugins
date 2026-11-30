//! A federated token requested from a CI provider's ID token URL, as
//! azurerm requests GitHub Actions' in go-azure-sdk's
//! [`github_oidc_authorizer.go`](https://raw.githubusercontent.com/hashicorp/go-azure-sdk/main/sdk/auth/github_oidc_authorizer.go).

use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, io, iter};

use reqwest::header::ACCEPT;
use reqwest::redirect::Policy;
use reqwest::{Certificate, Client, Proxy, Response, StatusCode, Url};
use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use serde::Deserialize;
use tokio::io::AsyncReadExt;

use crate::service_principal::Secret;

/// The audience azurerm asks for when the URL names none.
const AUDIENCE: &str = "api://AzureADTokenExchange";

/// The most an ID token answer may hold. An ID token is a few kilobytes.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// The most a CA bundle may hold.
const MAX_CA_BUNDLE_BYTES: u64 = 1024 * 1024;

/// Each request's deadline, until its whole answer is read.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A request for an ID token: its https URL, naming an audience, and the
/// bearer token that authorizes it.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenRequest {
    url: Url,
    bearer: Secret,
}

impl TokenRequest {
    /// `url`, asking for azurerm's audience unless it names one. `None`
    /// unless `url` is an https URL with no user name or password.
    #[must_use]
    pub fn new(url: &str, bearer: Secret) -> Option<Self> {
        let mut url = Url::parse(url.trim()).ok().filter(|url| {
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
        })?;
        if !url.query_pairs().any(|(name, _)| name == "audience") {
            url.query_pairs_mut().append_pair("audience", AUDIENCE);
        }
        Some(Self { url, bearer })
    }
}

/// Shows only the URL's host: its path names the CI run.
impl fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRequest")
            .field("host", &self.url.host_str())
            .finish_non_exhaustive()
    }
}

/// Requests ID tokens through `configure`'s network settings.
#[derive(Clone)]
pub struct IdTokens {
    ca_bundle_file: Option<PathBuf>,
    proxy: Option<String>,
    timeout: Duration,
}

/// The proxy can hold a password.
impl fmt::Debug for IdTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdTokens")
            .field("ca_bundle_file", &self.ca_bundle_file)
            .field("proxy", &self.proxy.as_ref().map(|_set| "<set>"))
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl IdTokens {
    /// Trusts `ca_bundle_file` beside the platform's roots, and goes through
    /// `proxy`, never the environment's. Each request has 30 seconds.
    #[must_use]
    pub const fn new(ca_bundle_file: Option<PathBuf>, proxy: Option<String>) -> Self {
        Self {
            ca_bundle_file,
            proxy,
            timeout: TIMEOUT,
        }
    }

    /// Gives each request `timeout` instead.
    #[must_use]
    pub fn timeout(self, timeout: Duration) -> Self {
        Self { timeout, ..self }
    }

    /// # Errors
    ///
    /// A [`PluginError`] that quotes neither the bearer token, the URL's
    /// path nor the answer.
    pub async fn fetch(&self, request: &TokenRequest) -> Result<Secret, PluginError> {
        let response = self
            .client()
            .await?
            .get(request.url.clone())
            .header(ACCEPT, "application/json")
            .bearer_auth(request.bearer.expose())
            .send()
            .await
            .map_err(|error| unanswered(&error))?;
        let status = response.status();
        if !status.is_success() {
            return Err(refused(status));
        }
        token(&read_answer(response).await?)
    }

    /// Built for each request, so only a sign-in that requests a token
    /// reads the CA bundle.
    async fn client(&self) -> Result<Client, PluginError> {
        let mut builder = Client::builder()
            .timeout(self.timeout)
            .https_only(true)
            .redirect(Policy::none())
            .no_proxy();
        if let Some(path) = &self.ca_bundle_file {
            builder = builder.tls_certs_merge(ca_bundle(path).await?);
        }
        if let Some(proxy) = &self.proxy {
            let proxy = Proxy::all(proxy).map_err(|_invalid| {
                PluginError::new(ErrorKind::InvalidParams, "proxy is not a proxy URL")
            })?;
            builder = builder.proxy(proxy);
        }
        builder.build().map_err(|_failed| {
            PluginError::new(
                ErrorKind::Internal,
                "The HTTP client for the ID token request could not be built.",
            )
        })
    }
}

/// The certificates in `path`, which may hold up to [`MAX_CA_BUNDLE_BYTES`].
async fn ca_bundle(path: &Path) -> Result<Vec<Certificate>, PluginError> {
    let unusable = |why: &str| {
        PluginError::new(
            ErrorKind::InvalidParams,
            format!("caBundleFile {} {why}", path.display()),
        )
    };
    let unreadable = |error: io::Error| unusable(&format!("could not be read ({error})"));
    let file = tokio::fs::File::open(path).await.map_err(unreadable)?;
    let mut pem = Vec::new();
    let read = tokio::io::copy(&mut file.take(MAX_CA_BUNDLE_BYTES + 1), &mut pem)
        .await
        .map_err(unreadable)?;
    if read > MAX_CA_BUNDLE_BYTES {
        return Err(unusable(&format!(
            "holds more than {MAX_CA_BUNDLE_BYTES} bytes"
        )));
    }
    let certificates = Certificate::from_pem_bundle(&pem)
        .map_err(|error| unusable(&format!("could not be parsed ({error})")))?;
    if certificates.is_empty() {
        return Err(unusable("holds no PEM certificate"));
    }
    Ok(certificates)
}

/// A request that got no answer: TLS failed, or it is worth trying again.
fn unanswered(error: &reqwest::Error) -> PluginError {
    let first: &(dyn Error + 'static) = error;
    let tls = iter::successors(Some(first), |&error| error.source()).any(|error| {
        error
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::InvalidData)
    });
    if tls {
        return PluginError::new(
            ErrorKind::TlsError,
            "TLS with the ID token URL failed: a proxy that inspects TLS needs its CA in caBundleFile.",
        );
    }
    PluginError::new(
        ErrorKind::Network,
        "The ID token URL could not be reached: check the network connection and any proxy, then try again.",
    )
}

/// An answer that isn't a success: one worth trying again, a refusal of
/// the request's bearer token, or anything else, such as a redirect.
fn refused(status: StatusCode) -> PluginError {
    if status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        return PluginError::new(
            ErrorKind::Network,
            format!("The ID token URL answered {status}. Try again."),
        );
    }
    if status.is_client_error() {
        return PluginError::new(
            ErrorKind::AccessDenied,
            format!(
                "The ID token URL refused the request ({status}): its request token is not accepted, or has expired."
            ),
        );
    }
    PluginError::new(
        ErrorKind::Internal,
        format!("The ID token URL answered {status}, not a token."),
    )
}

/// The answer's body, up to [`MAX_ANSWER_BYTES`].
async fn read_answer(mut response: Response) -> Result<Vec<u8>, PluginError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| unanswered(&error))? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(PluginError::new(
                ErrorKind::Internal,
                format!("The ID token answer is larger than {MAX_ANSWER_BYTES} bytes."),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The token in an answer such as GitHub's, `{"count": 1, "value": "<token>"}`.
fn token(answer: &[u8]) -> Result<Secret, PluginError> {
    #[derive(Deserialize)]
    struct Answer {
        value: Option<String>,
    }
    // serde's message can quote the answer, which may hold a token.
    let value = serde_json::from_slice::<Answer>(answer)
        .ok()
        .and_then(|answer| answer.value);
    match value.as_deref().map(str::trim) {
        Some(token) if !token.is_empty() => Ok(Secret::new(token.to_owned())),
        _ => Err(PluginError::new(
            ErrorKind::Internal,
            "The ID token answer holds no token.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{Secret, TokenRequest};

    /// Only an https URL is requested, asking for azurerm's audience unless
    /// it names one. Debug shows its host, but neither its path nor its
    /// bearer token.
    #[test]
    fn a_request_is_https_and_names_an_audience() {
        let bearer = || Secret::new("test-request-bearer".to_owned());
        for (url, expected) in [
            (
                " https://ids.example/run-path?api-version=2.0 ",
                Some(
                    "https://ids.example/run-path?api-version=2.0&audience=api%3A%2F%2FAzureADTokenExchange",
                ),
            ),
            (
                "https://ids.example/run-path?audience=mine",
                Some("https://ids.example/run-path?audience=mine"),
            ),
            ("http://ids.example/run-path", None),
            ("https://user@ids.example/run-path", None),
            ("https://:secret@ids.example/run-path", None),
            ("ids.example/run-path", None),
        ] {
            let request = TokenRequest::new(url, bearer());
            if let Some(request) = &request {
                assert_eq!(
                    format!("{request:?}"),
                    r#"TokenRequest { host: Some("ids.example"), .. }"#
                );
            }
            assert_eq!(
                request.map(|request| request.url.to_string()),
                expected.map(str::to_owned),
                "{url}"
            );
        }
    }
}

//! Google's APIs: the OAuth token and tokeninfo endpoints, STS, IAM
//! Credentials, and Cloud Resource Manager, plus the URL an
//! `external_account` names for its subject token. [`GoogleApi`] is the
//! only way the plugin reaches the network, and [`HttpApi`] is the real one.
//! Nothing outside this module names `reqwest`.

use std::fmt;
use std::future::Future;
use std::io;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Response, StatusCode, Url, header};
use runbooks_plugin_protocol::MaxChars;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::Secret;
use crate::settings::ComputeName;

/// Where a key's assertion and a user login's refresh token go. A
/// credentials document's own `token_uri` is never used, so a pasted
/// document cannot send either anywhere else.
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const TOKEN_INFO_URL: &str = "https://oauth2.googleapis.com/tokeninfo";
/// Where every subject token is exchanged. An `external_account` document
/// that names another `token_url` is refused.
pub(crate) const STS_URL: &str = "https://sts.googleapis.com/v1/token";
/// STS's token introspection.
pub(crate) const INTROSPECT_URL: &str = "https://sts.googleapis.com/v1/introspect";
const GLOBAL_STS: &str = "sts.googleapis.com";
const OAUTH_TOKEN_PATH: &str = "/v1/oauthtoken";
pub(crate) const INTROSPECT_PATH: &str = "/v1/introspect";

/// The STS host a workforce pool login refreshes and introspects at:
/// Google's global one, or a regional `sts.REGION.rep.googleapis.com`.
///
/// REGION is checked by shape, not against a list, so a region Google lacks
/// is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StsHost(String);

impl StsHost {
    /// The host of `token_url`, if it is `https://HOST/v1/oauthtoken` on
    /// Google's global STS host or a regional one, whose region is like
    /// `us-east1`.
    #[must_use]
    pub fn of_token_url(token_url: &str) -> Option<Self> {
        let host = token_url
            .strip_prefix("https://")?
            .strip_suffix(OAUTH_TOKEN_PATH)?;
        let region = host
            .strip_prefix("sts.")
            .and_then(|rest| rest.strip_suffix(".rep.googleapis.com"));
        (host == GLOBAL_STS || region.is_some_and(is_region)).then(|| Self(host.to_owned()))
    }

    /// The host, such as `sts.us-east1.rep.googleapis.com`.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.0
    }

    /// `path` on this host.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.0)
    }
}

/// `[a-z]+-[a-z]+[0-9]+`, as `us-east1`.
fn is_region(region: &str) -> bool {
    let letters = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase());
    region.split_once('-').is_some_and(|(area, place)| {
        let name = place.trim_end_matches(|c: char| c.is_ascii_digit());
        letters(area) && letters(name) && name.len() < place.len()
    })
}
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The service accounts a federated token impersonates are under here.
pub(crate) const SERVICE_ACCOUNTS_URL: &str =
    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/";
const GENERATE_ACCESS_TOKEN: &str = ":generateAccessToken";
const MAX_ACCOUNT_BYTES: usize = 256;
/// The only `service_account_impersonation_url` a document may name, with
/// its account as `ACCOUNT`.
pub(crate) const IMPERSONATION_URL: &str = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/ACCOUNT:generateAccessToken";

/// The account `url` names, if it is the `generateAccessToken` that
/// [`GoogleApi::impersonate`] calls.
pub(crate) fn impersonated_account(url: &str) -> Option<&str> {
    url.strip_prefix(SERVICE_ACCOUNTS_URL)
        .and_then(|rest| rest.strip_suffix(GENERATE_ACCESS_TOKEN))
        .filter(|account| {
            !account.is_empty()
                && account.len() <= MAX_ACCOUNT_BYTES
                && account
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"@._-".contains(&byte))
        })
}

/// An https URL on `googleapis.com` or `accounts.google.com`, on the default
/// port, with no credentials in it.
pub(crate) fn is_google_url(url: &str) -> bool {
    Url::parse(url).is_ok_and(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url.host_str().is_some_and(|host| {
                host == "googleapis.com"
                    || host.ends_with(".googleapis.com")
                    || host == "accounts.google.com"
            })
    })
}
const PROJECTS_URL: &str = "https://cloudresourcemanager.googleapis.com/v3/projects";
/// Compute Engine's projects, each with its `zones`.
const COMPUTE_PROJECTS_URL: &str = "https://compute.googleapis.com/compute/v1/projects";
/// zones.list's largest page.
const MAX_ZONES_PER_PAGE: u32 = 500;

/// Each call's whole deadline, from connecting to the end of the body.
pub const TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest answer read. Google's are a few kilobytes; a page of 1000
/// projects is about 300.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// The largest subject token read, from a file or a URL's answer. An OIDC
/// token is a few kilobytes.
pub const MAX_SUBJECT_TOKEN_BYTES: usize = 64 * 1024;

/// A request to the token endpoint.
#[derive(Clone, Debug)]
pub enum TokenRequest {
    /// An `authorized_user` credential's refresh token.
    Refresh {
        /// The OAuth client's ID.
        client_id: String,
        /// The OAuth client's secret.
        client_secret: Secret,
        /// The refresh token.
        refresh_token: Secret,
    },
    /// An `external_account_authorized_user` credential's refresh token,
    /// refreshed at STS.
    WorkforceRefresh {
        /// The STS host to refresh at.
        sts: StsHost,
        /// The OAuth client's ID.
        client_id: String,
        /// The OAuth client's secret.
        client_secret: Secret,
        /// The refresh token.
        refresh_token: Secret,
    },
    /// A service account's signed JWT assertion.
    JwtBearer {
        /// The compact JWS.
        assertion: Secret,
    },
    /// The code Google's redirect brought back from a browser sign-in, with
    /// its PKCE verifier.
    AuthorizationCode {
        /// The OAuth client's ID.
        client_id: String,
        /// The OAuth client's secret.
        client_secret: Secret,
        /// The authorization code.
        code: Secret,
        /// The PKCE code verifier the sign-in URL's challenge was made from.
        code_verifier: Secret,
        /// The redirect URI the sign-in URL named.
        redirect_uri: String,
    },
}

/// An external identity's subject token, to exchange at Google's STS.
#[derive(Clone, Debug)]
pub struct TokenExchange {
    /// The workload identity pool provider's resource name.
    pub audience: String,
    /// The RFC 8693 type of `subject_token`.
    pub subject_token_type: String,
    /// The token the external identity provider issued.
    pub subject_token: Secret,
    /// The scope the federated token is granted.
    pub scope: &'static str,
}

/// A `url` `credential_source`: the GET whose answer holds a subject token.
#[derive(Clone)]
pub struct SubjectRequest {
    url: Url,
    headers: HeaderMap,
}

/// Why [`SubjectRequest::new`] refused its URL or a header.
#[derive(Debug, thiserror::Error)]
pub enum SubjectRequestError {
    /// The URL is not an `https` URL.
    #[error("is not an https URL")]
    NotHttps,
    /// A header's name or value can't be sent over HTTP.
    #[error("has a header HTTP can't send")]
    Header,
}

impl SubjectRequest {
    /// A GET of `url` with `headers`, whose values are kept secret.
    ///
    /// # Errors
    ///
    /// [`SubjectRequestError`] if `url` isn't `https`, or HTTP can't carry a
    /// header's name or value.
    pub fn new<'a>(
        url: &str,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, SubjectRequestError> {
        let url = Url::parse(url)
            .ok()
            .filter(|url| url.scheme() == "https")
            .ok_or(SubjectRequestError::NotHttps)?;
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_invalid| SubjectRequestError::Header)?;
            let mut value =
                HeaderValue::from_str(value).map_err(|_invalid| SubjectRequestError::Header)?;
            value.set_sensitive(true);
            map.append(name, value);
        }
        Ok(Self { url, headers: map })
    }

    /// The URL, as parsed.
    #[must_use]
    pub fn url(&self) -> &str {
        self.url.as_str()
    }
}

/// Shows only the host: the URL's query and the headers can hold secrets.
impl fmt::Debug for SubjectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubjectRequest")
            .field("host", &self.url.host_str())
            .finish_non_exhaustive()
    }
}

/// Why a [`SubjectRequest`] got no subject token. Carries nothing of the
/// URL, which can hold a secret.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The URL answered with an error status.
    #[error("answered HTTP {0}")]
    Status(u16),
    /// The connection failed.
    #[error("could not be reached")]
    Connect,
    /// The TLS handshake failed.
    #[error("failed the TLS handshake")]
    Tls,
    /// No answer within [`TIMEOUT`].
    #[error("did not answer within {} seconds", TIMEOUT.as_secs())]
    TimedOut,
    /// The answer is larger than [`MAX_SUBJECT_TOKEN_BYTES`].
    #[error("answered more than {MAX_SUBJECT_TOKEN_BYTES} bytes")]
    TooLarge,
}

/// Why a request got no answer to read.
#[derive(Clone, Copy, Debug)]
enum Failure {
    Connect,
    Tls,
    TimedOut,
    TooLarge,
}

impl From<Failure> for ApiError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Connect => Self::Connect,
            Failure::Tls => Self::Tls,
            Failure::TimedOut => Self::TimedOut,
            Failure::TooLarge => Self::TooLarge,
        }
    }
}

impl From<Failure> for FetchError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Connect => Self::Connect,
            Failure::Tls => Self::Tls,
            Failure::TimedOut => Self::TimedOut,
            Failure::TooLarge => Self::TooLarge,
        }
    }
}

/// What the token endpoint grants.
#[derive(Clone, Debug)]
pub struct Token {
    /// The access token.
    pub access_token: Secret,
    /// Only an authorization code's exchange returns one.
    pub refresh_token: Option<Secret>,
}

/// What tokeninfo says about an access token.
#[derive(Clone, Debug, Default)]
pub struct TokenInfo {
    /// Absent when the token was granted without the email scope.
    pub email: Option<String>,
    /// tokeninfo's `sub` claim, or STS introspection's `username`.
    pub subject: Option<String>,
    /// The scopes granted.
    pub scopes: Vec<String>,
    /// Seconds since the Unix epoch.
    pub expires_at: Option<i64>,
}

/// A project ID or number, checked before a URL path names it: not empty,
/// not `.` or `..`, which a URL path segment drops, and only visible ASCII,
/// which every project ID is.
///
/// It is also no longer than a [`MaxChars<256>`], the schema's bound on a
/// target id the app sends back.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProjectId(String);

impl ProjectId {
    /// `id`, if it is a project ID.
    #[must_use]
    pub fn new(id: String) -> Option<Self> {
        let id = String::from(MaxChars::<256>::try_from(id).ok()?);
        let valid =
            !matches!(id.as_str(), "" | "." | "..") && id.chars().all(|c| c.is_ascii_graphic());
        valid.then_some(Self(id))
    }

    /// The ID, as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A Cloud Resource Manager project.
#[derive(Clone, Debug)]
pub struct Project {
    /// The project ID.
    pub id: ProjectId,
    /// Absent when empty.
    pub display_name: Option<String>,
    /// `ACTIVE`, `DELETE_REQUESTED`, or absent.
    pub state: Option<String>,
}

/// One page of [`GoogleApi::search_projects`].
#[derive(Clone, Debug, Default)]
pub struct ProjectPage {
    /// The page's projects.
    pub projects: Vec<Project>,
    /// The next page's token, absent on the last page.
    pub next_page_token: Option<String>,
}

/// A Compute Engine zone that is up and not deprecated.
#[derive(Clone, Debug)]
pub struct Zone {
    /// Its name, such as `us-central1-a`.
    pub(crate) name: ComputeName,
    /// Its region's name, such as `us-central1`.
    pub(crate) region: ComputeName,
}

impl Zone {
    /// Zone `name` in region `region`, if both are Compute Engine names.
    #[must_use]
    pub fn new(name: &str, region: &str) -> Option<Self> {
        Some(Self {
            name: ComputeName::parse(name)?,
            region: ComputeName::parse(region)?,
        })
    }
}

/// One page of [`GoogleApi::list_zones`].
#[derive(Clone, Debug)]
pub struct ZonePage {
    /// The page's zones.
    pub zones: Vec<Zone>,
    /// The next page's token, absent on the last page.
    pub next_page_token: Option<String>,
}

/// Why a call failed. Carries nothing the remote wrote beyond codes, so it
/// can never repeat a secret.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// The token or tokeninfo endpoint refused the credential.
    #[error("Google refused the credential ({0})")]
    Refused(OAuthError),
    /// Another API answered with an error status.
    #[error("Google answered HTTP {status}")]
    Status {
        /// The HTTP status code.
        status: u16,
        /// The google.rpc code name, such as `PERMISSION_DENIED`.
        rpc_status: Option<String>,
        /// Every `ErrorInfo` reason in the error's details.
        reasons: Vec<String>,
    },
    /// The connection failed.
    #[error("could not connect to Google")]
    Connect,
    /// The TLS handshake failed.
    #[error("the TLS handshake with Google failed")]
    Tls,
    /// No answer within [`TIMEOUT`].
    #[error("Google did not answer within {} seconds", TIMEOUT.as_secs())]
    TimedOut,
    /// The answer is larger than [`MAX_RESPONSE_BYTES`].
    #[error("Google's answer is larger than {MAX_RESPONSE_BYTES} bytes")]
    TooLarge,
    /// The answer is not the JSON expected.
    #[error("Google's answer is not the JSON expected")]
    Malformed,
    /// STS introspection named no user, or one unfit to show.
    #[error(
        "STS named no user for this sign-in, or one holding a control, invisible or combining character"
    )]
    Unnamed,
}

/// The OAuth `error` codes the plugin acts on. Google can send others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OAuthError {
    /// `invalid_grant`.
    #[error("invalid_grant")]
    InvalidGrant,
    /// `invalid_grant` with `error_subtype` `invalid_rapt`: an organization's
    /// reauthentication policy wants the person back.
    #[error("invalid_rapt")]
    ReauthRequired,
    /// `invalid_client` or `unauthorized_client`.
    #[error("invalid_client")]
    InvalidClient,
    /// `invalid_scope`.
    #[error("invalid_scope")]
    InvalidScope,
    /// `invalid_token`.
    #[error("invalid_token")]
    InvalidToken,
    /// Any other code.
    #[error("another error")]
    Unknown,
}

impl OAuthError {
    fn parse(error: &str, subtype: Option<&str>) -> Self {
        match (error, subtype) {
            ("invalid_grant", Some("invalid_rapt")) => Self::ReauthRequired,
            ("invalid_grant", _) => Self::InvalidGrant,
            ("invalid_client" | "unauthorized_client", _) => Self::InvalidClient,
            ("invalid_scope", _) => Self::InvalidScope,
            ("invalid_token", _) => Self::InvalidToken,
            _ => Self::Unknown,
        }
    }
}

/// Google's APIs, as the plugin uses them.
pub trait GoogleApi: Send + Sync + 'static {
    /// Exchanges `request` at its token endpoint for an access token.
    fn token(&self, request: TokenRequest) -> impl Future<Output = Result<Token, ApiError>> + Send;

    /// What tokeninfo says about `access_token`.
    fn token_info(
        &self,
        access_token: &Secret,
    ) -> impl Future<Output = Result<TokenInfo, ApiError>> + Send;

    /// What `sts`'s introspection says about `access_token`, asked as the
    /// OAuth client that refreshed it. An inactive token is refused.
    fn introspect(
        &self,
        sts: &StsHost,
        access_token: &Secret,
        client_id: &str,
        client_secret: &Secret,
    ) -> impl Future<Output = Result<TokenInfo, ApiError>> + Send;

    /// The body `request` answers, up to [`MAX_SUBJECT_TOKEN_BYTES`].
    fn subject_token(
        &self,
        request: &SubjectRequest,
    ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;

    /// Exchanges a subject token at Google's STS for a federated access token.
    fn exchange(
        &self,
        exchange: &TokenExchange,
    ) -> impl Future<Output = Result<Secret, ApiError>> + Send;

    /// An access token for `service_account` with `scope`, granted to the
    /// holder of `token` through the service accounts in `delegates`.
    fn impersonate(
        &self,
        token: &Secret,
        service_account: &str,
        delegates: &[String],
        scope: &str,
    ) -> impl Future<Output = Result<Secret, ApiError>> + Send;

    /// One page of the projects the token can see.
    fn search_projects(
        &self,
        access_token: &Secret,
        page_token: Option<&str>,
        page_size: u32,
    ) -> impl Future<Output = Result<ProjectPage, ApiError>> + Send;

    /// The project with ID `project_id`.
    fn get_project(
        &self,
        access_token: &Secret,
        project_id: &ProjectId,
    ) -> impl Future<Output = Result<Project, ApiError>> + Send;

    /// One page of the zones in project `project_id` that are up and not
    /// deprecated.
    fn list_zones(
        &self,
        access_token: &Secret,
        project_id: &ProjectId,
        page_token: Option<&str>,
    ) -> impl Future<Output = Result<ZonePage, ApiError>> + Send;
}

/// How the plugin reaches Google, from `configure`.
#[derive(Clone, Debug, Default)]
pub struct Network {
    /// Extra trusted roots, in PEM, read from `caBundleFile`.
    pub ca_bundle: Option<Vec<u8>>,
    /// The `proxy` URL. It can hold a password, so no error repeats it.
    pub proxy: Option<String>,
}

/// Why [`HttpApi::new`] refused a [`Network`].
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// The CA bundle holds no PEM certificate.
    #[error("holds no PEM certificate")]
    CaBundle,
    /// The proxy is not a proxy URL.
    #[error("is not a proxy URL")]
    Proxy,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// [`GoogleApi`] over HTTPS.
#[derive(Clone, Debug)]
pub struct HttpApi {
    client: Client,
}

impl HttpApi {
    /// # Errors
    ///
    /// [`NetworkError`] if the CA bundle or the proxy can't be used.
    pub fn new(network: &Network) -> Result<Self, NetworkError> {
        // The environment's proxy variables are the app's to pass as `proxy`.
        let mut builder = Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if let Some(pem) = &network.ca_bundle {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_unreadable| NetworkError::CaBundle)?;
            if certs.is_empty() {
                return Err(NetworkError::CaBundle);
            }
            builder = builder.tls_certs_merge(certs);
        }
        if let Some(proxy) = &network.proxy {
            let proxy = reqwest::Proxy::all(proxy).map_err(|_invalid| NetworkError::Proxy)?;
            builder = builder.proxy(proxy);
        }
        let client = builder.build().map_err(|_failed| NetworkError::Client)?;
        Ok(Self { client })
    }
}

impl GoogleApi for HttpApi {
    async fn token(&self, request: TokenRequest) -> Result<Token, ApiError> {
        let post = match &request {
            TokenRequest::Refresh {
                client_id,
                client_secret,
                refresh_token,
            } => self.client.post(TOKEN_URL).body(form(&[
                ("grant_type", "refresh_token"),
                ("client_id", client_id),
                ("client_secret", client_secret.expose()),
                ("refresh_token", refresh_token.expose()),
            ])?),
            TokenRequest::WorkforceRefresh {
                sts,
                client_id,
                client_secret,
                refresh_token,
            } => self
                .client
                .post(sts.url(OAUTH_TOKEN_PATH))
                .basic_auth(client_id, Some(client_secret.expose()))
                .body(form(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh_token.expose()),
                ])?),
            TokenRequest::JwtBearer { assertion } => self.client.post(TOKEN_URL).body(form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.expose()),
            ])?),
            TokenRequest::AuthorizationCode {
                client_id,
                client_secret,
                code,
                code_verifier,
                redirect_uri,
            } => self.client.post(TOKEN_URL).body(form(&[
                ("grant_type", "authorization_code"),
                ("code", code.expose()),
                ("client_id", client_id),
                ("client_secret", client_secret.expose()),
                ("redirect_uri", redirect_uri),
                ("code_verifier", code_verifier.expose()),
            ])?),
        };
        let response = post
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let token: TokenBody = parse(response).await?;
        Ok(Token {
            access_token: token.access_token,
            refresh_token: token.refresh_token,
        })
    }

    async fn token_info(&self, access_token: &Secret) -> Result<TokenInfo, ApiError> {
        // A POST with the token as a bearer, as Google's own library does, so
        // the token is never in a URL. Google refuses a POST without
        // Content-Length, and an empty body sends none.
        let response = self
            .client
            .post(TOKEN_INFO_URL)
            .bearer_auth(access_token.expose())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::CONTENT_LENGTH, "0")
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let info: TokenInfoBody = parse(response).await?;
        Ok(TokenInfo {
            email: info.email,
            subject: info.sub,
            scopes: scopes(info.scope),
            expires_at: info.exp.and_then(Seconds::get),
        })
    }

    async fn introspect(
        &self,
        sts: &StsHost,
        access_token: &Secret,
        client_id: &str,
        client_secret: &Secret,
    ) -> Result<TokenInfo, ApiError> {
        let body = form(&[
            ("token", access_token.expose()),
            ("token_type_hint", ACCESS_TOKEN_TYPE),
        ])?;
        let response = self
            .client
            .post(sts.url(INTROSPECT_PATH))
            .basic_auth(client_id, Some(client_secret.expose()))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let info: IntrospectionBody = parse(response).await?;
        if !info.active {
            return Err(ApiError::Refused(OAuthError::InvalidToken));
        }
        let username = info
            .username
            .filter(|name| plain(name))
            .ok_or(ApiError::Unnamed)?;
        Ok(TokenInfo {
            email: None,
            subject: Some(username),
            scopes: scopes(info.scope),
            expires_at: None,
        })
    }

    async fn subject_token(&self, request: &SubjectRequest) -> Result<Vec<u8>, FetchError> {
        let response = self
            .client
            .get(request.url.clone())
            .headers(request.headers.clone())
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let status = response.status();
        if !status.is_success() {
            return Err(FetchError::Status(status.as_u16()));
        }
        Ok(read_body(response, MAX_SUBJECT_TOKEN_BYTES).await?)
    }

    async fn exchange(&self, exchange: &TokenExchange) -> Result<Secret, ApiError> {
        let body = form(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("audience", &exchange.audience),
            ("scope", exchange.scope),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("subject_token", exchange.subject_token.expose()),
            ("subject_token_type", &exchange.subject_token_type),
        ])?;
        let response = self
            .client
            .post(STS_URL)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let token: TokenBody = parse(response).await?;
        Ok(token.access_token)
    }

    async fn impersonate(
        &self,
        token: &Secret,
        service_account: &str,
        delegates: &[String],
        scope: &str,
    ) -> Result<Secret, ApiError> {
        let mut url = Url::parse(SERVICE_ACCOUNTS_URL).map_err(|_bad| ApiError::Malformed)?;
        url.path_segments_mut()
            .map_err(|()| ApiError::Malformed)?
            .pop_if_empty()
            .push(&format!("{service_account}:generateAccessToken"));
        let body =
            serde_json::to_vec(&serde_json::json!({ "delegates": delegates, "scope": [scope] }))
                .map_err(|_unencodable| ApiError::Malformed)?;
        let response = self
            .client
            .post(url)
            .bearer_auth(token.expose())
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let token: ImpersonatedBody = parse(response).await?;
        Ok(token.access_token)
    }

    async fn search_projects(
        &self,
        access_token: &Secret,
        page_token: Option<&str>,
        page_size: u32,
    ) -> Result<ProjectPage, ApiError> {
        let mut url = projects_url(":search")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("pageSize", &page_size.to_string());
            if let Some(token) = page_token {
                query.append_pair("pageToken", token);
            }
        }
        let response = self
            .client
            .get(url)
            .bearer_auth(access_token.expose())
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let page: SearchBody = parse(response).await?;
        Ok(ProjectPage {
            projects: page
                .projects
                .into_iter()
                .filter_map(ProjectBody::into_project)
                .collect(),
            next_page_token: page.next_page_token.filter(|token| !token.is_empty()),
        })
    }

    async fn get_project(
        &self,
        access_token: &Secret,
        project_id: &ProjectId,
    ) -> Result<Project, ApiError> {
        let mut url = projects_url("")?;
        url.path_segments_mut()
            .map_err(|()| ApiError::Malformed)?
            .pop_if_empty()
            .push(project_id.as_str());
        let response = self
            .client
            .get(url)
            .bearer_auth(access_token.expose())
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let project: ProjectBody = parse(response).await?;
        project.into_project().ok_or(ApiError::Malformed)
    }

    async fn list_zones(
        &self,
        access_token: &Secret,
        project_id: &ProjectId,
        page_token: Option<&str>,
    ) -> Result<ZonePage, ApiError> {
        let mut url = Url::parse(COMPUTE_PROJECTS_URL).map_err(|_bad| ApiError::Malformed)?;
        url.path_segments_mut()
            .map_err(|()| ApiError::Malformed)?
            .push(project_id.as_str())
            .push("zones");
        url.query_pairs_mut()
            .append_pair("maxResults", &MAX_ZONES_PER_PAGE.to_string())
            .extend_pairs(page_token.map(|token| ("pageToken", token)));
        let response = self
            .client
            .get(url)
            .bearer_auth(access_token.expose())
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let page: ZonesBody = parse(response).await?;
        Ok(ZonePage {
            zones: page
                .items
                .into_iter()
                .filter_map(ZoneBody::into_zone)
                .collect(),
            next_page_token: page.next_page_token.filter(|token| !token.is_empty()),
        })
    }
}

fn projects_url(suffix: &str) -> Result<Url, ApiError> {
    Url::parse(&format!("{PROJECTS_URL}{suffix}")).map_err(|_bad| ApiError::Malformed)
}

/// An `application/x-www-form-urlencoded` body, encoded by `url`'s own
/// serializer so nothing here escapes by hand.
fn form(pairs: &[(&str, &str)]) -> Result<String, ApiError> {
    let mut scratch = Url::parse("http://form.invalid/").map_err(|_bad| ApiError::Malformed)?;
    scratch.query_pairs_mut().extend_pairs(pairs);
    Ok(scratch.query().unwrap_or_default().to_owned())
}

fn classify(error: &reqwest::Error) -> Failure {
    if error.is_timeout() {
        return Failure::TimedOut;
    }
    // rustls reports a failed handshake through tokio-rustls as an
    // `InvalidData` I/O error; nothing else on the connect path does.
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if current
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::InvalidData)
        {
            return Failure::Tls;
        }
        source = current.source();
    }
    Failure::Connect
}

/// The body, up to `limit` bytes.
async fn read_body(mut response: Response, limit: usize) -> Result<Vec<u8>, Failure> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| classify(&error))? {
        if body.len() + chunk.len() > limit {
            return Err(Failure::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The response's JSON if its status is a success, or its error as typed
/// fields.
async fn parse<T: DeserializeOwned>(response: Response) -> Result<T, ApiError> {
    let status = response.status();
    let body = read_body(response, MAX_RESPONSE_BYTES).await?;
    if status.is_success() {
        // serde's message can quote the body, which may hold a token.
        return serde_json::from_slice(&body).map_err(|_mismatch| ApiError::Malformed);
    }
    Err(error_from(status, &body))
}

fn error_from(status: StatusCode, body: &[u8]) -> ApiError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(ErrorBody {
            error: ErrorField::OAuth(code),
            error_subtype,
        }) => ApiError::Refused(OAuthError::parse(&code, error_subtype.as_deref())),
        Ok(ErrorBody {
            error: ErrorField::Rpc(rpc),
            ..
        }) => ApiError::Status {
            status: status.as_u16(),
            rpc_status: rpc.status,
            reasons: rpc
                .details
                .into_iter()
                .filter(|detail| {
                    detail
                        .kind
                        .as_deref()
                        .is_some_and(|kind| kind.ends_with("google.rpc.ErrorInfo"))
                })
                .filter_map(|detail| detail.reason.filter(|reason| !reason.is_empty()))
                .collect(),
        },
        Err(_) => ApiError::Status {
            status: status.as_u16(),
            rpc_status: None,
            reasons: Vec::new(),
        },
    }
}

#[derive(Deserialize)]
struct TokenBody {
    access_token: Secret,
    #[serde(default)]
    refresh_token: Option<Secret>,
}

/// What `generateAccessToken` answers.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImpersonatedBody {
    access_token: Secret,
}

/// What STS introspection answers (RFC 7662).
#[derive(Deserialize)]
struct IntrospectionBody {
    active: bool,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

/// Not blank, and shown as is: `escape_debug` leaves every character alone
/// but a quote or backslash.
fn plain(name: &str) -> bool {
    !name.trim().is_empty()
        && name
            .chars()
            .all(|c| matches!(c, '\\' | '"' | '\'') || c.escape_debug().len() == 1)
}

/// A space-separated `scope`, as a list.
fn scopes(scope: Option<String>) -> Vec<String> {
    scope
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[derive(Deserialize)]
struct TokenInfoBody {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    exp: Option<Seconds>,
}

/// tokeninfo writes numbers as strings.
#[derive(Deserialize)]
#[serde(untagged)]
enum Seconds {
    Number(i64),
    Text(String),
}

impl Seconds {
    fn get(self) -> Option<i64> {
        match self {
            Self::Number(seconds) => Some(seconds),
            Self::Text(text) => text.parse().ok(),
        }
    }
}

#[derive(Deserialize)]
struct SearchBody {
    #[serde(default)]
    projects: Vec<ProjectBody>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct ProjectBody {
    #[serde(default, rename = "projectId")]
    project_id: Option<String>,
    #[serde(default, rename = "displayName")]
    display_name: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

impl ProjectBody {
    fn into_project(self) -> Option<Project> {
        Some(Project {
            id: ProjectId::new(self.project_id?)?,
            display_name: self.display_name.filter(|name| !name.is_empty()),
            state: self.state,
        })
    }
}

#[derive(Deserialize)]
struct ZonesBody {
    #[serde(default)]
    items: Vec<ZoneBody>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct ZoneBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<ZoneStatus>,
    /// Its region's URL.
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    deprecated: Option<DeprecationBody>,
}

/// Per <https://docs.cloud.google.com/compute/docs/reference/rest/v1/zones>.
#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ZoneStatus {
    Up,
    Down,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct DeprecationBody {
    #[serde(default)]
    state: Option<DeprecationState>,
}

/// Per <https://docs.cloud.google.com/compute/docs/reference/rest/v1/zones>.
#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum DeprecationState {
    Active,
    Deprecated,
    Obsolete,
    Deleted,
    #[serde(other)]
    Other,
}

impl ZoneBody {
    /// The zone, if it is `UP`, not deprecated, and [`Zone::new`] takes its
    /// name and its region URL's last segment.
    fn into_zone(self) -> Option<Zone> {
        let deprecated = !matches!(
            self.deprecated.and_then(|deprecated| deprecated.state),
            None | Some(DeprecationState::Active)
        );
        if !matches!(self.status, Some(ZoneStatus::Up)) || deprecated {
            return None;
        }
        let region = self.region?;
        Zone::new(&self.name?, region.rsplit('/').next()?)
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorField,
    #[serde(default)]
    error_subtype: Option<String>,
}

/// The token endpoints write `"error": "invalid_grant"`; every other API
/// writes a google.rpc.Status object.
#[derive(Deserialize)]
#[serde(untagged)]
enum ErrorField {
    OAuth(String),
    Rpc(RpcStatus),
}

#[derive(Deserialize)]
struct RpcStatus {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    details: Vec<ErrorDetail>,
}

#[derive(Deserialize)]
struct ErrorDetail {
    #[serde(default, rename = "@type")]
    kind: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::{
        ApiError, GoogleApi, HeaderValue, HttpApi, Network, NetworkError, OAuthError, StatusCode,
        StsHost, SubjectRequest, error_from, form, plain,
    };
    use crate::Secret;

    type TestResult = Result<(), Box<dyn Error>>;

    const TOKEN: &str = "ya29.a-token-the-proxy-must-not-see";

    /// A proxy on a loopback port that refuses the one tunnel it is asked
    /// for, and the request head it got. The client reaches it as the
    /// network's proxy, so no test call leaves the machine.
    async fn refusing_proxy()
    -> Result<(Network, JoinHandle<std::io::Result<String>>), Box<dyn Error>> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let network = Network {
            ca_bundle: None,
            proxy: Some(format!("http://{}", listener.local_addr()?)),
        };
        Ok((network, tokio::spawn(refuse_tunnel(listener))))
    }

    async fn refuse_tunnel(listener: TcpListener) -> std::io::Result<String> {
        let (stream, _peer) = listener.accept().await?;
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let mut head = Vec::new();
        while let Some(line) = lines.next_line().await?
            && !line.is_empty()
        {
            head.push(line);
        }
        write
            .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
            .await?;
        Ok(head.join("\n"))
    }

    #[tokio::test]
    async fn token_info_goes_to_googles_oauth_host_and_a_refused_tunnel_is_an_error() -> TestResult
    {
        let (network, head) = refusing_proxy().await?;
        let answer = HttpApi::new(&network)?
            .token_info(&Secret::new(TOKEN))
            .await;
        assert!(matches!(answer, Err(ApiError::Connect)), "{answer:?}");
        let head = head.await??;
        assert!(
            head.starts_with("CONNECT oauth2.googleapis.com:443 "),
            "{head}"
        );
        assert!(!head.contains(TOKEN), "the proxy saw the token: {head}");
        Ok(())
    }

    #[tokio::test]
    async fn search_projects_goes_to_resource_manager_and_a_refused_tunnel_is_an_error()
    -> TestResult {
        let (network, head) = refusing_proxy().await?;
        let answer = HttpApi::new(&network)?
            .search_projects(&Secret::new(TOKEN), Some("next"), 500)
            .await;
        assert!(matches!(answer, Err(ApiError::Connect)), "{answer:?}");
        let head = head.await??;
        assert!(
            head.starts_with("CONNECT cloudresourcemanager.googleapis.com:443 "),
            "{head}"
        );
        assert!(!head.contains(TOKEN), "the proxy saw the token: {head}");
        Ok(())
    }

    #[test]
    fn a_subject_request_shows_only_its_host_and_marks_its_headers_sensitive() -> TestResult {
        let request = SubjectRequest::new(
            "https://token.example.invalid/idtoken?sig=SENTINEL-QUERY",
            [("Authorization", "Bearer SENTINEL-HEADER")],
        )?;
        let shown = format!("{request:?}");
        assert!(
            shown.contains("token.example.invalid") && !shown.contains("SENTINEL"),
            "{shown}"
        );
        assert!(request.headers.values().all(HeaderValue::is_sensitive));
        Ok(())
    }

    #[test]
    fn a_form_body_is_percent_encoded() -> TestResult {
        assert_eq!(
            form(&[("assertion", "a.b+c/d="), ("grant_type", "x y")])?,
            "assertion=a.b%2Bc%2Fd%3D&grant_type=x+y"
        );
        Ok(())
    }

    #[test]
    fn a_name_is_plain_when_it_shows_as_is() {
        let shown = [
            "ana@example.com",
            "Ana O'Brien \"x\" a\\b",
            "jos\u{e9}",
            "principal://iam.googleapis.com/locations/global/workforcePools/p/subject/x",
        ];
        for name in shown {
            assert!(plain(name), "{name:?}");
        }
        let hidden = [
            "",
            " ",
            "\u{a0}",
            "\u{200b}",
            "\u{feff}",
            "\u{200b}\u{feff}\u{a0}",
            "a\u{200b}b",
            "a\u{200d}b",
            "e\u{301}",
            "a\u{1b}b",
            "a\nb",
            "a\u{7f}b",
            "a\u{202e}b",
            "a\u{2028}b",
            "a\u{2066}b",
            "a\u{e000}b",
        ];
        for name in hidden {
            assert!(!plain(name), "{name:?}");
        }
    }

    #[test]
    fn a_token_url_is_sts_on_googles_global_or_a_regional_host() {
        let named = [
            (
                "https://sts.googleapis.com/v1/oauthtoken",
                "sts.googleapis.com",
            ),
            (
                "https://sts.us-east1.rep.googleapis.com/v1/oauthtoken",
                "sts.us-east1.rep.googleapis.com",
            ),
            (
                "https://sts.northamerica-northeast2.rep.googleapis.com/v1/oauthtoken",
                "sts.northamerica-northeast2.rep.googleapis.com",
            ),
            (
                "https://sts.europe-west12.rep.googleapis.com/v1/oauthtoken",
                "sts.europe-west12.rep.googleapis.com",
            ),
            (
                "https://sts.zz-nowhere9.rep.googleapis.com/v1/oauthtoken",
                "sts.zz-nowhere9.rep.googleapis.com",
            ),
        ];
        for (url, host) in named {
            assert_eq!(
                StsHost::of_token_url(url).as_ref().map(StsHost::host),
                Some(host),
                "{url}"
            );
        }
        let refused = [
            "",
            "https://sts.us-east.rep.googleapis.com/v1/oauthtoken",
            "https://sts.useast1.rep.googleapis.com/v1/oauthtoken",
            "https://sts.us-east1-b.rep.googleapis.com/v1/oauthtoken",
            "https://sts.US-EAST1.rep.googleapis.com/v1/oauthtoken",
            "https://sts.-east1.rep.googleapis.com/v1/oauthtoken",
            "https://sts.us-1.rep.googleapis.com/v1/oauthtoken",
            "https://sts..rep.googleapis.com/v1/oauthtoken",
            "https://sts.us-east1.rep.example.com/v1/oauthtoken",
            "https://sts.us-east1.rep.googleapis.com.evil.example/v1/oauthtoken",
            "https://sts.evil.example/us-east1.rep.googleapis.com/v1/oauthtoken",
            "https://user@sts.us-east1.rep.googleapis.com/v1/oauthtoken",
            "https://sts.us-east1.rep.googleapis.com./v1/oauthtoken",
            "http://sts.us-east1.rep.googleapis.com/v1/oauthtoken",
            "http://sts.googleapis.com/v1/oauthtoken",
            "https://sts.us-east1.rep.googleapis.com:8443/v1/oauthtoken",
            "https://sts.us-east1.rep.googleapis.com:443/v1/oauthtoken",
            "https://sts.us-east1.rep.googleapis.com/v1/token",
            "https://sts.us-east1.rep.googleapis.com/v1/oauthtoken/",
            "https://sts.us-east1.rep.googleapis.com/v1/oauthtoken?x=1",
            "https://sts.us-east1.rep.mtls.googleapis.com/v1/oauthtoken",
            "https://sts.mtls.googleapis.com/v1/oauthtoken",
        ];
        for url in refused {
            assert_eq!(StsHost::of_token_url(url), None, "{url}");
        }
    }

    #[test]
    fn an_oauth_error_is_read_by_its_code() {
        let body = br#"{"error":"invalid_grant","error_description":"Bad Request","error_subtype":"invalid_rapt"}"#;
        assert!(matches!(
            error_from(StatusCode::BAD_REQUEST, body),
            ApiError::Refused(OAuthError::ReauthRequired)
        ));
    }

    #[test]
    fn an_rpc_error_keeps_its_status_and_error_info_reasons() -> TestResult {
        let body = br#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[
            {"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED"},
            {"@type":"type.googleapis.com/google.rpc.Help","reason":"ignored"}]}}"#;
        let ApiError::Status {
            status,
            rpc_status,
            reasons,
        } = error_from(StatusCode::FORBIDDEN, body)
        else {
            return Err("expected a status error".into());
        };
        assert_eq!(status, 403);
        assert_eq!(rpc_status.as_deref(), Some("PERMISSION_DENIED"));
        assert_eq!(reasons, ["SERVICE_DISABLED"]);
        Ok(())
    }

    // The real adapter, without the network: what it refuses to build.
    #[test]
    fn the_client_refuses_a_ca_bundle_without_certificates_and_a_bad_proxy() -> TestResult {
        let no_pem = Network {
            ca_bundle: Some(b"not a certificate".to_vec()),
            proxy: None,
        };
        assert!(matches!(HttpApi::new(&no_pem), Err(NetworkError::CaBundle)));
        let bad_proxy = Network {
            ca_bundle: None,
            proxy: Some("http://user:hunter2@[::1".to_owned()),
        };
        let error = HttpApi::new(&bad_proxy).err();
        assert!(matches!(error, Some(NetworkError::Proxy)), "{error:?}");
        HttpApi::new(&Network::default())?;
        Ok(())
    }
}

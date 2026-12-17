//! Google credentials: the documents a person or a detection source supplies,
//! and turning one into an access token.

use std::collections::HashSet;

use runbooks_plugin_protocol::credential::{ErrorKind, IdentityKind};
use runbooks_plugin_transport::{MAX_QUOTED_CHARS, PluginError, quoted};
use serde_json::{Map, Value};

use crate::Secret;
use crate::api::{
    ApiError, GoogleApi, OAuthError, ProjectId, TOKEN_URL, TokenRequest, is_google_url,
};
use crate::crypto::{self, CryptoError, JwtClaims};
use crate::external_account::{self, ExternalAccount};
use crate::impersonated::{self, Impersonated};
use crate::workforce::{POOL_LOGIN, WorkforceLogin};

pub(crate) const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// The only `universe_domain` a document may name.
pub(crate) const UNIVERSE_DOMAIN: &str = "googleapis.com";
/// The largest credentials document read. Google's are about 2 KB.
pub(crate) const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// How long a service account's assertion asks its token to last.
const ASSERTION_SECONDS: i64 = 3600;
const SERVICE_ACCOUNT_EMAIL_SUFFIX: &str = ".gserviceaccount.com";

/// A credential the plugin can get access tokens from.
#[derive(Clone, Debug)]
pub(crate) enum Credential {
    Document(Document),
    /// A bare access token from the environment. Nothing can refresh it.
    AccessToken(Secret),
}

/// A credentials document, with its text kept as written: the file a run
/// reads is the document that was validated.
#[derive(Clone, Debug)]
pub(crate) struct Document {
    pub(crate) text: Secret,
    pub(crate) kind: DocumentKind,
}

#[derive(Clone, Debug)]
pub(crate) enum DocumentKind {
    ServiceAccount(ServiceAccountKey),
    AuthorizedUser(UserLogin),
    ExternalAccount(ExternalAccount),
    Impersonated(Impersonated),
    Workforce(WorkforceLogin),
}

/// A `service_account` document.
#[derive(Clone, Debug)]
pub(crate) struct ServiceAccountKey {
    client_email: String,
    private_key: Secret,
    project_id: Option<ProjectId>,
}

impl ServiceAccountKey {
    pub(crate) fn parse(fields: &Map<String, Value>) -> Result<Self, DocumentError> {
        Ok(Self {
            client_email: required(fields, "client_email")?,
            private_key: Secret::new(required(fields, "private_key")?),
            project_id: project_id(fields, "project_id")?,
        })
    }

    /// A signed assertion for a cloud-platform token.
    pub(crate) fn token_request(&self, now_unix: i64) -> Result<TokenRequest, PluginError> {
        let claims = JwtClaims {
            issuer: self.client_email.clone(),
            scope: CLOUD_PLATFORM_SCOPE.to_owned(),
            audience: TOKEN_URL.to_owned(),
            issued_at: now_unix,
            expires_at: now_unix + ASSERTION_SECONDS,
        };
        let assertion =
            crypto::sign_jwt(&claims, &self.private_key).map_err(|error| crypto_error(&error))?;
        Ok(TokenRequest::JwtBearer { assertion })
    }
}

/// An `authorized_user` document: a user's refresh token for an OAuth client.
#[derive(Clone, Debug)]
pub(crate) struct UserLogin {
    client_id: String,
    client_secret: Secret,
    refresh_token: Secret,
    quota_project_id: Option<ProjectId>,
}

impl UserLogin {
    pub(crate) fn parse(fields: &Map<String, Value>) -> Result<Self, DocumentError> {
        Ok(Self {
            client_id: required(fields, "client_id")?,
            client_secret: Secret::new(required(fields, "client_secret")?),
            refresh_token: Secret::new(required(fields, "refresh_token")?),
            quota_project_id: project_id(fields, "quota_project_id")?,
        })
    }

    pub(crate) fn token_request(&self) -> TokenRequest {
        TokenRequest::Refresh {
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            refresh_token: self.refresh_token.clone(),
        }
    }
}

/// How the credential was obtained, as `GOOGLE_AUTH_TYPE` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CredentialType {
    ServiceAccount,
    AuthorizedUser,
    ExternalAccount,
    ImpersonatedServiceAccount,
    WorkforceUser,
    AccessToken,
}

impl CredentialType {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::ServiceAccount => "service_account",
            Self::AuthorizedUser => "authorized_user",
            Self::ExternalAccount | Self::WorkforceUser => "external_account",
            Self::ImpersonatedServiceAccount => "impersonated_service_account",
            Self::AccessToken => "access_token",
        }
    }

    /// Who `principal` is. A service account's tokens are minted for
    /// cloud-platform alone, so it is exempt from the `scopes` requirement.
    /// A user login or a bare token may belong to one, as its email says. A
    /// workforce pool's identity provider names its subjects, so a pool
    /// login is always a user.
    pub(crate) fn identity_kind(self, principal: &str) -> IdentityKind {
        match self {
            Self::ServiceAccount | Self::ExternalAccount | Self::ImpersonatedServiceAccount => {
                IdentityKind::ServiceAccount
            }
            Self::AuthorizedUser | Self::AccessToken
                if principal.ends_with(SERVICE_ACCOUNT_EMAIL_SUFFIX) =>
            {
                IdentityKind::ServiceAccount
            }
            Self::AuthorizedUser | Self::AccessToken | Self::WorkforceUser => IdentityKind::User,
        }
    }
}

impl Credential {
    pub(crate) const fn credential_type(&self) -> CredentialType {
        match self {
            Self::AccessToken(_) => CredentialType::AccessToken,
            Self::Document(document) => match document.kind {
                DocumentKind::ServiceAccount(_) => CredentialType::ServiceAccount,
                DocumentKind::AuthorizedUser(_) => CredentialType::AuthorizedUser,
                DocumentKind::ExternalAccount(_) => CredentialType::ExternalAccount,
                DocumentKind::Impersonated(_) => CredentialType::ImpersonatedServiceAccount,
                DocumentKind::Workforce(_) => CredentialType::WorkforceUser,
            },
        }
    }

    /// The workforce pool sign-in this credential is, if it is one.
    pub(crate) const fn workforce_login(&self) -> Option<&WorkforceLogin> {
        match self {
            Self::Document(Document {
                kind: DocumentKind::Workforce(login),
                ..
            }) => Some(login),
            Self::Document(_) | Self::AccessToken(_) => None,
        }
    }

    /// The project the credential names itself, if any.
    pub(crate) fn own_project(&self) -> Option<ProjectId> {
        match self {
            Self::AccessToken(_) => None,
            Self::Document(document) => match &document.kind {
                DocumentKind::ServiceAccount(key) => key.project_id.clone(),
                DocumentKind::AuthorizedUser(login) => login.quota_project_id.clone(),
                DocumentKind::Impersonated(impersonated) => impersonated.quota_project_id.clone(),
                DocumentKind::Workforce(login) => login.quota_project_id.clone(),
                DocumentKind::ExternalAccount(_) => None,
            },
        }
    }

    /// The email the document names, for a token granted without the email scope.
    pub(crate) fn own_email(&self) -> Option<String> {
        match self {
            Self::Document(Document {
                kind: DocumentKind::ServiceAccount(key),
                ..
            }) => Some(key.client_email.clone()),
            Self::Document(Document {
                kind: DocumentKind::ExternalAccount(account),
                ..
            }) => account.email().map(str::to_owned),
            Self::Document(Document {
                kind: DocumentKind::Impersonated(impersonated),
                ..
            }) => impersonated.email().map(str::to_owned),
            Self::Document(_) | Self::AccessToken(_) => None,
        }
    }
}

/// Why a credentials document can't be used. Never quotes the document.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DocumentError {
    #[error("is not JSON")]
    NotJson,
    #[error("is not a JSON object")]
    NotObject,
    #[error("has an object holding two keys that differ only in case")]
    KeysDifferOnlyInCase,
    #[error("has an object key that isn't ASCII")]
    NonAsciiKey,
    #[error("has a {0} that isn't a string with text in it")]
    NotAString(&'static str),
    #[error("has a {0} that isn't a Google Cloud project ID")]
    NotAProjectId(&'static str),
    #[error("has a {0} that isn't an https URL on googleapis.com or accounts.google.com")]
    NotGoogleHost(&'static str),
    #[error(
        "has no \"type\": expected a Google credentials document such as a service account key"
    )]
    NoType,
    #[error(
        "has type {0}, which this plugin can't use: expected service_account, authorized_user, external_account, external_account_authorized_user or impersonated_service_account"
    )]
    UnsupportedType(String),
    #[error("has source_credentials that {0}")]
    InSource(Box<Self>),
    #[error(
        "has type {0}: expected authorized_user, service_account or external_account_authorized_user"
    )]
    NotImpersonationSource(String),
    #[error("has a {0} that isn't under {1}")]
    NotUnder(&'static str, &'static str),
    #[error("has delegates that are not a list of service account names")]
    BadDelegates,
    #[error("has type {0}: expected a service account key, of type service_account")]
    NotServiceAccountKey(String),
    #[error("is missing {0}")]
    Missing(&'static str),
    #[error("has a {0} other than {1}")]
    NotGoogle(&'static str, &'static str),
    #[error(
        "has no service_account_impersonation_url: this plugin signs in as a service account the workload identity pool impersonates"
    )]
    NoImpersonation,
    #[error(
        "has credential_source.{0}, which this plugin can't use: it reads a subject token from credential_source.file or credential_source.url"
    )]
    OtherSource(&'static str),
    #[error("has both credential_source.file and credential_source.url: expected one")]
    FileAndUrl,
    #[error("has a credential_source this plugin can't read: expected only {}", .0.join(", "))]
    UnsupportedSource(&'static [&'static str]),
    #[error("has a credential_source.file that is not an absolute path")]
    RelativeFile,
    #[error("has a credential_source.url that is not an https URL")]
    NotHttpsUrl,
    #[error(
        "has credential_source.headers that HTTP can't send: expected an object of header names and string values"
    )]
    BadHeaders,
    #[error("has a credential_source.format type other than text or json")]
    UnsupportedFormat,
}

/// The document types a parse takes.
#[derive(Clone, Copy)]
enum Accepted {
    ServiceAccountKey,
    AnyDocument,
}

/// Parses a service account key: a credentials document of type `service_account`.
pub(crate) fn parse_service_account_key(text: String) -> Result<Document, DocumentError> {
    parse(text, Accepted::ServiceAccountKey)
}

/// Parses a credentials document. The text is held as a secret from here on.
pub(crate) fn parse_document(text: String) -> Result<Document, DocumentError> {
    parse(text, Accepted::AnyDocument)
}

/// The type is checked before any field, so a refused type is what the error names.
fn parse(text: String, accepted: Accepted) -> Result<Document, DocumentError> {
    // serde's message can quote the text, so only the kind of failure is kept.
    let value: Value = serde_json::from_str(&text).map_err(|_syntax| DocumentError::NotJson)?;
    unambiguous_keys(&value)?;
    let Value::Object(fields) = value else {
        return Err(DocumentError::NotObject);
    };
    let kind = match (string(&fields, "type").as_deref(), accepted) {
        (None, _) => return Err(DocumentError::NoType),
        (Some("service_account"), _) => {
            DocumentKind::ServiceAccount(ServiceAccountKey::parse(&fields)?)
        }
        (Some("authorized_user"), Accepted::AnyDocument) => {
            DocumentKind::AuthorizedUser(UserLogin::parse(&fields)?)
        }
        (Some("external_account"), Accepted::AnyDocument) => {
            DocumentKind::ExternalAccount(external_account::parse(&fields)?)
        }
        (Some("impersonated_service_account"), Accepted::AnyDocument) => {
            DocumentKind::Impersonated(impersonated::parse(&fields)?)
        }
        (Some("external_account_authorized_user"), Accepted::AnyDocument) => {
            DocumentKind::Workforce(WorkforceLogin::parse(&fields)?)
        }
        (Some(other), Accepted::ServiceAccountKey) => {
            return Err(DocumentError::NotServiceAccountKey(type_name(other)));
        }
        (Some(other), Accepted::AnyDocument) => {
            return Err(DocumentError::UnsupportedType(type_name(other)));
        }
    };
    Ok(Document {
        text: Secret::new(text),
        kind,
    })
}

/// Every object key under `value` is ASCII, and no object holds two keys
/// equal ignoring case.
fn unambiguous_keys(value: &Value) -> Result<(), DocumentError> {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(fields) => {
                if !fields.keys().all(|key| key.is_ascii()) {
                    return Err(DocumentError::NonAsciiKey);
                }
                let mut seen = HashSet::new();
                if !fields
                    .keys()
                    .all(|key| seen.insert(key.to_ascii_lowercase()))
                {
                    return Err(DocumentError::KeysDifferOnlyInCase);
                }
                pending.extend(fields.values());
            }
            Value::Array(items) => pending.extend(items),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// Absent, or an https URL on a Google host with no credentials in it.
pub(crate) fn absent_or_google_url(
    fields: &Map<String, Value>,
    name: &'static str,
) -> Result<(), DocumentError> {
    match optional(fields, name)? {
        Some(url) if !is_google_url(&url) => Err(DocumentError::NotGoogleHost(name)),
        Some(_) | None => Ok(()),
    }
}

/// A field that is absent or null, or else a string with text, trimmed.
pub(crate) fn optional(
    fields: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<String>, DocumentError> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(Some(text.trim().to_owned())),
        Some(_) => Err(DocumentError::NotAString(name)),
    }
}

/// A non-empty string field, trimmed.
pub(crate) fn string(fields: &Map<String, Value>, name: &str) -> Option<String> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// A [`string`] field that, when present, is a project ID.
pub(crate) fn project_id(
    fields: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<ProjectId>, DocumentError> {
    string(fields, name)
        .map(|id| ProjectId::new(id).ok_or(DocumentError::NotAProjectId(name)))
        .transpose()
}

pub(crate) fn required(
    fields: &Map<String, Value>,
    name: &'static str,
) -> Result<String, DocumentError> {
    string(fields, name).ok_or(DocumentError::Missing(name))
}

pub(crate) fn exactly(
    fields: &Map<String, Value>,
    name: &'static str,
    expected: &'static str,
) -> Result<(), DocumentError> {
    match string(fields, name) {
        None => Err(DocumentError::Missing(name)),
        Some(value) if value == expected => Ok(()),
        Some(_) => Err(DocumentError::NotGoogle(name, expected)),
    }
}

pub(crate) fn absent_or(
    fields: &Map<String, Value>,
    name: &'static str,
    expected: &'static str,
) -> Result<(), DocumentError> {
    match optional(fields, name)? {
        Some(value) if value != expected => Err(DocumentError::NotGoogle(name, expected)),
        Some(_) | None => Ok(()),
    }
}

/// A `type` value fit to repeat: a document's type is a short identifier,
/// and anything else may be pasted material.
pub(crate) fn type_name(value: &str) -> String {
    let plain = value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_');
    if plain {
        format!("{value:?}")
    } else {
        "an unrecognized value".to_owned()
    }
}

/// What the person sees when a credential is refused: the fix depends on
/// where the credential came from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Origin {
    /// Application Default Credentials, which gcloud refreshes.
    Adc,
    ServiceAccountKey,
    ExternalAccount,
    WorkforcePool,
    AccessToken,
}

impl Origin {
    pub(crate) const fn of(credential: &Credential) -> Self {
        match credential {
            Credential::AccessToken(_) => Self::AccessToken,
            Credential::Document(document) => match &document.kind {
                DocumentKind::ServiceAccount(_) => Self::ServiceAccountKey,
                DocumentKind::AuthorizedUser(_) => Self::Adc,
                DocumentKind::ExternalAccount(_) => Self::ExternalAccount,
                DocumentKind::Impersonated(impersonated) => impersonated.origin(),
                DocumentKind::Workforce(_) => Self::WorkforcePool,
            },
        }
    }
}

/// An access token for `credential`, minted fresh unless it is one.
pub(crate) async fn access_token<A: GoogleApi>(
    api: &A,
    now_unix: i64,
    credential: &Credential,
) -> Result<Secret, PluginError> {
    let request = match credential {
        Credential::AccessToken(token) => return Ok(token.clone()),
        Credential::Document(document) => match &document.kind {
            DocumentKind::ServiceAccount(key) => key.token_request(now_unix)?,
            DocumentKind::AuthorizedUser(login) => login.token_request(),
            DocumentKind::ExternalAccount(account) => {
                return external_account::access_token(api, account).await;
            }
            DocumentKind::Impersonated(impersonated) => {
                return impersonated::access_token(api, now_unix, impersonated).await;
            }
            DocumentKind::Workforce(login) => login.token_request(),
        },
    };
    let token = api
        .token(request)
        .await
        .map_err(|error| api_error(&error, Origin::of(credential)))?;
    Ok(token.access_token)
}

pub(crate) fn crypto_error(error: &CryptoError) -> PluginError {
    match error {
        CryptoError::Failed(_) => PluginError::new(ErrorKind::Internal, error.to_string()),
        CryptoError::InvalidKey => PluginError::new(
            ErrorKind::InvalidParams,
            "The service account key's private_key is not a PKCS #8 RSA key in PEM. Download a new JSON key.",
        ),
    }
}

/// How a failed Google call becomes an error kind and the copy a person acts
/// on.
pub(crate) fn api_error(error: &ApiError, origin: Origin) -> PluginError {
    const RELOGIN: &str = "Run `gcloud auth application-default login` to refresh them.";
    let (kind, message) = match (error, origin) {
        (ApiError::Refused(OAuthError::ReauthRequired), Origin::Adc) => (
            ErrorKind::Expired,
            format!("Your Application Default Credentials need reauthentication. {RELOGIN}"),
        ),
        (ApiError::Refused(OAuthError::ReauthRequired), _) => (
            ErrorKind::Expired,
            "This credential needs reauthentication before it can be used.".to_owned(),
        ),
        (ApiError::Refused(OAuthError::InvalidGrant), Origin::Adc) => (
            ErrorKind::Expired,
            format!("Your Application Default Credentials have expired or been revoked. {RELOGIN}"),
        ),
        (ApiError::Refused(OAuthError::InvalidGrant), Origin::ServiceAccountKey) => (
            ErrorKind::Expired,
            "This service account key has been disabled, deleted, or revoked. Generate a new key, or check that the service account still exists.".to_owned(),
        ),
        (
            ApiError::Refused(OAuthError::InvalidGrant | OAuthError::InvalidToken),
            Origin::WorkforcePool,
        ) => (
            ErrorKind::Expired,
            format!(
                "Your workforce pool sign-in has expired or been revoked. Run `{POOL_LOGIN}` to sign in again."
            ),
        ),
        (ApiError::Refused(OAuthError::InvalidClient), Origin::WorkforcePool) => (
            ErrorKind::AccessDenied,
            format!(
                "Google's Security Token Service refused the workforce pool sign-in's OAuth client. Run `{POOL_LOGIN}` to sign in again."
            ),
        ),
        (ApiError::Refused(OAuthError::InvalidGrant), Origin::ExternalAccount) => (
            ErrorKind::AccessDenied,
            "Google's Security Token Service refused the subject token: check that it hasn't expired, and that the workload identity pool provider accepts its issuer, audience and attribute condition.".to_owned(),
        ),
        (
            ApiError::Refused(OAuthError::InvalidGrant | OAuthError::InvalidToken),
            Origin::AccessToken,
        )
        | (ApiError::Refused(OAuthError::InvalidToken), _) => (
            ErrorKind::Expired,
            "This access token has expired or been revoked.".to_owned(),
        ),
        (ApiError::Refused(OAuthError::InvalidClient), _) => (
            ErrorKind::AccessDenied,
            "The OAuth client is not valid for this credential. Check the block's OAuth client, or the GOOGLE_OAUTH_CLIENT_* variables.".to_owned(),
        ),
        (ApiError::Refused(OAuthError::InvalidScope), _) => (
            ErrorKind::AccessDenied,
            "Google refused the scopes this credential asked for.".to_owned(),
        ),
        (ApiError::Refused(OAuthError::Unknown), _) => (
            ErrorKind::AccessDenied,
            "Google refused this credential.".to_owned(),
        ),
        (ApiError::Status { status: 401, .. }, _) => (
            ErrorKind::Expired,
            "Google no longer accepts this credential. Sign in again.".to_owned(),
        ),
        (ApiError::Status { status: 403, .. }, _) => (
            ErrorKind::AccessDenied,
            "Google refused this request for the signed-in identity.".to_owned(),
        ),
        (
            ApiError::Status {
                status: status @ (408 | 429 | 500..=599),
                ..
            },
            _,
        ) => (
            ErrorKind::Network,
            format!("Google answered HTTP {status}. Try again."),
        ),
        (ApiError::Status { status, .. }, _) => (
            ErrorKind::Internal,
            format!(
                "Google refused the plugin's request with HTTP {status}. Report this as a bug in the Google plugin."
            ),
        ),
        (ApiError::Unnamed, _) => (
            ErrorKind::AccessDenied,
            format!("{error}. Check the workforce pool provider's google.subject mapping."),
        ),
        (ApiError::Connect | ApiError::TooLarge | ApiError::Malformed, _) => (
            ErrorKind::Network,
            format!("{error}. Check your network connection or proxy settings."),
        ),
        (ApiError::Tls, _) => (
            ErrorKind::TlsError,
            format!("{error}. If a proxy inspects TLS, give Runbooks its CA bundle."),
        ),
        (ApiError::TimedOut, _) => (ErrorKind::TimedOut, format!("{error}. Try again.")),
    };
    PluginError::new(kind, message)
}

/// A failed zones.list in `project`: a 403's `ErrorInfo` reason names what is
/// missing, and without a known one it lists all three. Any other failure is
/// [`api_error`]'s.
pub(crate) fn zones_error(error: &ApiError, origin: Origin, project: &str) -> PluginError {
    let ApiError::Status {
        status: 403,
        reasons,
        ..
    } = error
    else {
        return api_error(error, origin);
    };
    let project = quoted(project, MAX_QUOTED_CHARS);
    let missing = reasons.iter().find_map(|reason| match reason.as_str() {
        "SERVICE_DISABLED" => Some(format!(
            "The Compute Engine API is disabled in project {project}. Enable compute.googleapis.com there."
        )),
        "ACCESS_TOKEN_SCOPE_INSUFFICIENT" => Some(
            "This sign-in's token lacks a Compute Engine scope: compute.readonly, compute or cloud-platform."
                .to_owned(),
        ),
        "IAM_PERMISSION_DENIED" => Some(format!(
            "The signed-in identity lacks compute.zones.list in project {project}."
        )),
        _ => None,
    });
    let message = missing.unwrap_or_else(|| format!(
        "Google refused to list Compute Engine zones in project {project}. That needs the Compute Engine API enabled there, a compute or cloud-platform scope, and compute.zones.list on the project."
    ));
    PluginError::new(ErrorKind::AccessDenied, message)
}

/// Whether a failed `projects.get` says the identity can't see the project,
/// rather than that the API couldn't answer: a disabled API, a scope-limited
/// token or a 5xx must not stop a runbook whose commands would work.
pub(crate) fn denies_project(error: &ApiError) -> bool {
    const INCONCLUSIVE: [&str; 6] = [
        "RESOURCE_EXHAUSTED",
        "UNAVAILABLE",
        "INTERNAL",
        "DEADLINE_EXCEEDED",
        "ABORTED",
        "UNAUTHENTICATED",
    ];
    let ApiError::Status {
        status,
        rpc_status,
        reasons,
    } = error
    else {
        return false;
    };
    let rpc = rpc_status.as_deref();
    if rpc.is_some_and(|code| INCONCLUSIVE.contains(&code)) {
        return false;
    }
    match status {
        404 => true,
        // A disabled API, a scope-limited token and a refused quota project
        // all arrive as 403, told apart by their ErrorInfo reason.
        403 => {
            matches!(rpc, None | Some("PERMISSION_DENIED"))
                && reasons
                    .iter()
                    .all(|reason| reason == "IAM_PERMISSION_DENIED")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use runbooks_plugin_protocol::credential::ErrorKind;

    use runbooks_plugin_protocol::credential::IdentityKind;

    use super::{
        CredentialType, DocumentError, DocumentKind, Origin, ServiceAccountKey, api_error,
        denies_project, parse_document,
    };
    use serde_json::json;

    use crate::api::{ApiError, OAuthError};

    #[test]
    fn a_document_error_never_quotes_the_document() {
        let pasted = r#"{"type": "-----BEGIN PRIVATE KEY----- hunter2", "private_key": "x"}"#;
        let error = parse_document(pasted.to_owned()).err();
        let message = error.map_or_default(|e| e.to_string());
        assert!(message.contains("an unrecognized value"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");

        let error = parse_document("{\"type\": \"service_account\", hunter2".to_owned()).err();
        assert!(matches!(error, Some(DocumentError::NotJson)), "{error:?}");
    }

    #[test]
    fn a_key_that_isnt_ascii_or_differs_only_in_case_is_refused_and_a_repeated_key_reads_its_last()
    -> Result<(), Box<dyn std::error::Error>> {
        for document in [
            r#"{"type":"impersonated_service_account","service_account_impersonation_url":"u","SERVICE_ACCOUNT_IMPERSONATION_URL":"v"}"#,
            r#"{"type":"impersonated_service_account","source_credentials":{"token_uri":"a","Token_Uri":"b"}}"#,
            r#"{"type":"external_account","list":[{"k":1,"K":2}]}"#,
        ] {
            let error = parse_document(document.to_owned()).err();
            assert!(
                matches!(error, Some(DocumentError::KeysDifferOnlyInCase)),
                "{document}: {error:?}"
            );
        }
        let long_s = char::from_u32(0x17F).ok_or("U+017F")?.to_string();
        let kelvin = char::from_u32(0x212A).ok_or("U+212A")?.to_string();
        let url = "service_account_impersonation_url";
        for document in [
            json!({"type": "impersonated_service_account", url: "u",
                url.replacen('s', &long_s, 1): "v"}),
            json!({"type": "service_account", "client_email": "a@b", "private_key": "k",
                "private_key".replacen('k', &kelvin, 1): "x"}),
        ] {
            let error = parse_document(document.to_string()).err();
            assert!(
                matches!(error, Some(DocumentError::NonAsciiKey)),
                "{document}: {error:?}"
            );
        }
        let repeated = r#"{"type":"authorized_user","type":"service_account","client_email":"a@b","private_key":"k"}"#;
        let key = parse_document(repeated.to_owned()).map(|document| document.kind);
        assert!(matches!(key, Ok(DocumentKind::ServiceAccount(_))));
        Ok(())
    }

    #[test]
    fn a_service_account_key_needs_its_email_and_key() {
        let error = parse_document(r#"{"type":"service_account","private_key":"k"}"#.to_owned());
        assert!(matches!(error, Err(DocumentError::Missing("client_email"))));
        let key = parse_document(
            r#"{"type":"service_account","client_email":"a@p.iam.gserviceaccount.com","private_key":"k","project_id":" p "}"#.to_owned(),
        );
        assert!(matches!(
            key.map(|document| document.kind),
            Ok(DocumentKind::ServiceAccount(ServiceAccountKey { project_id: Some(ref id), .. })) if id.as_str() == "p"
        ));
    }

    fn status(status: u16, rpc: Option<&str>, reasons: &[&str]) -> ApiError {
        ApiError::Status {
            status,
            rpc_status: rpc.map(str::to_owned),
            reasons: reasons.iter().map(|reason| (*reason).to_owned()).collect(),
        }
    }

    #[test]
    fn only_a_missing_or_iam_denied_project_is_denied() {
        assert!(denies_project(&status(404, Some("NOT_FOUND"), &[])));
        assert!(denies_project(&status(403, Some("PERMISSION_DENIED"), &[])));
        assert!(denies_project(&status(
            403,
            Some("PERMISSION_DENIED"),
            &["IAM_PERMISSION_DENIED"]
        )));
        assert!(!denies_project(&status(
            403,
            Some("PERMISSION_DENIED"),
            &["SERVICE_DISABLED"]
        )));
        assert!(!denies_project(&status(403, Some("UNAUTHENTICATED"), &[])));
        assert!(!denies_project(&status(503, Some("UNAVAILABLE"), &[])));
        assert!(!denies_project(&ApiError::Connect));
    }

    #[test]
    fn only_a_busy_or_failing_google_is_worth_trying_again() {
        let kind = |code| api_error(&status(code, None, &[]), Origin::ServiceAccountKey).kind();
        for code in [408, 429, 500, 502, 503, 504, 599] {
            assert_eq!(kind(code), ErrorKind::Network, "{code}");
        }
        for code in [400, 404, 411] {
            assert_eq!(kind(code), ErrorKind::Internal, "{code}");
        }
    }

    #[test]
    fn only_a_user_login_or_bare_token_takes_its_kind_from_its_email() {
        let (service, user) = (IdentityKind::ServiceAccount, IdentityKind::User);
        for (credential, kinds) in [
            (CredentialType::ServiceAccount, [service, service]),
            (CredentialType::ExternalAccount, [service, service]),
            (
                CredentialType::ImpersonatedServiceAccount,
                [service, service],
            ),
            (CredentialType::AuthorizedUser, [service, user]),
            (CredentialType::AccessToken, [service, user]),
            (CredentialType::WorkforceUser, [user, user]),
        ] {
            let found = ["x@p.iam.gserviceaccount.com", "ana@example.com"]
                .map(|principal| credential.identity_kind(principal));
            assert_eq!(found, kinds, "{credential:?}");
        }
    }

    #[test]
    fn a_refused_workforce_login_says_to_sign_in_with_the_login_config() {
        for error in [
            OAuthError::InvalidGrant,
            OAuthError::InvalidToken,
            OAuthError::InvalidClient,
        ] {
            let refusal = api_error(&ApiError::Refused(error), Origin::WorkforcePool);
            assert!(
                refusal.message().contains("--login-config"),
                "{error}: {}",
                refusal.message()
            );
        }
    }
}

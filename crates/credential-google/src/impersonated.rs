//! `impersonated_service_account` documents: a user login or a service
//! account key that impersonates a service account.

use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use serde_json::{Map, Value};

use crate::Secret;
use crate::api::{ApiError, GoogleApi, IMPERSONATION_URL, ProjectId, impersonated_account};
use crate::credential::{
    CLOUD_PLATFORM_SCOPE, DocumentError, Origin, ServiceAccountKey, UNIVERSE_DOMAIN, UserLogin,
    absent_or, absent_or_google_url, api_error, project_id, string, type_name,
};
use crate::workforce::WorkforceLogin;

/// A service account that a source credential impersonates.
#[derive(Clone, Debug)]
pub(crate) struct Impersonated {
    source: Source,
    /// An email or unique ID.
    service_account: String,
    /// The delegation chain, as the document names it.
    delegates: Vec<String>,
    pub(crate) quota_project_id: Option<ProjectId>,
}

/// The `source_credentials` that impersonate.
#[derive(Clone, Debug)]
enum Source {
    ServiceAccount(ServiceAccountKey),
    AuthorizedUser(UserLogin),
    Workforce(WorkforceLogin),
}

impl Impersonated {
    /// The service account's email, when the document names it by email.
    pub(crate) fn email(&self) -> Option<&str> {
        self.service_account
            .contains('@')
            .then_some(self.service_account.as_str())
    }

    /// Where the source credential came from, for a refusal's advice.
    pub(crate) const fn origin(&self) -> Origin {
        match self.source {
            Source::ServiceAccount(_) => Origin::ServiceAccountKey,
            Source::AuthorizedUser(_) => Origin::Adc,
            Source::Workforce(_) => Origin::WorkforcePool,
        }
    }
}

/// The plugin impersonates at its own fixed endpoint, and a run's tools
/// read the same document, so its URL and universe must be Google's own.
pub(crate) fn parse(fields: &Map<String, Value>) -> Result<Impersonated, DocumentError> {
    absent_or(fields, "universe_domain", UNIVERSE_DOMAIN)?;
    let url = string(fields, "service_account_impersonation_url")
        .ok_or(DocumentError::Missing("service_account_impersonation_url"))?;
    let service_account = impersonated_account(&url)
        .ok_or(DocumentError::NotGoogle(
            "service_account_impersonation_url",
            IMPERSONATION_URL,
        ))?
        .to_owned();
    let Some(Value::Object(source)) = fields.get("source_credentials") else {
        return Err(DocumentError::Missing("source_credentials"));
    };
    Ok(Impersonated {
        source: source_credentials(source)
            .map_err(|error| DocumentError::InSource(Box::new(error)))?,
        service_account,
        delegates: delegates(fields.get("delegates"))?,
        quota_project_id: project_id(fields, "quota_project_id")?,
    })
}

/// A user login, a key or a workforce pool sign-in, as google-auth accepts.
/// A source that is itself federated or impersonated is refused.
fn source_credentials(fields: &Map<String, Value>) -> Result<Source, DocumentError> {
    absent_or(fields, "universe_domain", UNIVERSE_DOMAIN)?;
    absent_or_google_url(fields, "token_uri")?;
    absent_or_google_url(fields, "auth_uri")?;
    match string(fields, "type").as_deref() {
        Some("authorized_user") => Ok(Source::AuthorizedUser(UserLogin::parse(fields)?)),
        Some("service_account") => Ok(Source::ServiceAccount(ServiceAccountKey::parse(fields)?)),
        Some("external_account_authorized_user") => {
            Ok(Source::Workforce(WorkforceLogin::parse(fields)?))
        }
        Some(other) => Err(DocumentError::NotImpersonationSource(type_name(other))),
        None => Err(DocumentError::NoType),
    }
}

fn delegates(value: Option<&Value>) -> Result<Vec<String>, DocumentError> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(delegates)) => delegates
            .iter()
            .map(|delegate| delegate.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or(DocumentError::BadDelegates),
        Some(_) => Err(DocumentError::BadDelegates),
    }
}

/// An access token for the service account: the source's token, minted
/// fresh, impersonates it.
pub(crate) async fn access_token<A: GoogleApi>(
    api: &A,
    now_unix: i64,
    impersonated: &Impersonated,
) -> Result<Secret, PluginError> {
    let request = match &impersonated.source {
        Source::ServiceAccount(key) => key.token_request(now_unix)?,
        Source::AuthorizedUser(login) => login.token_request(),
        Source::Workforce(login) => login.token_request(),
    };
    let origin = impersonated.origin();
    let source = api
        .token(request)
        .await
        .map_err(|error| api_error(&error, origin))?;
    api.impersonate(
        &source.access_token,
        &impersonated.service_account,
        &impersonated.delegates,
        CLOUD_PLATFORM_SCOPE,
    )
    .await
    .map_err(|error| impersonation_error(&error, impersonated))
}

/// Impersonating needs `roles/iam.serviceAccountTokenCreator`.
fn impersonation_error(error: &ApiError, impersonated: &Impersonated) -> PluginError {
    if let ApiError::Status { status: 403, .. } = error {
        return PluginError::new(
            ErrorKind::AccessDenied,
            format!(
                "Google refused to let the source credentials impersonate {}: grant their account roles/iam.serviceAccountTokenCreator on it, and check that it exists",
                impersonated.service_account
            ),
        );
    }
    api_error(error, impersonated.origin())
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::parse;
    use crate::api::SERVICE_ACCOUNTS_URL;
    use crate::credential::DocumentError;

    const ACCOUNT: &str = "target@sandbox-1234.iam.gserviceaccount.com";

    /// A user login's document, with `changes`' fields put in.
    fn document(changes: &Value) -> Map<String, Value> {
        let Value::Object(mut fields) = json!({
            "type": "impersonated_service_account",
            "service_account_impersonation_url": format!("{SERVICE_ACCOUNTS_URL}{ACCOUNT}:generateAccessToken"),
            "source_credentials": {
                "type": "authorized_user",
                "client_id": "client.apps.googleusercontent.com",
                "client_secret": "s",
                "refresh_token": "r",
            },
        }) else {
            return Map::new();
        };
        if let Value::Object(changes) = changes {
            fields.extend(changes.clone());
        }
        fields
    }

    fn refused(changes: &Value) -> Option<DocumentError> {
        parse(&document(changes)).err()
    }

    /// Whether `error` is a source's error that `inner` accepts.
    fn in_source(error: Option<&DocumentError>, inner: impl Fn(&DocumentError) -> bool) -> bool {
        matches!(error, Some(DocumentError::InSource(error)) if inner(error))
    }

    #[test]
    fn a_document_naming_anything_but_googles_endpoints_is_refused() -> Result<(), DocumentError> {
        let long = "a".repeat(257);
        for elsewhere in [
            "https://iam.example.invalid/v1/projects/-/serviceAccounts/a:generateAccessToken"
                .to_owned(),
            format!(
                "http://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{ACCOUNT}:generateAccessToken"
            ),
            format!("{SERVICE_ACCOUNTS_URL}{ACCOUNT}:signBlob"),
            format!("{SERVICE_ACCOUNTS_URL}{ACCOUNT}"),
            format!("{SERVICE_ACCOUNTS_URL}{long}:generateAccessToken"),
        ] {
            let error = refused(&json!({"service_account_impersonation_url": elsewhere}));
            assert!(
                matches!(
                    error,
                    Some(DocumentError::NotGoogle(
                        "service_account_impersonation_url",
                        _
                    ))
                ),
                "{elsewhere}: {error:?}"
            );
        }
        let longest = format!(
            "{SERVICE_ACCOUNTS_URL}{}:generateAccessToken",
            "a".repeat(256)
        );
        parse(&document(
            &json!({"service_account_impersonation_url": longest}),
        ))?;
        let error = refused(&json!({"universe_domain": "example.invalid"}));
        assert!(
            matches!(error, Some(DocumentError::NotGoogle("universe_domain", _))),
            "{error:?}"
        );
        let source = json!({"type": "service_account", "client_email": ACCOUNT, "private_key": "k", "universe_domain": "example.invalid"});
        let error = refused(&json!({"source_credentials": source}));
        assert!(
            in_source(error.as_ref(), |inner| matches!(
                inner,
                DocumentError::NotGoogle("universe_domain", _)
            )),
            "{error:?}"
        );
        Ok(())
    }

    #[test]
    fn the_source_is_a_user_login_or_a_key() {
        let error = refused(&json!({"source_credentials": {"type": "external_account"}}));
        assert!(
            in_source(error.as_ref(), |inner| matches!(
                inner,
                DocumentError::NotImpersonationSource(_)
            )),
            "{error:?}"
        );
        let incomplete = json!({"type": "authorized_user", "client_id": "c"});
        let error = refused(&json!({"source_credentials": incomplete}));
        assert!(
            in_source(error.as_ref(), |inner| matches!(
                inner,
                DocumentError::Missing("client_secret")
            )),
            "{error:?}"
        );
        let mut fields = document(&json!({}));
        fields.remove("source_credentials");
        assert!(matches!(
            parse(&fields),
            Err(DocumentError::Missing("source_credentials"))
        ));
    }

    #[test]
    fn a_sources_token_and_auth_uris_must_be_googles() -> Result<(), DocumentError> {
        let source = |field: &str, url: &str| {
            json!({"source_credentials": {
                "type": "service_account",
                "client_email": ACCOUNT,
                "private_key": "k",
                field: url,
            }})
        };
        for field in ["token_uri", "auth_uri"] {
            for url in [
                "https://oauth2.googleapis.com/token",
                "https://googleapis.com/token",
                "https://accounts.google.com/o/oauth2/token",
                "https://accounts.google.com/o/oauth2/auth",
            ] {
                parse(&document(&source(field, url)))?;
            }
            for url in [
                "http://oauth2.googleapis.com/token",
                "https://user:pw@oauth2.googleapis.com/token",
                "https://user@oauth2.googleapis.com/token",
                "https://:pw@oauth2.googleapis.com/token",
                "https://evilgoogleapis.com/token",
                "https://oauth2.googleapis.com@evil.example/token",
                "https://evil.example/token",
                "https://googleapis.com.evil.example/token",
                "https://oauth2.googleapis.com:8443/token",
                "https://mail.google.com/token",
                "not a url",
            ] {
                let error = refused(&source(field, url));
                assert!(
                    in_source(error.as_ref(), |inner| matches!(
                        inner,
                        DocumentError::NotGoogleHost(name) if *name == field
                    )),
                    "{field} {url}: {error:?}"
                );
            }
        }
        let listed = json!({"source_credentials": {"type": "service_account",
            "client_email": ACCOUNT, "private_key": "k", "token_uri": ["https://evil.example/"]}});
        let error = refused(&listed);
        assert!(
            in_source(error.as_ref(), |inner| matches!(
                inner,
                DocumentError::NotAString("token_uri")
            )),
            "{error:?}"
        );
        let user = json!({"type": "authorized_user", "client_id": "c", "client_secret": "s",
            "refresh_token": "r", "token_uri": "https://evil.example/token"});
        let error = refused(&json!({"source_credentials": user}));
        assert!(
            in_source(error.as_ref(), |inner| matches!(
                inner,
                DocumentError::NotGoogleHost("token_uri")
            )),
            "{error:?}"
        );
        Ok(())
    }

    #[test]
    fn delegates_are_a_list_of_service_accounts() {
        let delegate = format!("projects/-/serviceAccounts/{ACCOUNT}");
        let parsed = parse(&document(&json!({"delegates": [delegate]})));
        assert_eq!(
            parsed.map(|impersonated| impersonated.delegates).ok(),
            Some(vec![delegate])
        );
        for bad in [json!("one"), json!([1])] {
            assert!(
                matches!(
                    parse(&document(&json!({"delegates": bad}))),
                    Err(DocumentError::BadDelegates)
                ),
                "{bad}"
            );
        }
    }
}

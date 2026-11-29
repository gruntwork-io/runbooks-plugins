//! `external_account` documents: an external identity's token, exchanged at
//! STS for a federated token that impersonates a service account.

use std::path::PathBuf;

use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::PluginError;
use serde_json::{Map, Value};

use crate::Secret;
use crate::api::{ApiError, GoogleApi, SERVICE_ACCOUNTS_URL, STS_URL, TokenExchange};
use crate::credential::{CLOUD_PLATFORM_SCOPE, DocumentError, Origin, api_error, required, string};
use crate::files::{self, ReadError};

/// The largest subject token file read. An OIDC token is a few kilobytes.
const MAX_SUBJECT_TOKEN_BYTES: usize = 64 * 1024;
const TOKEN_INFO_URL: &str = "https://sts.googleapis.com/v1/introspect";
const UNIVERSE_DOMAIN: &str = "googleapis.com";
const GENERATE_ACCESS_TOKEN: &str = ":generateAccessToken";
const IMPERSONATION_URL: &str = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/ACCOUNT:generateAccessToken";
/// The keys that mark AIP-4117's other sources, in the order it tells them
/// apart: an AWS source can hold `url` too.
const OTHER_SOURCES: [&str; 3] = ["environment_id", "executable", "url"];

/// A workload identity pool's credential, signed in as the service account
/// it impersonates.
#[derive(Clone, Debug)]
pub(crate) struct ExternalAccount {
    audience: String,
    subject_token_type: String,
    subject: SubjectFile,
    /// An email or unique ID.
    service_account: String,
}

#[derive(Clone, Debug)]
struct SubjectFile {
    path: PathBuf,
    format: Format,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Format {
    Text,
    Json { field: String },
}

#[derive(Debug, thiserror::Error)]
enum SubjectError {
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("holds no token")]
    Empty,
    #[error("is not a JSON object with a string {0:?}")]
    NoField(String),
}

impl ExternalAccount {
    /// The service account's email, when the document names it by email.
    pub(crate) fn email(&self) -> Option<&str> {
        self.service_account
            .contains('@')
            .then_some(self.service_account.as_str())
    }
}

/// Every URL the document names must be Google's own, since a run's tools
/// send the subject token to them.
pub(crate) fn parse(fields: &Map<String, Value>) -> Result<ExternalAccount, DocumentError> {
    exactly(fields, "token_url", STS_URL)?;
    absent_or(fields, "token_info_url", TOKEN_INFO_URL)?;
    absent_or(fields, "universe_domain", UNIVERSE_DOMAIN)?;
    Ok(ExternalAccount {
        audience: required(fields, "audience")?,
        subject_token_type: required(fields, "subject_token_type")?,
        subject: subject_file(fields.get("credential_source"))?,
        service_account: service_account(fields)?,
    })
}

fn exactly(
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

fn absent_or(
    fields: &Map<String, Value>,
    name: &'static str,
    expected: &'static str,
) -> Result<(), DocumentError> {
    match string(fields, name) {
        None => Ok(()),
        Some(_) => exactly(fields, name, expected),
    }
}

/// The account `service_account_impersonation_url` names, which the plugin
/// impersonates at its own fixed endpoint.
fn service_account(fields: &Map<String, Value>) -> Result<String, DocumentError> {
    let url = string(fields, "service_account_impersonation_url")
        .ok_or(DocumentError::NoImpersonation)?;
    url.strip_prefix(SERVICE_ACCOUNTS_URL)
        .and_then(|rest| rest.strip_suffix(GENERATE_ACCESS_TOKEN))
        .filter(|account| {
            !account.is_empty()
                && account
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"@._-".contains(&byte))
        })
        .map(str::to_owned)
        .ok_or(DocumentError::NotGoogle(
            "service_account_impersonation_url",
            IMPERSONATION_URL,
        ))
}

fn subject_file(source: Option<&Value>) -> Result<SubjectFile, DocumentError> {
    let Some(Value::Object(source)) = source else {
        return Err(DocumentError::Missing("credential_source"));
    };
    if let Some(key) = OTHER_SOURCES
        .into_iter()
        .find(|key| source.contains_key(*key))
    {
        return Err(DocumentError::OtherSource(key));
    }
    if source.keys().any(|key| key != "file" && key != "format") {
        return Err(DocumentError::UnsupportedSource);
    }
    let path = PathBuf::from(
        string(source, "file").ok_or(DocumentError::Missing("credential_source.file"))?,
    );
    if !path.is_absolute() {
        return Err(DocumentError::RelativeFile);
    }
    Ok(SubjectFile {
        path,
        format: format(source.get("format"))?,
    })
}

fn format(format: Option<&Value>) -> Result<Format, DocumentError> {
    let Some(format) = format else {
        return Ok(Format::Text);
    };
    let Value::Object(format) = format else {
        return Err(DocumentError::UnsupportedFormat);
    };
    match string(format, "type").as_deref() {
        None | Some("text") => Ok(Format::Text),
        Some("json") => Ok(Format::Json {
            field: string(format, "subject_token_field_name").ok_or(DocumentError::Missing(
                "credential_source.format.subject_token_field_name",
            ))?,
        }),
        Some(_) => Err(DocumentError::UnsupportedFormat),
    }
}

/// The token in a subject token file's `text`.
fn subject_token(text: &str, format: &Format) -> Result<String, SubjectError> {
    let token = match format {
        Format::Text => text.trim().to_owned(),
        Format::Json { field } => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|value| value.get(field.as_str())?.as_str().map(str::to_owned))
            .ok_or_else(|| SubjectError::NoField(field.clone()))?
            .trim()
            .to_owned(),
    };
    if token.is_empty() {
        return Err(SubjectError::Empty);
    }
    Ok(token)
}

/// An access token for the service account: the file's subject token is
/// read again each time, exchanged at STS, and the federated token
/// impersonates the account.
pub(crate) async fn access_token<A: GoogleApi>(
    api: &A,
    account: &ExternalAccount,
) -> Result<Secret, PluginError> {
    let file = format!("credential_source.file {}", account.subject.path.display());
    let text = files::read_text(&account.subject.path, MAX_SUBJECT_TOKEN_BYTES)
        .await
        .map_err(SubjectError::from)
        .and_then(|text| subject_token(&text, &account.subject.format))
        .map_err(|why| PluginError::new(ErrorKind::InvalidParams, format!("{file} {why}")))?;
    let exchange = TokenExchange {
        audience: account.audience.clone(),
        subject_token_type: account.subject_token_type.clone(),
        subject_token: Secret::new(text),
        scope: CLOUD_PLATFORM_SCOPE,
    };
    let federated = api
        .exchange(&exchange)
        .await
        .map_err(|error| api_error(&error, Origin::ExternalAccount).context(&file))?;
    api.impersonate(&federated, &account.service_account, CLOUD_PLATFORM_SCOPE)
        .await
        .map_err(|error| impersonation_error(&error, &account.service_account))
}

fn impersonation_error(error: &ApiError, service_account: &str) -> PluginError {
    if let ApiError::Status { status: 403, .. } = error {
        return PluginError::new(
            ErrorKind::AccessDenied,
            format!(
                "Google refused to let the workload identity pool's principal impersonate {service_account}: grant it roles/iam.workloadIdentityUser on that service account, and check that the account exists"
            ),
        );
    }
    api_error(error, Origin::ExternalAccount)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use serde_json::{Map, Value, json};

    use super::{ExternalAccount, Format, SubjectError, parse, subject_token};
    use crate::api::SERVICE_ACCOUNTS_URL;
    use crate::credential::DocumentError;

    const ACCOUNT: &str = "ci@sandbox-1234.iam.gserviceaccount.com";

    /// An absolute path on every platform.
    fn token_file() -> String {
        std::env::temp_dir().join("token").display().to_string()
    }

    /// A document `gcloud iam workload-identity-pools create-cred-config`
    /// writes, with `name` set to `value`, or removed if it is null.
    fn parsed(
        name: &str,
        value: Value,
    ) -> Result<Result<ExternalAccount, DocumentError>, Box<dyn Error>> {
        let mut fields: Map<String, Value> = serde_json::from_value(json!({
            "universe_domain": "googleapis.com",
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ci/providers/github",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "credential_source": {"file": token_file(), "format": {"type": "text"}},
            "service_account_impersonation_url": format!("{SERVICE_ACCOUNTS_URL}{ACCOUNT}:generateAccessToken"),
        }))?;
        if value.is_null() {
            fields.remove(name);
        } else {
            fields.insert(name.to_owned(), value);
        }
        Ok(parse(&fields))
    }

    /// Each document with field `name` set to `value`, or removed if it is
    /// null, is refused with `expected`.
    fn assert_refused(cases: &[(&str, Value, &str)]) -> Result<(), Box<dyn Error>> {
        for (name, value, expected) in cases {
            let refused = parsed(name, value.clone())?
                .err()
                .map(|error| error.to_string());
            assert_eq!(refused.as_deref(), Some(*expected), "{name}: {value}");
        }
        Ok(())
    }

    #[test]
    fn a_document_naming_anything_but_googles_endpoints_is_refused() -> Result<(), Box<dyn Error>> {
        let impersonation = "has a service_account_impersonation_url other than https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/ACCOUNT:generateAccessToken";
        assert_refused(&[
            ("token_url", Value::Null, "is missing token_url"),
            (
                "token_url",
                json!("https://sts.example.invalid/v1/token"),
                "has a token_url other than https://sts.googleapis.com/v1/token",
            ),
            (
                "token_url",
                json!("https://sts.googleapis.com.example.invalid/v1/token"),
                "has a token_url other than https://sts.googleapis.com/v1/token",
            ),
            (
                "token_url",
                json!("http://sts.googleapis.com/v1/token"),
                "has a token_url other than https://sts.googleapis.com/v1/token",
            ),
            (
                "token_info_url",
                json!("https://sts.example.invalid/v1/introspect"),
                "has a token_info_url other than https://sts.googleapis.com/v1/introspect",
            ),
            (
                "token_info_url",
                json!("https://sts.googleapis.com.example.invalid/v1/introspect"),
                "has a token_info_url other than https://sts.googleapis.com/v1/introspect",
            ),
            (
                "token_info_url",
                json!("http://sts.googleapis.com/v1/introspect"),
                "has a token_info_url other than https://sts.googleapis.com/v1/introspect",
            ),
            (
                "universe_domain",
                json!("example.invalid"),
                "has a universe_domain other than googleapis.com",
            ),
            (
                "universe_domain",
                json!("googleapis.com.example.invalid"),
                "has a universe_domain other than googleapis.com",
            ),
            (
                "service_account_impersonation_url",
                Value::Null,
                "has no service_account_impersonation_url: this plugin signs in as a service account the workload identity pool impersonates",
            ),
            (
                "service_account_impersonation_url",
                json!(format!(
                    "https://iam.example.invalid/v1/projects/-/serviceAccounts/{ACCOUNT}:generateAccessToken"
                )),
                impersonation,
            ),
            (
                "service_account_impersonation_url",
                json!(format!(
                    "https://iamcredentials.googleapis.com.example.invalid/v1/projects/-/serviceAccounts/{ACCOUNT}:generateAccessToken"
                )),
                impersonation,
            ),
            (
                "service_account_impersonation_url",
                json!(format!(
                    "{SERVICE_ACCOUNTS_URL}../../outside:generateAccessToken"
                )),
                impersonation,
            ),
            (
                "service_account_impersonation_url",
                json!(format!("{SERVICE_ACCOUNTS_URL}:generateAccessToken")),
                impersonation,
            ),
        ])
    }

    #[test]
    fn a_credential_source_other_than_a_file_is_refused_by_its_key() -> Result<(), Box<dyn Error>> {
        let [url, aws, executable] = ["url", "environment_id", "executable"].map(|key| {
            format!(
                "has credential_source.{key}, which this plugin can't use: it reads a subject token from credential_source.file"
            )
        });
        assert_refused(&[
            (
                "credential_source",
                Value::Null,
                "is missing credential_source",
            ),
            (
                "credential_source",
                json!({"url": "https://token.example.invalid/", "headers": {}}),
                &url,
            ),
            (
                "credential_source",
                json!({"file": token_file(), "url": "https://token.example.invalid/"}),
                &url,
            ),
            (
                "credential_source",
                json!({"environment_id": "aws1", "region_url": "http://169.254.169.254/", "url": "http://169.254.169.254/"}),
                &aws,
            ),
            (
                "credential_source",
                json!({"executable": {"command": token_file()}}),
                &executable,
            ),
            (
                "credential_source",
                json!({"file": token_file(), "certificate": {}}),
                "has a credential_source this plugin can't read: expected only file and format",
            ),
            (
                "credential_source",
                json!({"file": "token"}),
                "has a credential_source.file that is not an absolute path",
            ),
            (
                "credential_source",
                json!({"file": token_file(), "format": {"type": "xml"}}),
                "has a credential_source.format type other than text or json",
            ),
            (
                "credential_source",
                json!({"file": token_file(), "format": {"type": "json"}}),
                "is missing credential_source.format.subject_token_field_name",
            ),
        ])
    }

    #[test]
    fn a_document_names_its_service_account_and_token_format() -> Result<(), Box<dyn Error>> {
        let account = parsed("token_info_url", Value::Null)??;
        assert_eq!(account.email(), Some(ACCOUNT));
        assert_eq!(account.subject.format, Format::Text);

        let source = json!({"file": token_file(), "format": {"type": "json", "subject_token_field_name": "value"}});
        let account = parsed("credential_source", source)??;
        assert_eq!(
            account.subject.format,
            Format::Json {
                field: "value".to_owned()
            }
        );

        let unique_id = json!(format!(
            "{SERVICE_ACCOUNTS_URL}123456789:generateAccessToken"
        ));
        let account = parsed("service_account_impersonation_url", unique_id)??;
        assert_eq!(account.email(), None);
        Ok(())
    }

    #[test]
    fn the_token_is_the_trimmed_text_or_the_named_json_string() {
        let json = Format::Json {
            field: "value".to_owned(),
        };
        assert_eq!(
            subject_token(" eyJ.token\n", &Format::Text).ok(),
            Some("eyJ.token".to_owned())
        );
        assert_eq!(
            subject_token(r#"{"value": " eyJ.token "}"#, &json).ok(),
            Some("eyJ.token".to_owned())
        );
        for text in ["", "\n"] {
            assert!(matches!(
                subject_token(text, &Format::Text),
                Err(SubjectError::Empty)
            ));
        }
        assert!(matches!(
            subject_token(r#"{"value": ""}"#, &json),
            Err(SubjectError::Empty)
        ));
        for text in [
            "{not json",
            r#"{"other": "eyJ"}"#,
            r#"{"value": 1}"#,
            r#"["eyJ"]"#,
        ] {
            assert!(
                matches!(subject_token(text, &json), Err(SubjectError::NoField(_))),
                "{text}"
            );
        }
    }
}

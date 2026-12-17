//! `external_account_authorized_user` documents: a workforce pool user's
//! refresh token, refreshed at STS.

use serde_json::{Map, Value};

use crate::Secret;
use crate::api::{INTROSPECT_PATH, ProjectId, StsHost, TokenRequest};
use crate::credential::{
    DocumentError, UNIVERSE_DOMAIN, absent_or, optional, project_id, required,
};

const TOKEN_URLS: &str = "https://sts.googleapis.com/v1/oauthtoken or https://sts.REGION.rep.googleapis.com/v1/oauthtoken";
/// What gcloud runs to write this document.
pub(crate) const POOL_LOGIN: &str =
    "gcloud auth application-default login --login-config=LOGIN_CONFIG_FILE";

/// A workforce pool user's sign-in.
#[derive(Clone, Debug)]
pub(crate) struct WorkforceLogin {
    pub(crate) sts: StsHost,
    pub(crate) client_id: String,
    pub(crate) client_secret: Secret,
    refresh_token: Secret,
    pub(crate) quota_project_id: Option<ProjectId>,
}

impl WorkforceLogin {
    /// Every URL the document names must be Google's own, since a run's tools
    /// send the refresh token to them. Its STS URLs share `token_url`'s host.
    pub(crate) fn parse(fields: &Map<String, Value>) -> Result<Self, DocumentError> {
        let sts = StsHost::of_token_url(&required(fields, "token_url")?)
            .ok_or(DocumentError::NotGoogle("token_url", TOKEN_URLS))?;
        if optional(fields, "token_info_url")?.is_some_and(|url| url != sts.url(INTROSPECT_PATH)) {
            return Err(DocumentError::NotGoogle(
                "token_info_url",
                "/v1/introspect on token_url's host",
            ));
        }
        absent_or(fields, "universe_domain", UNIVERSE_DOMAIN)?;
        if optional(fields, "revoke_url")?.is_some_and(|url| !url.starts_with(&sts.url("/"))) {
            return Err(DocumentError::NotUnder("revoke_url", "token_url's host"));
        }
        Ok(Self {
            sts,
            client_id: required(fields, "client_id")?,
            client_secret: Secret::new(required(fields, "client_secret")?),
            refresh_token: Secret::new(required(fields, "refresh_token")?),
            quota_project_id: project_id(fields, "quota_project_id")?,
        })
    }

    pub(crate) fn token_request(&self) -> TokenRequest {
        TokenRequest::WorkforceRefresh {
            sts: self.sts.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            refresh_token: self.refresh_token.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::WorkforceLogin;
    use crate::credential::DocumentError;

    /// What gcloud writes, with `changes`' fields put in.
    fn parsed(changes: &Value) -> Result<WorkforceLogin, DocumentError> {
        let Value::Object(mut fields) = json!({
            "client_id": "c",
            "client_secret": "s",
            "refresh_token": "r",
            "token_info_url": "https://sts.googleapis.com/v1/introspect",
            "token_url": "https://sts.googleapis.com/v1/oauthtoken",
            "type": "external_account_authorized_user",
            "universe_domain": "googleapis.com",
        }) else {
            return Err(DocumentError::NotObject);
        };
        if let Value::Object(changes) = changes {
            fields.extend(changes.clone());
        }
        WorkforceLogin::parse(&fields)
    }

    #[test]
    fn every_url_must_be_googles_own() -> Result<(), DocumentError> {
        let elsewhere = "https://sts.example.invalid/v1/oauthtoken";
        for field in ["token_url", "token_info_url", "universe_domain"] {
            let error = parsed(&json!({ field: elsewhere })).err();
            assert!(
                matches!(error, Some(DocumentError::NotGoogle(name, _)) if name == field),
                "{field}: {error:?}"
            );
        }
        for revoke in [
            "https://sts.googleapis.com.example.invalid/v1/revoke",
            "http://sts.googleapis.com/v1/revoke",
            "https://sts.googleapis.com:8443/v1/revoke",
            "https://sts.googleapis.com@evil.example/v1/revoke",
            r"https://sts.googleapis.com\@evil.example/v1/revoke",
            "https://evil.example/https://sts.googleapis.com/v1/revoke",
        ] {
            let error = parsed(&json!({ "revoke_url": revoke })).err();
            assert!(
                matches!(error, Some(DocumentError::NotUnder("revoke_url", _))),
                "{revoke}: {error:?}"
            );
        }
        parsed(&json!({ "revoke_url": "https://sts.googleapis.com/v1/revoke" }))?;
        Ok(())
    }

    #[test]
    fn a_regional_login_keeps_every_sts_url_on_its_host() -> Result<(), DocumentError> {
        let regional = |path: &str| format!("https://sts.us-east1.rep.googleapis.com{path}");
        let (token_url, introspect) = (regional("/v1/oauthtoken"), regional("/v1/introspect"));
        let login = parsed(&json!({
            "token_url": token_url,
            "token_info_url": introspect,
            "revoke_url": regional("/v1/revoke"),
        }))?;
        assert_eq!(login.sts.host(), "sts.us-east1.rep.googleapis.com");
        for (field, changes) in [
            (
                "token_info_url",
                json!({
                    "token_url": token_url,
                    "token_info_url": "https://sts.googleapis.com/v1/introspect",
                }),
            ),
            (
                "revoke_url",
                json!({
                    "token_url": token_url,
                    "token_info_url": introspect,
                    "revoke_url": "https://sts.googleapis.com/v1/revoke",
                }),
            ),
        ] {
            let error = parsed(&changes).err();
            assert!(
                matches!(
                    error,
                    Some(DocumentError::NotGoogle(name, _) | DocumentError::NotUnder(name, _))
                        if name == field
                ),
                "{field}: {error:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_checked_field_is_absent_null_or_a_string_with_text() -> Result<(), DocumentError> {
        for (field, value) in [
            ("universe_domain", json!(["evil.example"])),
            ("universe_domain", json!(5)),
            ("universe_domain", json!("   ")),
            ("token_info_url", json!(["https://evil.example/"])),
            ("revoke_url", json!({"url": "https://evil.example/"})),
            ("revoke_url", json!(5)),
        ] {
            let error = parsed(&json!({ field: value })).err();
            assert!(
                matches!(error, Some(DocumentError::NotAString(name)) if name == field),
                "{field} {value}: {error:?}"
            );
        }
        parsed(&json!({ "universe_domain": null, "revoke_url": null }))?;
        Ok(())
    }

    #[test]
    fn a_login_needs_its_client_and_refresh_token() {
        for field in ["client_id", "client_secret", "refresh_token", "token_url"] {
            let mut changes = Map::new();
            changes.insert(field.to_owned(), Value::Null);
            let error = parsed(&Value::Object(changes)).err();
            assert!(
                matches!(error, Some(DocumentError::Missing(name)) if name == field),
                "{field}: {error:?}"
            );
        }
    }
}

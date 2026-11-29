//! A credential as the files or a source give it, before AWS is called.

use std::path::{Path, PathBuf};
use std::time::Duration;

use time::OffsetDateTime;

use crate::aws::{AssumeRoleWithWebIdentity, AwsCredentials};
use crate::secret::Secret;

/// A role session's name when its source names none.
pub(crate) fn default_session_name(now: OffsetDateTime) -> String {
    format!("runbooks-{}", now.unix_timestamp())
}

#[derive(Clone, Debug)]
pub(crate) enum Credential {
    Keys(AwsCredentials),
    WebIdentity(WebIdentity),
}

/// A role assumed with the OIDC token in a file, which each sign-in reads.
#[derive(Clone, Debug)]
pub(crate) struct WebIdentity {
    setting: String,
    token_file: PathBuf,
    role_arn: String,
    session_name: String,
    duration: Option<Duration>,
}

impl WebIdentity {
    /// `setting` names where `token_file` came from, for its errors.
    pub(crate) fn new(
        setting: String,
        token_file: &str,
        role_arn: String,
        session_name: String,
        duration: Option<Duration>,
    ) -> Self {
        Self {
            setting,
            token_file: PathBuf::from(token_file),
            role_arn,
            session_name,
            duration,
        }
    }

    pub(crate) fn setting(&self) -> &str {
        &self.setting
    }

    pub(crate) fn token_file(&self) -> &Path {
        &self.token_file
    }

    /// The STS request, with the token the file holds.
    pub(crate) fn request(&self, token: Secret) -> AssumeRoleWithWebIdentity {
        AssumeRoleWithWebIdentity {
            role_arn: self.role_arn.clone(),
            session_name: self.session_name.clone(),
            duration: self.duration,
            token,
        }
    }
}

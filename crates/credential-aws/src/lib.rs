//! The Runbooks credential plugin for AWS, behind the `AwsAuth` block.
//!
//! - **Settings**: `defaultRegion`, the run's region when the credential
//!   and the sign-in's Default Region field name none (us-east-1 when
//!   unset). Any other setting is refused.
//! - **Network**: calls to AWS services trust `caBundleFile`'s certificates
//!   beside the platform's roots. Calls go through `proxy`, except a role
//!   profile's calls for its source keys to the instance metadata service
//!   or the container endpoint, which go direct. Without a `proxy`, calls
//!   go direct: the environment's proxy variables are the app's to pass.
//! - **Detection** reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//!   `AWS_SESSION_TOKEN` and `AWS_CREDENTIAL_EXPIRATION`, else
//!   `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE` and
//!   `AWS_ROLE_SESSION_NAME`, and `AWS_REGION`, from the environment, under
//!   a prefix when the source has one, or from an earlier block's outputs.
//!   In the environment, `AWS_DEFAULT_REGION` stands in for an unset
//!   `AWS_REGION`.
//! - **Names kept out**: `configure` also names `AWS_PROFILE`,
//!   `AWS_DEFAULT_PROFILE` and `AWS_SECURITY_TOKEN`, which `env` never
//!   returns. Beside the run's keys, a profile name makes AWS tools fail when
//!   the profile is missing and can change the region, and the JavaScript
//!   SDK takes the credentials of `AWS_PROFILE`'s profile.
//!   `AWS_SECURITY_TOKEN` overrides `AWS_SESSION_TOKEN` in boto3 and the CLI.
//! - **Sign-in methods**: `credentials`, an access key with its secret and an
//!   optional session token; `sso`, IAM Identity Center's device
//!   authorization, approved in the browser, then an account and a role;
//!   `profile`, a profile from the shared AWS files with static keys or a
//!   role to assume, found where `AWS_CONFIG_FILE`,
//!   `AWS_SHARED_CREDENTIALS_FILE` and `HOME` in the plugin's environment say,
//!   or on Windows without `HOME`, `USERPROFILE`, else `HOMEDRIVE` and
//!   `HOMEPATH`.
//!   `configure` lists the profiles with keys or a role, sorted, as the
//!   field's choices. When it lists some, signing in with another is
//!   refused; when it lists none, a sign-in takes any profile the files have.
//! - The credential a sign-in or detection gives is checked with STS
//!   `GetCallerIdentity` before it is used, in the home region of the
//!   partition of the SSO region for an IAM Identity Center role, else of
//!   the run's region. Then Account `GetRegionOptStatus` says whether the
//!   account has enabled the run's region: if not, the identity warns. A
//!   check that fails warns of nothing. Fresh keys `env` gets for an IAM
//!   Identity Center role are not checked: they are for the account and
//!   role already checked. Fresh keys a profile gives for another account
//!   or role are refused: `env` gives the old keys until they expire, then
//!   fails with `expired`, or with `pinMismatch` if the fresh keys don't
//!   match a pin.
//! - **Pins** are keyed by level: `account` (`ssoAccountId`) and `role`
//!   (`ssoRoleName`). A credential that does not match fails a sign-in
//!   with `pinMismatch`, and detection passes over it for the next source.
//! - **A run gets** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//!   `AWS_SESSION_TOKEN` and `AWS_REGION`, as env and as outputs, and
//!   `AWS_CREDENTIAL_EXPIRATION` when the keys expire. It also gets
//!   `AWS_DEFAULT_REGION`, equal to `AWS_REGION`, as env and as an output.
//!   Keys without a session token give `AWS_SESSION_TOKEN` only as an empty
//!   output.
//!   `AWS_ACCOUNT_ID`, the checked caller's account, comes as env and as an
//!   output. As outputs only: `AWS_ACCOUNT_NAME`, the IAM Identity Center
//!   account name, else the IAM alias, else empty; `AWS_PRINCIPAL_ARN`;
//!   `AWS_ROLE_NAME`, empty for an IAM user or root; and `AWS_AUTH_TYPE`,
//!   `credentials`, `sso`, `profile` or `web_identity`: a sign-in's method,
//!   else `credentials` for detected keys and `web_identity` for a detected
//!   web identity. A session detected again from the block's own saved
//!   values, as a resumed one is, answers `credentials` as `AWS_AUTH_TYPE`
//!   and the IAM alias, else empty, as `AWS_ACCOUNT_NAME`.
//! - **Choices**: `region`, the regions the account of the run's keys has
//!   enabled, by name, from Account `ListRegions` in the home region of the
//!   run region's partition. It takes no parent. Before a sign-in, or before
//!   an IAM Identity Center role is chosen, `notSignedIn`. When AWS denies
//!   `account:ListRegions`, `accessDenied`.
//!
//! [`AwsPlugin`] answers the protocol; [`Aws`] is everything it asks AWS.

mod aws;
mod credential;
mod detect;
mod error;
#[cfg(all(test, unix))]
mod fifo;
mod identity;
mod methods;
mod plugin;
mod profile;
mod region;
mod secret;
mod settings;
mod sso;
#[cfg(test)]
#[path = "../tests/support/tls.rs"]
mod test_tls;

pub use aws::{
    AssumeRole, AssumeRoleWithWebIdentity, Aws, AwsCredentials, AwsError, AwsErrorKind,
    CallerIdentity, CredentialSource, DeviceAuthorization, Network, NetworkError, Os, SdkAws,
    Service, SsoAccount, SsoToken, TokenPoll, os_named,
};
pub use detect::Environment;
pub use identity::{AccountId, InvalidAccountId};
pub use plugin::{AwsPlugin, Clock, Connect, SystemClock};
pub use region::{InvalidRegion, Region};
pub use secret::Secret;

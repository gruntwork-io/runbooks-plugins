//! `runbooks-credential-google`: the Runbooks credential plugin for Google
//! Cloud. It ports the app's `GoogleAuth` block: a service account key or any
//! Google credentials document, detection from the environment and an earlier
//! block's outputs, the project picker, the block's default region and zone,
//! and the variables a run gets.
//!
//! `choices` lists `region` and `zone` from the selected project's Compute
//! Engine zones that are up and not deprecated, `notSignedIn` until a project
//! is selected. `zone` takes a region as `parent`; `region` takes none. A 403
//! says whether the Compute Engine API is disabled, the token lacks a compute
//! scope, or the identity lacks `compute.zones.list`; when Google names none of
//! these, it lists all three.
//!
//! [`GooglePlugin`] implements the transport's
//! [`CredentialPlugin`](runbooks_plugin_transport::CredentialPlugin). Its
//! network is a [`GoogleApi`], so tests run it against a fake Google.

mod api;
mod credential;
mod crypto;
mod external_account;
mod files;
mod gcloud;
mod impersonated;
mod oauth;
mod plugin;
mod secret;
mod session;
mod settings;
mod sources;
mod workforce;

pub use api::{
    ApiError, FetchError, GoogleApi, HttpApi, MAX_RESPONSE_BYTES, MAX_SUBJECT_TOKEN_BYTES, Network,
    NetworkError, OAuthError, Project, ProjectId, ProjectPage, StsHost, SubjectRequest,
    SubjectRequestError, TIMEOUT, TOKEN_URL, Token, TokenExchange, TokenInfo, TokenRequest, Zone,
    ZonePage,
};
pub use plugin::{Connect, GooglePlugin, Host, MAX_PAGES, MAX_PROJECTS, MAX_ZONE_PAGES};
pub use secret::Secret;

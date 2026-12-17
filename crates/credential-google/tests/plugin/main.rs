//! Drives the plugin as the app would, over in-memory pipes against a fake
//! Google, and checks every line it writes against the protocol schema.

mod choices;
mod detect;
mod external_account;
mod gcloud;
mod impersonated;
mod oauth;
mod resume;
mod secrets;
mod settings;
mod sign_in;
mod support;
mod targets;
mod tls;
mod workforce;

//! The plugin as the app sees it: requests over in-memory pipes, every line
//! it writes checked against the protocol schema. `protocol` runs it on a
//! fake [`Az`](runbooks_credential_azure::az::Az); `real_az` runs it on the
//! real adapter, with a script standing in for `az`.

mod fake_az;
#[path = "../common/hanging_az.rs"]
mod hanging_az;
mod listings;
mod protocol;
mod real_az;
mod resume;
#[path = "../common/scripted_az.rs"]
mod scripted_az;
mod service_principal;
mod sign_out;
mod support;
mod tokens;
#[path = "../common/warm_up.rs"]
mod warm_up;

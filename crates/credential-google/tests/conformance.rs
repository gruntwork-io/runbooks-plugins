//! The contract every credential plugin keeps alike, run against this binary.

use std::path::Path;

use runbooks_plugin_transport::conformance::{self, Failures};

#[tokio::test]
async fn the_binary_keeps_the_shared_plugin_contract() -> Result<(), Failures> {
    conformance::check(Path::new(env!("CARGO_BIN_EXE_runbooks-credential-google"))).await
}

//! The rules every credential plugin keeps alike, one case each.

use std::path::Path;

use runbooks_plugin_protocol::credential::{ErrorKind, RequirementKind};
use serde_json::{Value, json};

use super::{Failure, Plugin, SECRET, text};

/// One rule. Each case runs in a fresh plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Case {
    AnotherProtocolVersion,
    BeforeConfigure,
    UnknownSetting,
    ZeroCallTimeout,
    RelativeStateDir,
    UnusableProxy,
    ConfigureAgain,
    ConfigureElsewhere,
    ConfigureAnotherProtocolVersion,
    MissingCaBundle,
    CaBundleDirectory,
    CaBundleWithoutCertificate,
    UnknownSignInMethod,
    UnknownSignInField,
    UndeclaredLevel,
    LevelWithoutTyped,
    NullAtRequiredLevel,
    EmptySelect,
    UnknownNamedSource,
    UndeclaredRequirementKind,
    LevelWithoutReach,
    UndeclaredChoiceList,
    EnvBeforeSignIn,
    SignOutBeforeSignIn,
}

pub(super) const CASES: [Case; 24] = [
    Case::AnotherProtocolVersion,
    Case::BeforeConfigure,
    Case::UnknownSetting,
    Case::ZeroCallTimeout,
    Case::RelativeStateDir,
    Case::UnusableProxy,
    Case::ConfigureAgain,
    Case::ConfigureElsewhere,
    Case::ConfigureAnotherProtocolVersion,
    Case::MissingCaBundle,
    Case::CaBundleDirectory,
    Case::CaBundleWithoutCertificate,
    Case::UnknownSignInMethod,
    Case::UnknownSignInField,
    Case::UndeclaredLevel,
    Case::LevelWithoutTyped,
    Case::NullAtRequiredLevel,
    Case::EmptySelect,
    Case::UnknownNamedSource,
    Case::UndeclaredRequirementKind,
    Case::LevelWithoutReach,
    Case::UndeclaredChoiceList,
    Case::EnvBeforeSignIn,
    Case::SignOutBeforeSignIn,
];

const INVALID: ErrorKind = ErrorKind::InvalidParams;

impl Case {
    pub(super) async fn run(self, plugin: &mut Plugin) -> Result<(), Failure> {
        match self {
            Self::AnotherProtocolVersion => {
                let version = ("protocolVersion", json!("2"));
                refuses_configure(plugin, version, ErrorKind::UnsupportedProtocolVersion).await
            }
            Self::BeforeConfigure => before_configure(plugin).await,
            Self::UnknownSetting => {
                let settings = ("settings", json!({"noSuchSetting": "x"}));
                refuses_configure(plugin, settings, INVALID).await
            }
            Self::ZeroCallTimeout => {
                let limits = ("callTimeoutsMillis", json!({"detect": 0}));
                refuses_configure(plugin, limits, INVALID).await
            }
            Self::RelativeStateDir => {
                refuses_configure(plugin, ("stateDir", json!("state")), INVALID).await
            }
            Self::UnusableProxy => unusable_proxy(plugin).await,
            Self::ConfigureAgain => {
                plugin.configure().await?;
                plugin.configure().await?;
                Ok(())
            }
            Self::ConfigureElsewhere => {
                plugin.configure().await?;
                let elsewhere = json!(text(&plugin.dir.join("elsewhere"))?);
                refuses_configure(plugin, ("stateDir", elsewhere), INVALID).await
            }
            Self::ConfigureAnotherProtocolVersion => {
                plugin.configure().await?;
                let version = ("protocolVersion", json!("2"));
                refuses_configure(plugin, version, ErrorKind::UnsupportedProtocolVersion).await
            }
            Self::MissingCaBundle => {
                let missing = plugin.dir.join("missing.pem");
                refuses_ca_bundle(plugin, &missing).await
            }
            Self::CaBundleDirectory => {
                let dir = plugin.dir.clone();
                refuses_ca_bundle(plugin, &dir).await
            }
            Self::CaBundleWithoutCertificate => {
                let file = plugin.dir.join("no-certificate.pem");
                std::fs::write(&file, "not a certificate\n").map_err(Failure::Io)?;
                refuses_ca_bundle(plugin, &file).await
            }
            Self::UnknownSignInMethod => {
                let params = sign_in("noSuchMethod", &json!({"secret": SECRET}), &json!({}));
                refuses_once_configured(plugin, "signIn", params, INVALID).await
            }
            Self::UnknownSignInField => unknown_sign_in_field(plugin).await,
            Self::UndeclaredLevel => undeclared_level(plugin).await,
            Self::LevelWithoutTyped => level_without_typed(plugin).await,
            Self::NullAtRequiredLevel => null_at_required_level(plugin).await,
            Self::EmptySelect => {
                let params = json!({"targets": {}});
                refuses_once_configured(plugin, "select", params, INVALID).await
            }
            Self::UnknownNamedSource => {
                let source = json!({"kind": "named", "name": "noSuchSource"});
                let params = json!({"sources": [source], "pins": {}, "requirements": []});
                refuses_once_configured(plugin, "detect", params, INVALID).await
            }
            Self::UndeclaredRequirementKind => undeclared_requirement_kind(plugin).await,
            Self::LevelWithoutReach => level_without_reach(plugin).await,
            Self::UndeclaredChoiceList => undeclared_choice_list(plugin).await,
            Self::EnvBeforeSignIn => {
                refuses_once_configured(plugin, "env", json!({}), ErrorKind::NotSignedIn).await
            }
            Self::SignOutBeforeSignIn => sign_out_before_sign_in(plugin).await,
        }
    }
}

/// `configure`, with `change` over valid params, fails with `expected`.
async fn refuses_configure(
    plugin: &mut Plugin,
    change: (&'static str, Value),
    expected: ErrorKind,
) -> Result<(), Failure> {
    let params = plugin.configure_params([change])?;
    plugin.refuses("configure", params, expected).await
}

/// `configure` refuses a proxy that is not an http or https URL with a host.
async fn unusable_proxy(plugin: &mut Plugin) -> Result<(), Failure> {
    for proxy in [
        "proxy.example.com:3128",
        "socks5://proxy.example.com:1080",
        "ftp://proxy.example.com:21",
        "http://",
        "http://proxy.example.com:99999",
        "http://proxy.example.com:notaport",
        "http://proxy.example.com:3128\n",
        "http://proxy.example.com:3128 ",
        " http://proxy.example.com:3128",
        "http://proxy.example.com:3128\0",
        "http://proxy.exa\tmple.com:3128",
        "http://proxy.exa\nmple.com:3128",
        "http://proxy.exa\rmple.com:3128",
        "http://proxy.example.com\u{1b}:3128",
        "http://proxy example.com:3128",
    ] {
        refuses_configure(plugin, ("proxy", json!(proxy)), INVALID).await?;
    }
    Ok(())
}

async fn refuses_ca_bundle(plugin: &mut Plugin, path: &Path) -> Result<(), Failure> {
    let ca_bundle = ("caBundleFile", json!(text(path)?));
    refuses_configure(plugin, ca_bundle, INVALID).await
}

/// After a valid `configure`, `method` fails with `expected`.
async fn refuses_once_configured(
    plugin: &mut Plugin,
    method: &'static str,
    params: Value,
    expected: ErrorKind,
) -> Result<(), Failure> {
    plugin.configure().await?;
    plugin.refuses(method, params, expected).await
}

/// Every method but `configure`, with valid params, answers `notConfigured`.
async fn before_configure(plugin: &mut Plugin) -> Result<(), Failure> {
    let calls = [
        (
            "detect",
            json!({"sources": [], "pins": {}, "requirements": []}),
        ),
        (
            "signIn",
            json!({"method": "x", "fields": {"secret": SECRET}, "pins": {}, "requirements": []}),
        ),
        ("targets", json!({"level": "x"})),
        ("select", json!({"targets": {}})),
        ("reach", json!({"level": "x", "ids": []})),
        ("signInTo", json!({"level": "x", "id": "x"})),
        ("choices", json!({"list": "x"})),
        ("env", json!({})),
        ("signOut", json!({})),
    ];
    for (method, params) in calls {
        plugin
            .refuses(method, params, ErrorKind::NotConfigured)
            .await?;
    }
    Ok(())
}

fn sign_in(method: &str, fields: &Value, pins: &Value) -> Value {
    json!({"method": method, "fields": fields, "pins": pins, "requirements": []})
}

/// `signIn` with each declared method refuses a field that method does not
/// declare.
async fn unknown_sign_in_field(plugin: &mut Plugin) -> Result<(), Failure> {
    for method in plugin.configure().await?.methods {
        let params = sign_in(&method.name, &json!({"noSuchField": SECRET}), &json!({}));
        plugin.refuses("signIn", params, INVALID).await?;
    }
    Ok(())
}

/// Each call that names a level refuses one the plugin does not declare.
async fn undeclared_level(plugin: &mut Plugin) -> Result<(), Failure> {
    let methods = plugin.configure().await?.methods;
    let pins = json!({"noSuchLevel": "x"});
    let mut calls = vec![
        (
            "detect",
            json!({"sources": [], "pins": pins, "requirements": []}),
        ),
        ("targets", json!({"level": "noSuchLevel"})),
        ("select", json!({"targets": {"noSuchLevel": "x"}})),
    ];
    calls.extend(
        methods
            .first()
            .map(|method| ("signIn", sign_in(&method.name, &json!({}), &pins))),
    );
    for (method, params) in calls {
        plugin.refuses(method, params, INVALID).await?;
    }
    Ok(())
}

/// `targets` refuses `typed` at each level that does not declare it.
async fn level_without_typed(plugin: &mut Plugin) -> Result<(), Failure> {
    for level in plugin.configure().await?.levels {
        if level.typed.is_none() {
            let params = json!({"level": level.name, "typed": "x"});
            plugin.refuses("targets", params, INVALID).await?;
        }
    }
    Ok(())
}

/// `select` refuses null at each level that is not optional.
async fn null_at_required_level(plugin: &mut Plugin) -> Result<(), Failure> {
    for level in plugin.configure().await?.levels {
        if level.optional != Some(true) {
            let params = json!({"targets": {level.name: null}});
            plugin.refuses("select", params, INVALID).await?;
        }
    }
    Ok(())
}

/// `detect` refuses a requirement of each kind the plugin does not declare.
async fn undeclared_requirement_kind(plugin: &mut Plugin) -> Result<(), Failure> {
    let declared = plugin.configure().await?.requirements;
    for kind in [RequirementKind::Scopes, RequirementKind::Roles] {
        if !declared.contains(&kind) {
            let params = json!({"sources": [], "pins": {}, "requirements": [requirement(kind)]});
            plugin.refuses("detect", params, INVALID).await?;
        }
    }
    Ok(())
}

fn requirement(kind: RequirementKind) -> Value {
    match kind {
        RequirementKind::Scopes => json!({"kind": "scopes", "scopes": ["x"]}),
        RequirementKind::Roles => json!({"kind": "roles", "roles": [{"role": "x"}]}),
    }
}

/// `reach` and `signInTo` refuse each declared level without `reach`, and a
/// level the plugin does not declare.
async fn level_without_reach(plugin: &mut Plugin) -> Result<(), Failure> {
    let levels = plugin.configure().await?.levels;
    let without = levels
        .iter()
        .filter(|level| level.reach != Some(true))
        .map(|level| level.name.as_str())
        .chain(["noSuchLevel"]);
    for level in without {
        let params = json!({"level": level, "ids": ["x"]});
        plugin.refuses("reach", params, INVALID).await?;
        let params = json!({"level": level, "id": "x"});
        plugin.refuses("signInTo", params, INVALID).await?;
    }
    Ok(())
}

/// `choices` refuses each declared level's name, and a list the plugin does
/// not declare.
async fn undeclared_choice_list(plugin: &mut Plugin) -> Result<(), Failure> {
    let levels = plugin.configure().await?.levels;
    let undeclared = levels
        .iter()
        .map(|level| level.name.as_str())
        .chain(["noSuchList"]);
    for list in undeclared {
        plugin
            .refuses("choices", json!({"list": list}), INVALID)
            .await?;
    }
    Ok(())
}

/// `signOut` with no sign-in answers an empty object.
async fn sign_out_before_sign_in(plugin: &mut Plugin) -> Result<(), Failure> {
    plugin.configure().await?;
    let result = plugin.answers("signOut", json!({})).await?;
    if result.is_empty() {
        Ok(())
    } else {
        Err(Failure::NotEmpty(Value::Object(result)))
    }
}

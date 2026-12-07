//! The shared config and credentials files, read and parsed by aws-config
//! as the SDK and the AWS CLI read them: `AWS_CONFIG_FILE` and
//! `AWS_SHARED_CREDENTIALS_FILE`, else `~/.aws/config` and
//! `~/.aws/credentials`; `[profile x]` in config and `[x]` in credentials are
//! one profile, with both files' settings merged.
//!
//! aws-config reads only the environment it is handed: the variables in
//! [`PROFILE_FILE_VARIABLES`], from the plugin's own environment.

use std::collections::{BTreeMap, HashMap};
use std::error::Error as _;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use aws_config::profile::{self, ProfileSet};
use aws_runtime::env_config::file::{EnvConfigFileKind, EnvConfigFiles};
use aws_runtime::fs_util::{Os, home_dir};
use aws_types::os_shim_internal::{Env, Fs};

use crate::secret::Secret;

/// What says where the files are: the two overrides, and the home directory
/// `~` stands for (`USERPROFILE`, or `HOMEDRIVE` and `HOMEPATH`, on Windows).
pub(crate) const PROFILE_FILE_VARIABLES: [&str; 6] = [
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
];

/// The settings of one profile that the plugin acts on. An empty value
/// counts as unset.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProfileSettings {
    pub region: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<Secret>,
    pub session_token: Option<Secret>,
    pub role_arn: Option<String>,
    pub source_profile: Option<String>,
    pub credential_source: Option<String>,
    pub web_identity_token_file: Option<String>,
    pub role_session_name: Option<String>,
    pub external_id: Option<String>,
    pub duration_seconds: Option<String>,
    pub mfa_serial: Option<String>,
    /// It has `sso_start_url` or `sso_session`: IAM Identity Center signs it in.
    pub sso: bool,
    /// The first setting it has that gets keys in a way the plugin does not.
    pub unsupported: Option<&'static str>,
}

/// Settings that get keys in ways the plugin does not: a command it would
/// run, `aws login`.
const UNSUPPORTED: [&str; 2] = ["credential_process", "login_session"];

/// Every profile, by name. Prints only the names.
#[derive(Clone, Default)]
pub(crate) struct Profiles {
    by_name: BTreeMap<String, ProfileSettings>,
}

impl Profiles {
    pub(crate) fn get(&self, name: &str) -> Option<&ProfileSettings> {
        self.by_name.get(name)
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.by_name.keys().map(String::as_str)
    }

    fn from_set(set: &ProfileSet) -> Self {
        let by_name = set
            .profiles()
            .filter_map(|name| Some((name.to_owned(), set.get_profile(name)?)))
            .map(|(name, profile)| {
                let get = |key: &str| {
                    profile
                        .get(key)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                };
                let settings = ProfileSettings {
                    region: get("region"),
                    access_key_id: get("aws_access_key_id"),
                    secret_access_key: get("aws_secret_access_key").map(Secret::new),
                    session_token: get("aws_session_token").map(Secret::new),
                    role_arn: get("role_arn"),
                    source_profile: get("source_profile"),
                    credential_source: get("credential_source"),
                    web_identity_token_file: get("web_identity_token_file"),
                    role_session_name: get("role_session_name"),
                    external_id: get("external_id"),
                    duration_seconds: get("duration_seconds"),
                    mfa_serial: get("mfa_serial"),
                    sso: get("sso_start_url").is_some() || get("sso_session").is_some(),
                    unsupported: UNSUPPORTED.into_iter().find(|key| get(key).is_some()),
                };
                (name, settings)
            })
            .collect();
        Self { by_name }
    }
}

impl fmt::Debug for Profiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.names()).finish()
    }
}

/// A file aws-config could not parse. `reason` names the file, the line and
/// what is wrong with it, never what the line holds.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an AWS profile file is invalid ({reason})")]
pub(crate) struct InvalidProfileFile {
    pub reason: String,
}

/// Reads and parses the two files where `env` says they are on `os`. A
/// file that is missing or unreadable is empty, as it is to the SDK, and so
/// is one that is not a regular file: opening a FIFO would wait for a writer.
///
/// # Errors
///
/// [`InvalidProfileFile`] for a file that does not parse.
pub(crate) async fn read_profiles(
    env: HashMap<String, String>,
    os: Os,
) -> Result<Profiles, InvalidProfileFile> {
    let env = Env::from(env);
    let mut files = HashMap::new();
    let mut set = EnvConfigFiles::builder();
    let kinds = [EnvConfigFileKind::Config, EnvConfigFileKind::Credentials];
    for (kind, path) in kinds.into_iter().zip(paths(&env, os)) {
        set = match read_file(&path).await {
            Some(bytes) => {
                files.insert(path.clone().into_os_string(), bytes);
                set.with_file(kind, path)
            }
            None => set.with_contents(kind, ""),
        };
    }
    // aws-config reads each file at the path `paths` gave, not at one it
    // finds itself. No AWS_PROFILE in `env`: the plugin names the profile
    // itself.
    profile::load(&Fs::from_raw_map(files), &env, &set.build(), None)
        .await
        .map(|set| Profiles::from_set(&set))
        .map_err(|error| {
            // The file and the line are in the source: "error parsing <path>
            // on line <n>: <what is wrong>".
            let mut reason = error.to_string();
            let mut next = error.source();
            while let Some(source) = next {
                reason = format!("{reason}: {source}");
                next = source.source();
            }
            InvalidProfileFile {
                reason: reason.split_whitespace().collect::<Vec<_>>().join(" "),
            }
        })
}

/// The two files' paths: each variable, else its default, with a leading
/// `~` for `os`'s home directory, or left as `~` when there is none.
fn paths(env: &Env, os: Os) -> [PathBuf; 2] {
    let home = home_dir(env, os);
    [
        ("AWS_CONFIG_FILE", "~/.aws/config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
    ]
    .map(|(variable, default)| {
        let path = env
            .get(variable)
            .unwrap_or_else(|_unset| default.to_owned());
        let path = Path::new(&path);
        let mut components = path.components();
        match components.next() {
            Some(Component::Normal(first)) if first == "~" => {
                let mut expanded = PathBuf::from(home.as_deref().unwrap_or("~"));
                expanded.extend(components);
                expanded
            }
            _ => path.to_owned(),
        }
    })
}

/// `path`'s bytes, if it is a regular file that can be read.
async fn read_file(path: &Path) -> Option<Vec<u8>> {
    match tokio::fs::metadata(path).await {
        Ok(metadata) if metadata.is_file() => tokio::fs::read(path).await.ok(),
        Ok(_) | Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};

    use aws_runtime::fs_util::Os;
    use aws_types::os_shim_internal::Env;

    use super::read_profiles;
    use super::{ProfileSettings, Profiles, paths};
    use crate::secret::Secret;

    #[test]
    fn profiles_print_only_their_names() {
        let keys = ProfileSettings {
            access_key_id: Some("AKIADEV".to_owned()),
            secret_access_key: Some(Secret::new("test-secret-access-key-value")),
            ..ProfileSettings::default()
        };
        let profiles = Profiles {
            by_name: BTreeMap::from([
                ("prod".to_owned(), keys.clone()),
                ("default".to_owned(), keys),
            ]),
        };
        assert_eq!(format!("{profiles:?}"), r#"["default", "prod"]"#);
    }

    #[test]
    fn only_a_first_component_of_tilde_is_the_home_directory() {
        let env = Env::from_slice(&[
            ("HOME", "/abs/home"),
            ("AWS_CONFIG_FILE", "~user/config"),
            ("AWS_SHARED_CREDENTIALS_FILE", "~/credentials"),
        ]);
        assert_eq!(
            paths(&env, Os::Unix),
            [
                PathBuf::from("~user/config"),
                Path::new("/abs/home").join("credentials")
            ]
        );
    }

    #[test]
    fn without_a_home_directory_tilde_stays_as_written() {
        assert_eq!(
            paths(&Env::from_slice(&[]), Os::Unix),
            [
                Path::new("~").join(".aws").join("config"),
                Path::new("~").join(".aws").join("credentials")
            ]
        );
    }

    #[test]
    fn on_windows_without_home_tilde_is_userprofile_else_homedrive_and_homepath() {
        let config = |env: &[(&str, &str)], os| paths(&Env::from_slice(env), os)[0].clone();
        let under = |home: &str| Path::new(home).join(".aws").join("config");
        let windows = [
            ("USERPROFILE", r"C:\abs\profile"),
            ("HOMEDRIVE", "D:"),
            ("HOMEPATH", r"\abs\path"),
        ];
        assert_eq!(config(&windows, Os::Windows), under(r"C:\abs\profile"));
        assert_eq!(config(&windows[1..], Os::Windows), under(r"D:\abs\path"));
        let with_home = [("HOME", "/abs/home"), windows[0]];
        assert_eq!(config(&with_home, Os::Windows), under("/abs/home"));
        assert_eq!(config(&windows, Os::Unix), under("~"));
    }

    #[tokio::test]
    async fn on_windows_the_files_are_read_under_userprofile()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = tempfile::tempdir()?;
        std::fs::create_dir_all(home.path().join(".aws"))?;
        std::fs::write(
            home.path().join(".aws").join("config"),
            "[profile dev]\nregion = us-west-2\n",
        )?;
        let env = || HashMap::from([("USERPROFILE".to_owned(), home.path().display().to_string())]);
        let names = |profiles: &Profiles| profiles.names().map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(names(&read_profiles(env(), Os::Windows).await?), ["dev"]);
        assert_eq!(
            names(&read_profiles(env(), Os::Unix).await?),
            Vec::<String>::new()
        );
        Ok(())
    }

    /// A FIFO, whose open would wait for a writer, is read as empty. A link
    /// to a regular file is read.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_profile_file_is_empty_and_a_linked_one_is_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("config");
        crate::fifo::make(&fifo)?;
        let file = dir.path().join("dotfiles-credentials");
        std::fs::write(&file, "[dev]\nregion = us-west-2\n")?;
        let credentials = dir.path().join("credentials");
        std::os::unix::fs::symlink(&file, &credentials)?;
        let env = HashMap::from([
            ("AWS_CONFIG_FILE".to_owned(), fifo.display().to_string()),
            (
                "AWS_SHARED_CREDENTIALS_FILE".to_owned(),
                credentials.display().to_string(),
            ),
        ]);
        let within = std::time::Duration::from_secs(5);
        let read = crate::fifo::answer(&fifo, within, read_profiles(env, Os::Unix)).await?;
        let profiles = read.ok_or("still waiting")??;
        assert_eq!(profiles.names().collect::<Vec<_>>(), ["dev"]);
        Ok(())
    }
}

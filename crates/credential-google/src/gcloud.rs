//! gcloud's files: its configuration directory, the named configurations in
//! it, and the Application Default Credentials file. The plugin reads them
//! and never runs gcloud, so the CLI need not be installed.

use std::collections::HashMap;
use std::path::PathBuf;

use runbooks_plugin_transport::{DisplayName, PluginError, shown_path};

use crate::api::ProjectId;
use crate::credential::{Document, MAX_DOCUMENT_BYTES, parse_document};
use crate::files::{self, AbsolutePath, ReadError};
use crate::session::invalid_params;

/// What gcloud runs to write Application Default Credentials.
pub(crate) const ADC_LOGIN: &str = "gcloud auth application-default login";
/// The variable that names the configuration gcloud uses.
pub(crate) const CONFIGURATION_VAR: &str = "CLOUDSDK_ACTIVE_CONFIG_NAME";

/// The largest configuration file read. gcloud's are a few hundred bytes.
const MAX_CONFIGURATION_BYTES: usize = 64 * 1024;
/// The most configuration names listed in an error.
const MAX_LISTED: usize = 50;
/// The most configurations a field lists. The protocol allows 1000 choices,
/// one of them no configuration.
const MAX_CHOICES: usize = 999;
/// The longest configuration name: `config_<name>` must fit a 255-byte file
/// name.
const MAX_CONFIGURATION_NAME_BYTES: usize = 248;
/// The most bytes a [`Configuration::detail`] holds, so that the most
/// configurations a field lists, with the longest names and settings, fit in
/// one line. Google's longest project, region and zone names fit whole.
const MAX_DETAIL_BYTES: usize = 96;

/// gcloud's configuration directory.
#[derive(Clone, Debug)]
pub(crate) struct Root(AbsolutePath);

impl Root {
    /// `CLOUDSDK_CONFIG` when it is set, even to nothing, which means there
    /// is no gcloud configuration; otherwise `%APPDATA%\gcloud` on Windows and
    /// `~/.config/gcloud` elsewhere.
    ///
    /// # Errors
    ///
    /// Kind `invalidParams` naming the variable, when the one used isn't an
    /// absolute path.
    pub(crate) fn resolve(env: &HashMap<String, String>) -> Result<Option<Self>, PluginError> {
        let set = |name: &str| {
            env.get(name)
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
        };
        let from = |var: &str, path: PathBuf| {
            AbsolutePath::parse(path)
                .map(|path| Some(Self(path)))
                .map_err(|error| {
                    invalid_params(format!(
                        "{var} {error}: gcloud's configuration directory is found from it"
                    ))
                })
        };
        if let Some(root) = env.get("CLOUDSDK_CONFIG") {
            let root = root.trim();
            if root.is_empty() {
                return Ok(None);
            }
            return from("CLOUDSDK_CONFIG", PathBuf::from(root));
        }
        if cfg!(windows) {
            if let Some(app_data) = set("APPDATA") {
                return from("APPDATA", PathBuf::from(app_data).join("gcloud"));
            }
            let Some(home) = set("USERPROFILE") else {
                return Ok(None);
            };
            return from(
                "USERPROFILE",
                PathBuf::from(home)
                    .join("AppData")
                    .join("Roaming")
                    .join("gcloud"),
            );
        }
        set("HOME").map_or(Ok(None), |home| {
            from("HOME", PathBuf::from(home).join(".config").join("gcloud"))
        })
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }

    pub(crate) fn adc_file(&self) -> PathBuf {
        self.0.join("application_default_credentials.json")
    }

    fn configurations(&self) -> PathBuf {
        self.0.join("configurations")
    }

    /// The configuration [`CONFIGURATION_VAR`], else the `active_config`
    /// file, names. `None` when neither does, and gcloud uses
    /// [`ConfigurationName::gcloud_default`].
    pub(crate) async fn active_name(&self, env: &HashMap<String, String>) -> Option<String> {
        if let Some(name) = env
            .get(CONFIGURATION_VAR)
            .map(|name| name.trim())
            .filter(|name| !name.is_empty())
        {
            return Some(name.to_owned());
        }
        match files::read_text(&self.0.join("active_config"), MAX_CONFIGURATION_BYTES).await {
            Ok(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
            Ok(_) | Err(_) => None,
        }
    }

    /// The named configuration, or `None` if it doesn't exist.
    pub(crate) async fn configuration(
        &self,
        name: &ConfigurationName,
    ) -> Result<Option<Configuration>, ConfigurationError> {
        let path = self.configurations().join(format!("config_{}", name.0));
        match files::read_text(&path, MAX_CONFIGURATION_BYTES).await {
            Ok(text) => Configuration::parse(name.clone(), &text).map(Some),
            Err(ReadError::NotFound)
                if tokio::fs::symlink_metadata(&path)
                    .await
                    .is_ok_and(|metadata| metadata.is_symlink()) =>
            {
                Err(ConfigurationError::Dangling)
            }
            Err(ReadError::NotFound) => Ok(None),
            Err(error) => Err(ConfigurationError::Read(error)),
        }
    }

    /// The names of the configurations that exist and could be named, sorted,
    /// for an error.
    pub(crate) async fn configuration_names(&self) -> Vec<String> {
        names_of(files::list_dir(&self.configurations(), MAX_LISTED).await)
            .into_iter()
            .map(|name| name.0)
            .collect()
    }

    /// Every configuration that could be named, sorted, or `None` when the
    /// directory holds more than [`MAX_CHOICES`] files.
    pub(crate) async fn all_configuration_names(&self) -> Option<Vec<ConfigurationName>> {
        let files = files::list_dir(&self.configurations(), MAX_CHOICES + 1).await;
        (files.len() <= MAX_CHOICES).then(|| names_of(files))
    }

    /// The Application Default Credentials, or `None` if the file doesn't exist.
    ///
    /// # Errors
    ///
    /// Kind `invalidParams` for a file that can't be read or used.
    pub(crate) async fn adc(&self) -> Result<Option<Document>, PluginError> {
        let path = self.adc_file();
        let text = match files::read_text(&path, MAX_DOCUMENT_BYTES).await {
            Ok(text) => text,
            Err(ReadError::NotFound) => return Ok(None),
            Err(error) => {
                return Err(invalid_params(format!(
                    "The Application Default Credentials file {}: the file {error}",
                    shown_path(&path)
                )));
            }
        };
        parse_document(text).map(Some).map_err(|error| {
            invalid_params(format!(
                "The Application Default Credentials file {} {error}. Run: {ADC_LOGIN}",
                shown_path(&path)
            ))
        })
    }
}

/// The configurations `files` hold that could be named, sorted.
fn names_of(files: Vec<String>) -> Vec<ConfigurationName> {
    let mut names: Vec<ConfigurationName> = files
        .into_iter()
        .filter_map(|file| file.strip_prefix("config_").map(str::to_owned))
        .filter_map(|name| ConfigurationName::parse(name).ok())
        .collect();
    names.sort_unstable();
    names
}

/// A configuration's name, checked before it becomes part of a path: gcloud
/// allows lower case letters, digits and hyphens, starting with a letter, and
/// a longer name than [`MAX_CONFIGURATION_NAME_BYTES`] can't be a file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ConfigurationName(String);

impl ConfigurationName {
    /// # Errors
    ///
    /// The name back, if gcloud wouldn't accept it.
    pub(crate) fn parse(name: String) -> Result<Self, String> {
        let bytes = name.as_bytes();
        let valid = bytes.len() <= MAX_CONFIGURATION_NAME_BYTES
            && bytes.first().is_some_and(u8::is_ascii_lowercase)
            && bytes
                .iter()
                .all(|&byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if valid { Ok(Self(name)) } else { Err(name) }
    }

    /// The configuration gcloud uses when nothing names one.
    pub(crate) fn gcloud_default() -> Self {
        Self("default".to_owned())
    }

    /// What [`parse`](Self::parse) accepts, for a person.
    pub(crate) fn rule() -> String {
        format!(
            "a gcloud configuration name: up to {MAX_CONFIGURATION_NAME_BYTES} lower case letters, digits and hyphens, starting with a letter"
        )
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a configuration file can't be used.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigurationError {
    #[error(transparent)]
    Read(ReadError),
    #[error("is a link to a file that can't be found")]
    Dangling,
    #[error("has a core/project that isn't a Google Cloud project ID")]
    Project,
}

/// The settings of a `config_<name>` file that the block uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Configuration {
    pub(crate) name: ConfigurationName,
    /// The account it was set up for.
    pub(crate) account: Option<String>,
    pub(crate) project: Option<ProjectId>,
    pub(crate) region: Option<String>,
    pub(crate) zone: Option<String>,
}

impl Configuration {
    /// Reads `core/account`, `core/project`, `compute/region` and
    /// `compute/zone` from the INI text. A line that isn't a section or a
    /// `key = value` is skipped, so a damaged file reads as one with fewer
    /// settings.
    ///
    /// # Errors
    ///
    /// [`ConfigurationError::Project`] for a `core/project` that isn't a
    /// [`ProjectId`].
    fn parse(name: ConfigurationName, text: &str) -> Result<Self, ConfigurationError> {
        let mut section = "";
        let mut configuration = Self {
            name,
            account: None,
            project: None,
            region: None,
            zone: None,
        };
        for line in text.lines().map(str::trim) {
            if line.starts_with(['#', ';']) {
                continue;
            }
            if let Some(header) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                section = header.trim();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = Some(value.trim().to_owned()).filter(|value| !value.is_empty());
            match (section, key.trim()) {
                ("core", "account") => configuration.account = value,
                ("core", "project") => {
                    configuration.project = value
                        .map(|id| ProjectId::new(id).ok_or(ConfigurationError::Project))
                        .transpose()?;
                }
                ("compute", "region") => configuration.region = value,
                ("compute", "zone") => configuration.zone = value,
                _ => {}
            }
        }
        Ok(configuration)
    }

    /// Its project, region and zone, each fit to show, cut to
    /// [`MAX_DETAIL_BYTES`]. `None` when it sets none.
    pub(crate) fn detail(&self) -> Option<String> {
        let shown = |setting: Option<&str>| setting.and_then(DisplayName::new);
        let parts: Vec<String> = [
            shown(self.project.as_ref().map(ProjectId::as_str))
                .map(|project| format!("Project {project}")),
            shown(self.region.as_deref()).map(|region| region.to_string()),
            shown(self.zone.as_deref()).map(|zone| zone.to_string()),
        ]
        .into_iter()
        .flatten()
        .collect();
        if parts.is_empty() {
            return None;
        }
        let mut detail = parts.join(" · ");
        if detail.len() > MAX_DETAIL_BYTES {
            detail.truncate(detail.floor_char_boundary(MAX_DETAIL_BYTES - '…'.len_utf8()));
            detail.push('…');
        }
        Some(detail)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::error::Error;
    use std::path::Path;

    use super::{Configuration, ConfigurationName, Root};
    use crate::api::ProjectId;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn cloudsdk_config_wins_and_set_but_empty_means_none() -> Result<(), Box<dyn Error>> {
        let config = std::env::temp_dir().join("gcloud");
        let given = config
            .to_str()
            .ok_or("the temporary directory isn't UTF-8")?;
        let root = Root::resolve(&env(&[("CLOUDSDK_CONFIG", given), ("HOME", "/home/a")]))?;
        assert_eq!(root.as_ref().map(Root::path), Some(config.as_path()));
        let blank = Root::resolve(&env(&[("CLOUDSDK_CONFIG", " "), ("HOME", "/home/a")]))?;
        assert!(blank.is_none());
        Ok(())
    }

    #[cfg(not(windows))]
    #[test]
    fn the_default_root_is_under_home() -> Result<(), Box<dyn Error>> {
        let root = Root::resolve(&env(&[("HOME", "/home/a")]))?;
        assert_eq!(
            root.as_ref().map(Root::path),
            Some(Path::new("/home/a/.config/gcloud"))
        );
        assert!(Root::resolve(&env(&[]))?.is_none());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn the_default_root_is_under_appdata() -> Result<(), Box<dyn Error>> {
        let root = Root::resolve(&env(&[("APPDATA", r"C:\Users\a\AppData\Roaming")]))?;
        assert_eq!(
            root.as_ref().map(Root::path),
            Some(Path::new(r"C:\Users\a\AppData\Roaming\gcloud"))
        );
        Ok(())
    }

    #[test]
    fn a_configuration_reads_its_account_project_region_and_zone() -> Result<(), Box<dyn Error>> {
        let text = "[core]\naccount = a@example.com\nproject = sandbox-1234\n\n# note\n[compute]\nregion=europe-west1\nzone =\nnot a setting\n";
        let name = ConfigurationName::parse("dev".to_owned())?;
        let configuration = Configuration::parse(name.clone(), text)?;
        assert_eq!(
            configuration,
            Configuration {
                name,
                account: Some("a@example.com".to_owned()),
                project: ProjectId::new("sandbox-1234".to_owned()),
                region: Some("europe-west1".to_owned()),
                zone: None,
            }
        );
        Ok(())
    }

    fn detail_of(text: &str) -> Result<Option<String>, String> {
        let name = ConfigurationName::parse("dev".to_owned())?;
        let configuration = Configuration::parse(name, text).map_err(|error| error.to_string())?;
        Ok(configuration.detail())
    }

    /// The longest detail Google's names make, 94 bytes, is whole, as is one
    /// of 96 bytes. One of 97 is cut to 96, ending in `…`.
    #[test]
    fn a_detail_is_whole_up_to_96_bytes() -> Result<(), String> {
        let longest = "[core]\nproject = sandbox-1234-sandbox-1234-abcd\n[compute]\nregion = northamerica-northeast1\nzone = northamerica-northeast1-a\n";
        assert_eq!(
            detail_of(longest)?.as_deref(),
            Some(
                "Project sandbox-1234-sandbox-1234-abcd · northamerica-northeast1 · northamerica-northeast1-a"
            )
        );
        let project = |a: usize| format!("[core]\nproject = {}\n", "a".repeat(a));
        let whole = format!("Project {}", "a".repeat(88));
        assert_eq!(detail_of(&project(88))?, Some(whole));
        let cut = format!("Project {}…", "a".repeat(85));
        assert_eq!(detail_of(&project(89))?, Some(cut));
        Ok(())
    }

    #[test]
    fn a_detail_is_cut_at_the_last_character_that_fits() -> Result<(), String> {
        let text = format!("[compute]\nregion = {}\n", "\u{1d11e}".repeat(300));
        let cut = format!("{}…", "\u{1d11e}".repeat(23));
        assert_eq!(detail_of(&text)?, Some(cut));
        Ok(())
    }

    #[test]
    fn a_configuration_name_cannot_leave_the_directory() -> Result<(), String> {
        let too_long = "a".repeat(249);
        for bad in ["../x", "Dev", "a/b", "", "-x", "1x", "a b", &too_long] {
            assert!(ConfigurationName::parse(bad.to_owned()).is_err(), "{bad}");
        }
        ConfigurationName::parse("prod-2".to_owned())?;
        ConfigurationName::parse("a".repeat(248))?;
        assert!(ConfigurationName::rule().contains("up to 248 "));
        Ok(())
    }
}

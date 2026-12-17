//! The block's settings: the region and zone a run gets.

use std::collections::HashMap;

use runbooks_plugin_transport::{PluginError, listed, shown_name};

use crate::session::{Candidate, invalid_params};

/// The most items an error lists before it counts the rest.
pub(crate) const MAX_LISTED_ITEMS: usize = 8;
pub(crate) const DEFAULT_REGION: &str = "defaultRegion";
const DEFAULT_ZONE: &str = "defaultZone";
const REGION: &str = "region, such as us-central1";
pub(crate) const MAX_NAME_BYTES: usize = 63;

/// Compute Engine's rule for a name, which its regions and zones follow.
fn name_rule() -> String {
    format!(
        "up to {MAX_NAME_BYTES} lower case letters, digits and hyphens, starting with a letter and ending with a letter or digit"
    )
}

/// The block's `defaultRegion` and `defaultZone`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Settings {
    region: Option<String>,
    zone: Option<String>,
}

impl Settings {
    /// An empty setting is no setting, as in the app.
    ///
    /// # Errors
    ///
    /// Kind `invalidParams`, naming each setting the plugin doesn't know and
    /// each value that isn't a region or zone name. It never shows a value.
    pub(crate) fn parse(mut settings: HashMap<String, String>) -> Result<Self, PluginError> {
        let region = take(&mut settings, DEFAULT_REGION, REGION);
        let zone = take(&mut settings, DEFAULT_ZONE, "zone, such as us-central1-a");
        let mut unknown: Vec<&str> = settings.keys().map(|name| shown_name(name)).collect();
        unknown.sort_unstable();
        match (region, zone) {
            (Ok(region), Ok(zone)) if unknown.is_empty() => Ok(Self { region, zone }),
            (region, zone) => {
                let unknown = (!unknown.is_empty()).then(|| {
                    format!(
                        "settings has no {}; this plugin's settings are {DEFAULT_REGION} and {DEFAULT_ZONE}",
                        listed(&unknown, ", ", MAX_LISTED_ITEMS)
                    )
                });
                let problems: Vec<String> = [unknown, region.err(), zone.err()]
                    .into_iter()
                    .flatten()
                    .collect();
                Err(invalid_params(problems.join("; ")))
            }
        }
    }

    /// The block's region and zone each win over the ones that came with the
    /// credential, as in the app. A sign-in's region choice wins over the
    /// block's region.
    pub(crate) fn apply(&self, candidate: Candidate, choice: &RegionChoice) -> Candidate {
        let region = match choice {
            RegionChoice::Unset => self.region.clone().or(candidate.region),
            RegionChoice::Cleared => candidate.region,
            RegionChoice::Picked(region) => Some(region.0.clone()),
        };
        Candidate {
            region,
            zone: self.zone.clone().or(candidate.zone),
            ..candidate
        }
    }

    /// `choice`, unless it picks the block's own region: a field equal to
    /// the setting is no pick.
    pub(crate) fn kept(&self, choice: RegionChoice) -> RegionChoice {
        match choice {
            RegionChoice::Picked(region) if self.region.as_ref() == Some(&region.0) => {
                RegionChoice::Unset
            }
            choice @ (RegionChoice::Unset | RegionChoice::Cleared | RegionChoice::Picked(_)) => {
                choice
            }
        }
    }
}

/// What a sign-in's `defaultRegion` field says about the run's region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegionChoice {
    /// No field: the block's region applies.
    Unset,
    /// An empty field: no region from the block, so the credential's own
    /// applies.
    Cleared,
    /// A region, which wins over the block's and the credential's.
    Picked(RegionName),
}

/// A region name that [`RegionChoice::parse`] checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RegionName(String);

/// Text that is neither empty nor a region name.
#[derive(Debug)]
pub(crate) struct NotARegion;

impl RegionChoice {
    /// The choice `text` makes: none, empty, or a region name.
    pub(crate) fn parse(text: Option<String>) -> Result<Self, NotARegion> {
        match text {
            None => Ok(Self::Unset),
            Some(text) if text.is_empty() => Ok(Self::Cleared),
            Some(text) if is_name(&text) => Ok(Self::Picked(RegionName(text))),
            Some(_) => Err(NotARegion),
        }
    }

    /// The text that [`RegionChoice::parse`] reads back as this choice, or
    /// `None` for no text.
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Unset => None,
            Self::Cleared => Some(""),
            Self::Picked(region) => Some(&region.0),
        }
    }
}

/// A sign-in method's `defaultRegion` field, trimmed, and absent when not
/// given.
///
/// # Errors
///
/// Kind `invalidParams` when it is neither empty nor a region name. It never
/// shows the value.
pub(crate) fn region_field(value: Option<String>) -> Result<RegionChoice, PluginError> {
    RegionChoice::parse(value).map_err(|NotARegion| {
        invalid_params(format!(
            "The {DEFAULT_REGION} field must be empty or a Google Cloud {REGION}: {}",
            name_rule()
        ))
    })
}

/// Removes setting `name`, which must be a Google Cloud `what`.
fn take(
    settings: &mut HashMap<String, String>,
    name: &str,
    what: &str,
) -> Result<Option<String>, String> {
    let Some(value) = settings
        .remove(name)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if is_name(&value) {
        Ok(Some(value))
    } else {
        Err(format!(
            "settings.{name} must be a Google Cloud {what}: {}",
            name_rule()
        ))
    }
}

/// A name that follows Compute Engine's rule, as a region's or zone's does.
#[derive(Clone, Debug)]
pub(crate) struct ComputeName(String);

impl ComputeName {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        is_name(text).then(|| Self(text.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<ComputeName> for String {
    fn from(name: ComputeName) -> Self {
        name.0
    }
}

fn is_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() <= MAX_NAME_BYTES
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

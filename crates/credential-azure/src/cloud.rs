//! The Azure clouds a block can name.

use std::collections::HashMap;

use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::{PluginError, listed, shown_name};

use crate::shown::LISTED_ITEMS;

/// The setting that names the block's cloud.
const SETTING: &str = "cloud";

/// An Azure cloud a block can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cloud {
    /// Azure's global cloud.
    Public,
    /// Azure Government.
    UsGovernment,
}

impl Cloud {
    const ALL: [Self; 2] = [Self::Public, Self::UsGovernment];

    /// Its name in the `cloud` setting and in `ARM_ENVIRONMENT`.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::UsGovernment => "usgovernment",
        }
    }

    /// Its name in `az cloud set` and `az cloud show`.
    pub(crate) const fn az_name(self) -> &'static str {
        match self {
            Self::Public => "AzureCloud",
            Self::UsGovernment => "AzureUSGovernment",
        }
    }

    /// Its Resource Manager, from "Azure Resource Manager" in
    /// <https://learn.microsoft.com/en-us/azure/azure-government/compare-azure-government-global-azure>.
    pub(crate) const fn resource_manager(self) -> &'static str {
        match self {
            Self::Public => "https://management.azure.com",
            Self::UsGovernment => "https://management.usgovcloudapi.net",
        }
    }

    /// The cloud `az` calls `name`, if a block can name it.
    pub(crate) fn of_az_name(name: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|cloud| cloud.az_name().as_bytes() == name)
    }

    /// The cloud `configure`'s settings name, if they name one.
    pub(crate) fn of_settings(
        settings: &HashMap<String, String>,
    ) -> Result<Option<Self>, PluginError> {
        let mut unknown: Vec<&str> = settings
            .keys()
            .filter(|name| *name != SETTING)
            .map(|name| shown_name(name))
            .collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(PluginError::new(
                ErrorKind::InvalidParams,
                format!(
                    "configure: Azure has no setting {}: its only setting is {SETTING}",
                    listed(&unknown, ", ", LISTED_ITEMS)
                ),
            ));
        }
        settings
            .get(SETTING)
            .map(|value| {
                Self::ALL
                    .into_iter()
                    .find(|cloud| cloud.name() == value)
                    .ok_or_else(|| {
                        PluginError::new(
                            ErrorKind::InvalidParams,
                            format!(
                                "configure: settings.{SETTING} must be {} or {}, not {:?}",
                                Self::Public.name(),
                                Self::UsGovernment.name(),
                                shown_name(value)
                            ),
                        )
                    })
            })
            .transpose()
    }
}

//! Accounts, roles, pins, and the identity the auth view draws its card from.

use std::collections::HashMap;
use std::fmt;

use runbooks_plugin_protocol::credential::{Identity, IdentityKind, Pins as WirePins, Target};
use runbooks_plugin_transport::{MAX_QUOTED_CHARS, quoted};
use time::OffsetDateTime;

use crate::aws::CallerIdentity;

/// The target levels, in the order they are chosen.
pub(crate) const ACCOUNT: &str = "account";
pub(crate) const ROLE: &str = "role";

/// A 12-digit AWS account id.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountId(String);

/// Displays the value: an account id is not a secret.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{value:?} is not an AWS account id: it should be 12 digits")]
pub struct InvalidAccountId {
    /// The refused value, cut to 32 characters.
    pub value: String,
}

impl AccountId {
    /// # Errors
    ///
    /// [`InvalidAccountId`] for anything but 12 ASCII digits.
    pub fn parse(value: &str) -> Result<Self, InvalidAccountId> {
        if value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit()) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidAccountId {
                value: value.chars().take(32).collect(),
            })
        }
    }

    /// The 12 digits.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a block pins: `ssoAccountId` and `ssoRoleName`, keyed by level.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pins {
    pub account: Option<AccountId>,
    pub role: Option<String>,
}

/// A pin the protocol params name wrongly.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum InvalidPin {
    #[error("the account pin is invalid: {0}")]
    Account(#[from] InvalidAccountId),
    #[error("the role pin is empty")]
    EmptyRole,
}

/// A credential that is not the one the block pins.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Mismatch {
    #[error("these credentials are for account {found}, but this block needs account {pinned}")]
    Account { pinned: AccountId, found: AccountId },
    #[error(
        "these credentials are for {found}, but this block needs role {}",
        quoted(.pinned, MAX_QUOTED_CHARS)
    )]
    Role { pinned: String, found: String },
}

impl Pins {
    /// # Errors
    ///
    /// [`InvalidPin`] for a value that cannot be one.
    pub(crate) fn parse(pins: &WirePins) -> Result<Self, InvalidPin> {
        let role = match pins.get(ROLE) {
            Some(role) if role.is_empty() => return Err(InvalidPin::EmptyRole),
            role => role.cloned(),
        };
        Ok(Self {
            account: pins
                .get(ACCOUNT)
                .map(String::as_str)
                .map(AccountId::parse)
                .transpose()?,
            role,
        })
    }

    /// Whether `principal` is the account and role the block pins. A role
    /// pin matches only a role session with that role name.
    ///
    /// # Errors
    ///
    /// [`Mismatch`] naming the first pin `principal` does not match.
    pub(crate) fn check(&self, principal: &Principal) -> Result<(), Mismatch> {
        if let Some(pinned) = &self.account
            && *pinned != principal.account
        {
            return Err(Mismatch::Account {
                pinned: pinned.clone(),
                found: principal.account.clone(),
            });
        }
        if let Some(pinned) = &self.role
            && principal.role.as_deref() != Some(pinned.as_str())
        {
            return Err(Mismatch::Role {
                pinned: pinned.clone(),
                found: principal.role.as_ref().map_or_else(
                    || quoted(&principal.arn, MAX_QUOTED_CHARS),
                    |role| format!("role {}", quoted(role, MAX_QUOTED_CHARS)),
                ),
            });
        }
        Ok(())
    }
}

/// Who a set of keys belongs to, read from the ARN STS returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Principal {
    pub arn: String,
    pub account: AccountId,
    /// The account's name: an SSO account name or IAM alias.
    pub account_name: Option<String>,
    /// The role of a role session. For a role IAM Identity Center made for a
    /// permission set, the permission set's name, which is what a block pins.
    pub role: Option<String>,
}

/// IAM Identity Center names the role it makes for a permission set
/// `AWSReservedSSO_<permission set>_<suffix>`.
const SSO_ROLE_PREFIX: &str = "AWSReservedSSO_";

/// The IAM name of the role whose session `arn` is, if it is one.
fn iam_role(arn: &str) -> Option<&str> {
    // arn:partition:service:region:account:resource. An assumed role's
    // resource is assumed-role/<role>/<session>.
    arn.splitn(6, ':')
        .nth(5)?
        .strip_prefix("assumed-role/")?
        .split('/')
        .next()
}

impl Principal {
    pub(crate) fn from_caller(caller: CallerIdentity) -> Self {
        let role = iam_role(&caller.arn).map(|role| {
            role.strip_prefix(SSO_ROLE_PREFIX)
                .and_then(|named| named.rsplit_once('_'))
                .map_or(role, |(permission_set, _suffix)| permission_set)
                .to_owned()
        });
        Self {
            arn: caller.arn,
            account: caller.account,
            account_name: caller.alias,
            role,
        }
    }

    /// The role's name in IAM. Two roles of one account can share `role`, but
    /// not this.
    pub(crate) fn iam_role(&self) -> Option<&str> {
        iam_role(&self.arn)
    }

    /// For a message: the role by its IAM name, else the ARN, and the account.
    pub(crate) fn description(&self) -> String {
        let named = self.iam_role().map_or_else(
            || quoted(&self.arn, MAX_QUOTED_CHARS),
            |role| format!("role {}", quoted(role, MAX_QUOTED_CHARS)),
        );
        format!("{named} in account {}", self.account)
    }

    /// The identity card: the ARN, the account, and the role of a role
    /// session. An IAM user or root has none, settled: `role` is null.
    pub(crate) fn identity(&self, method: &str, expires_at: Option<OffsetDateTime>) -> Identity {
        let account = Target {
            id: self.account.to_string(),
            name: self
                .account_name
                .clone()
                .unwrap_or_else(|| self.account.to_string()),
        };
        let role = self.role.as_ref().map(|role| Target {
            id: role.clone(),
            name: role.clone(),
        });
        let targets = HashMap::from([(ACCOUNT.to_owned(), Some(account)), (ROLE.to_owned(), role)]);
        Identity {
            expires_at: expires_at.map(Into::into),
            kind: if self.role.is_some() {
                IdentityKind::Role
            } else {
                IdentityKind::User
            },
            method: method.to_owned(),
            principal: self.arn.clone(),
            targets,
            warnings: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use runbooks_plugin_protocol::credential::Pins as WirePins;

    use super::{AccountId, InvalidPin, Mismatch, Pins, Principal};
    use crate::aws::CallerIdentity;

    fn principal(arn: &str) -> Result<Principal, Box<dyn std::error::Error>> {
        Ok(Principal::from_caller(CallerIdentity {
            account: AccountId::parse("123456789012")?,
            arn: arn.to_owned(),
            alias: None,
        }))
    }

    #[test]
    fn the_role_comes_from_an_assumed_role_arn() -> Result<(), Box<dyn std::error::Error>> {
        for (arn, role) in [
            (
                "arn:aws:sts::123456789012:assumed-role/deploy/ci",
                Some("deploy"),
            ),
            (
                "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_Access_0a1b2c3d4e5f6a7b/me@example.com",
                Some("Admin_Access"),
            ),
            (
                "arn:aws-us-gov:sts::123456789012:assumed-role/ops/x",
                Some("ops"),
            ),
            ("arn:aws:iam::123456789012:user/path/alice", None),
            ("arn:aws:iam::123456789012:root", None),
        ] {
            assert_eq!(principal(arn)?.role.as_deref(), role, "{arn}");
        }
        Ok(())
    }

    #[test]
    fn pins_parse_by_level_and_refuse_a_value_that_is_none()
    -> Result<(), Box<dyn std::error::Error>> {
        let wire = |pairs: &[(&str, &str)]| {
            WirePins(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<HashMap<_, _>>(),
            )
        };
        assert_eq!(
            Pins::parse(&wire(&[("account", "123456789012"), ("role", "Admin")]))?,
            Pins {
                account: Some(AccountId::parse("123456789012")?),
                role: Some("Admin".to_owned()),
            }
        );
        assert!(matches!(
            Pins::parse(&wire(&[("account", "12345")])),
            Err(InvalidPin::Account(_))
        ));
        assert_eq!(
            Pins::parse(&wire(&[("role", "")])),
            Err(InvalidPin::EmptyRole)
        );
        Ok(())
    }

    #[test]
    fn a_role_pin_needs_a_session_for_that_role() -> Result<(), Box<dyn std::error::Error>> {
        let pins = Pins {
            account: Some(AccountId::parse("123456789012")?),
            role: Some("Admin".to_owned()),
        };
        let admin = principal(
            "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0a1b2c3d4e5f6a7b/me",
        )?;
        assert_eq!(pins.check(&admin), Ok(()));
        let user = principal("arn:aws:iam::123456789012:user/alice")?;
        assert!(matches!(pins.check(&user), Err(Mismatch::Role { .. })));
        let odd = Pins {
            role: Some(format!("Ad\u{1b}[2J{}", "n".repeat(5_000))),
            ..pins.clone()
        };
        let shown = odd.check(&user).err().map(|error| error.to_string());
        assert!(
            shown
                .as_deref()
                .is_some_and(|shown| !shown.contains('\u{1b}') && shown.len() < 1_000),
            "{shown:?}"
        );
        let long = format!("\u{85}\u{202e}{}", "z".repeat(600_000));
        for arn in [
            format!("arn:aws:iam::123456789012:user/{long}"),
            format!("arn:aws:sts::123456789012:assumed-role/{long}/me"),
        ] {
            let shown = pins
                .check(&principal(&arn)?)
                .err()
                .map(|error| error.to_string());
            assert!(
                shown.as_deref().is_some_and(|shown| {
                    !shown.contains(['\u{85}', '\u{202e}']) && shown.len() < 1_000
                }),
                "{} bytes",
                shown.map_or(0, |shown| shown.len())
            );
        }
        let other_account = Principal {
            account: AccountId::parse("210987654321")?,
            ..admin
        };
        assert!(matches!(
            pins.check(&other_account),
            Err(Mismatch::Account { .. })
        ));
        Ok(())
    }
}

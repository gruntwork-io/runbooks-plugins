use runbooks_plugin_protocol::credential::{
    ConfigureResult, DetectParams, ErrorKind, Level, Method, Pins, ReachParams, SelectParams,
    SignInParams, SignInToParams, TargetsParams,
};

use crate::plugin::no_reach;
use crate::wire::RpcMethod;
use crate::{PluginError, shown_name};

/// The most unknown sign-in fields an error names.
const MAX_SHOWN_FIELDS: usize = 8;

/// The levels and sign-in methods a `configure` answered with.
pub(crate) struct Declared {
    levels: Vec<Level>,
    methods: Vec<Method>,
}

impl Declared {
    pub(crate) fn new(result: &ConfigureResult) -> Self {
        Self {
            levels: result.levels.clone(),
            methods: result.methods.clone(),
        }
    }

    fn find(&self, name: &str) -> Option<&Level> {
        self.levels.iter().find(|level| level.name == name)
    }

    fn level(&self, method: RpcMethod, name: &str) -> Result<&Level, PluginError> {
        self.find(name).ok_or_else(|| no_level(method, name))
    }

    /// `invalidParams` naming the least of `names` that is not a level.
    fn levels<'a>(
        &self,
        method: RpcMethod,
        names: impl Iterator<Item = &'a String>,
    ) -> Result<(), PluginError> {
        names
            .filter(|name| self.find(name).is_none())
            .min()
            .map_or(Ok(()), |name| Err(no_level(method, name)))
    }

    fn pins(&self, method: RpcMethod, pins: &Pins) -> Result<(), PluginError> {
        self.levels(method, pins.keys())
    }

    fn reach(&self, method: RpcMethod, name: &str) -> Result<(), PluginError> {
        if self.level(method, name)?.reach == Some(true) {
            Ok(())
        } else {
            Err(no_reach(method, name))
        }
    }
}

fn no_level(method: RpcMethod, name: &str) -> PluginError {
    invalid(
        method,
        &format!("this plugin has no level {}", shown_name(name)),
    )
}

fn invalid(method: RpcMethod, problem: &str) -> PluginError {
    PluginError::new(ErrorKind::InvalidParams, format!("{method}: {problem}"))
}

/// Params that name levels, methods or fields, which must be ones
/// `configure` declared.
pub(crate) trait Named {
    /// # Errors
    ///
    /// `invalidParams` for a name `declared` does not have, `typed` at a
    /// level without it, or null at a level that is not optional.
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError>;
}

impl Named for DetectParams {
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError> {
        declared.pins(method, &self.pins)
    }
}

impl Named for SignInParams {
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError> {
        let sign_in = declared
            .methods
            .iter()
            .find(|declared| declared.name == self.method)
            .ok_or_else(|| {
                invalid(
                    method,
                    &format!(
                        "this plugin has no sign-in method {}",
                        shown_name(&self.method)
                    ),
                )
            })?;
        let mut unknown: Vec<&str> = self
            .fields
            .keys()
            .filter(|name| !sign_in.fields.iter().any(|field| field.name == **name))
            .map(|name| shown_name(name))
            .collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            unknown.dedup();
            let more = match unknown.len().saturating_sub(MAX_SHOWN_FIELDS) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            unknown.truncate(MAX_SHOWN_FIELDS);
            return Err(invalid(
                method,
                &format!(
                    "method {} has no field {}{more}",
                    sign_in.name,
                    unknown.join(", ")
                ),
            ));
        }
        declared.pins(method, &self.pins)
    }
}

impl Named for TargetsParams {
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError> {
        let level = declared.level(method, &self.level)?;
        if self.typed.is_some() && level.typed.is_none() {
            return Err(invalid(
                method,
                &format!("level {} takes no typed target", level.name),
            ));
        }
        Ok(())
    }
}

impl Named for SelectParams {
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError> {
        if self.targets.is_empty() {
            return Err(invalid(method, "targets names no level"));
        }
        declared.levels(method, self.targets.keys())?;
        declared
            .levels
            .iter()
            .find(|level| {
                level.optional != Some(true) && matches!(self.targets.get(&level.name), Some(None))
            })
            .map_or(Ok(()), |level| {
                Err(invalid(
                    method,
                    &format!(
                        "targets.{0} is null, but level {0} is not optional",
                        level.name
                    ),
                ))
            })
    }
}

impl Named for ReachParams {
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError> {
        declared.reach(method, &self.level)
    }
}

impl Named for SignInToParams {
    fn check(&self, method: RpcMethod, declared: &Declared) -> Result<(), PluginError> {
        declared.reach(method, &self.level)
    }
}

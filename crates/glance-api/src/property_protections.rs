//! Glance `property_protection_file` rule loader and enforcer.
//!
//! Mirrors upstream `glance/common/property_utils.py`:
//! - Strips any user-supplied `[os_glance*]` sections and injects `[os_glance.*]`
//!   at the top with `@` for all operations so internal properties cannot be shadowed.
//! - Compiles section headers as regular expressions; the first match wins.
//! - Unmatched properties fail closed (denied).
//! - Supports both `roles` and `policies` formats.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use glance_policy::{PolicyContext, PolicyEnforcer, PolicyTarget};
use regex::Regex;

use crate::error::ApiError;

/// CRUD operation checked against property protection rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyOperation {
    Create,
    Read,
    Update,
    Delete,
}

impl PropertyOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Read => "read",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// Format of entries inside `property_protection_file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyProtectionFormat {
    Roles,
    Policies,
}

impl PropertyProtectionFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "roles" => Ok(Self::Roles),
            "policies" => Ok(Self::Policies),
            other => Err(format!(
                "invalid property_protection_rule_format '{other}': expected 'roles' or 'policies'"
            )),
        }
    }
}

#[derive(Debug, Clone)]
struct PropertyRule {
    pattern: Regex,
    ops: HashMap<String, Vec<String>>,
}

/// Compiled property protection rules loaded from INI configuration.
#[derive(Debug, Clone, Default)]
pub struct PropertyProtections {
    enabled: bool,
    format: Option<PropertyProtectionFormat>,
    rules: Vec<PropertyRule>,
}

impl PropertyProtections {
    /// Disabled enforcer that allows all properties (upstream default when unset).
    pub fn allow_all() -> Self {
        Self {
            enabled: false,
            format: None,
            rules: Vec::new(),
        }
    }

    /// Return whether property protections are actively enforced.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Load and compile rules from an INI file on disk.
    pub fn from_file(path: &Path, format: PropertyProtectionFormat) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "failed to read property_protection_file '{}': {e}",
                path.display()
            )
        })?;
        Self::from_ini(&raw, format)
    }

    /// Parse and compile rules from an INI string.
    pub fn from_ini(content: &str, format: PropertyProtectionFormat) -> Result<Self, String> {
        let parsed_sections = parse_ordered_ini(content)?;
        let mut rules = Vec::with_capacity(parsed_sections.len() + 1);

        // Inject [os_glance.*] first so user patterns like [.*] cannot shadow internal keys.
        let os_glance_pattern =
            Regex::new(r"os_glance\..*").map_err(|e| format!("regex compile error: {e}"))?;
        let mut os_glance_ops = HashMap::new();
        for op in ["create", "read", "update", "delete"] {
            os_glance_ops.insert(op.to_string(), vec!["@".to_string()]);
        }
        rules.push(PropertyRule {
            pattern: os_glance_pattern,
            ops: os_glance_ops,
        });

        for (section_name, entries) in parsed_sections {
            // Reserved internal prefix stripped just like upstream _inject_os_glance_section().
            if section_name.starts_with("os_glance") {
                continue;
            }
            let pattern = Regex::new(&section_name).map_err(|e| {
                format!("malformed property protection regex '[{section_name}]': {e}")
            })?;
            let mut ops = HashMap::new();
            for op in ["create", "read", "update", "delete"] {
                let Some(raw_val) = entries.get(op) else {
                    return Err(format!(
                        "property protection section '[{section_name}]' missing required option '{op}'"
                    ));
                };
                let trimmed = raw_val.trim();
                let perms: Vec<String> = if trimmed.is_empty() {
                    Vec::new()
                } else {
                    match format {
                        PropertyProtectionFormat::Policies => {
                            if trimmed.contains(',') {
                                return Err(format!(
                                    "multiple policies '{trimmed}' not allowed for '[{section_name}]' {op}"
                                ));
                            }
                            vec![trimmed.to_string()]
                        }
                        PropertyProtectionFormat::Roles => {
                            let list: Vec<String> = trimmed
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            if list.iter().any(|p| p == "@") && list.iter().any(|p| p == "!") {
                                return Err(format!(
                                    "malformed property protection rule in '[{section_name}]' {op}: '@' and '!' are mutually exclusive"
                                ));
                            }
                            list
                        }
                    }
                };
                ops.insert(op.to_string(), perms);
            }
            rules.push(PropertyRule { pattern, ops });
        }

        Ok(Self {
            enabled: true,
            format: Some(format),
            rules,
        })
    }

    /// Check whether `ctx` is permitted to perform `op` on custom property `property_name`.
    pub fn check_property(
        &self,
        property_name: &str,
        op: PropertyOperation,
        ctx: &PolicyContext,
        policy: &PolicyEnforcer,
    ) -> bool {
        if !self.enabled {
            return true;
        }
        let Some(matched) = self.rules.iter().find(|r| r.pattern.is_match(property_name)) else {
            // Unmatched properties fail closed per upstream PropertyRules.check_property_rules.
            return false;
        };
        let Some(perms) = matched.ops.get(op.as_str()) else {
            return false;
        };
        if perms.is_empty() {
            return false;
        }
        if perms.iter().any(|p| p == "!") {
            return false;
        }
        if perms.iter().any(|p| p == "@") {
            return true;
        }
        match self.format {
            Some(PropertyProtectionFormat::Policies) => {
                let policy_name = &perms[0];
                policy.is_allowed(policy_name, ctx, &PolicyTarget::default())
            }
            Some(PropertyProtectionFormat::Roles) => ctx
                .roles
                .iter()
                .any(|role| perms.iter().any(|p| p.eq_ignore_ascii_case(role))),
            None => false,
        }
    }

    /// Return `Ok(())` or `403 Forbidden` if `property_name` is denied for `op`.
    pub fn enforce_property(
        &self,
        property_name: &str,
        op: PropertyOperation,
        ctx: &PolicyContext,
        policy: &PolicyEnforcer,
    ) -> Result<(), ApiError> {
        if self.check_property(property_name, op, ctx, policy) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "Property '{property_name}' {} is forbidden by property protections",
                op.as_str()
            )))
        }
    }

    /// Filter out properties that `ctx` is not allowed to read.
    pub fn filter_readable_properties(
        &self,
        props: &BTreeMap<String, String>,
        ctx: &PolicyContext,
        policy: &PolicyEnforcer,
    ) -> BTreeMap<String, String> {
        if !self.enabled {
            return props.clone();
        }
        props
            .iter()
            .filter(|(k, _)| self.check_property(k, PropertyOperation::Read, ctx, policy))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// Ordered INI parser preserving section declaration order (critical for regex precedence).
fn parse_ordered_ini(content: &str) -> Result<Vec<(String, HashMap<String, String>)>, String> {
    let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut current_idx: Option<usize> = None;

    for (line_no, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(format!("line {}: unterminated section header", line_no + 1));
            };
            let name = rest[..end].trim().to_string();
            if name.is_empty() {
                return Err(format!("line {}: empty section header", line_no + 1));
            }
            if let Some(existing_idx) = sections.iter().position(|(n, _)| n == &name) {
                current_idx = Some(existing_idx);
            } else {
                sections.push((name, HashMap::new()));
                current_idx = Some(sections.len() - 1);
            }
            continue;
        }
        let Some(idx) = current_idx else {
            return Err(format!(
                "line {}: option outside of section header",
                line_no + 1
            ));
        };
        let Some(pos) = line.find('=').or_else(|| line.find(':')) else {
            return Err(format!(
                "line {}: expected key=value pair",
                line_no + 1
            ));
        };
        let key = line[..pos].trim().to_ascii_lowercase();
        let val = line[pos + 1..].trim().to_string();
        if key.is_empty() {
            return Err(format!("line {}: empty option name", line_no + 1));
        }
        sections[idx].1.insert(key, val);
    }

    Ok(sections)
}

//! `oslo.policy` 2026.2 RBAC enforcer for Glance rules.
//!
//! Enforces fail-closed authorization: unknown rules return
//! [`PolicyError::UnknownRule`], and indeterminate evaluations (negation cycles,
//! depth exhaustion, malformed expressions, or unknown sub-rule references)
//! evaluate to `None` in Kleene 3-valued logic and fail closed as
//! [`PolicyError::Forbidden`].

pub mod defaults;
pub mod parser;

use std::collections::{HashMap, HashSet};
use std::path::Path;

use thiserror::Error;

pub use defaults::default_rules;
pub use parser::{
    PolicyAst, eval_ast_kleene, eval_expression_kleene, eval_rule_kleene, kleene_and, kleene_not,
    kleene_or, parse_expression, tokenize,
};

/// Authenticated caller context evaluated against policy rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyContext {
    /// Authenticated user identifier.
    pub user_id: String,
    /// Active project identifier (empty for unscoped/system-only tokens).
    pub project_id: String,
    /// Role names granted to the caller.
    pub roles: Vec<String>,
    /// Whether the caller has administrative privileges.
    pub is_admin: bool,
    /// Optional system scope (e.g. `"all"`).
    pub system_scope: Option<String>,
}

/// Target resource attributes evaluated against policy rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyTarget {
    /// Project ID owning the target resource.
    pub owner: Option<String>,
    /// Image visibility (`"public"`, `"private"`, `"community"`, `"shared"`).
    pub visibility: Option<String>,
    /// Project ID of a sharing member target.
    pub member: Option<String>,
    /// Convenience flag indicating whether the resource is public.
    pub is_public: bool,
}

/// Errors produced by [`PolicyEnforcer`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The caller is not authorized to perform the requested rule.
    #[error("policy '{rule}' denied: {reason}")]
    Forbidden {
        /// Rule name that failed enforcement.
        rule: String,
        /// Human-readable reason for denial.
        reason: String,
    },
    /// The requested rule is unknown (fail-closed behavior).
    #[error("unknown policy rule '{0}' (fail-closed)")]
    UnknownRule(String),
    /// Failed to load or parse a `policy.yaml` file.
    #[error("failed to load policy file: {0}")]
    LoadError(String),
}

/// `oslo.policy` RBAC enforcer for Glance `2026.2`.
#[derive(Debug, Clone)]
pub struct PolicyEnforcer {
    rules: HashMap<String, String>,
}

impl Default for PolicyEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEnforcer {
    /// Create a new [`PolicyEnforcer`] loaded with Glance `2026.2` defaults.
    pub fn new() -> Self {
        Self {
            rules: default_rules(),
        }
    }

    /// Create a [`PolicyEnforcer`] from Glance defaults merged with overrides from a YAML string.
    pub fn from_yaml(yaml: &str) -> Result<Self, PolicyError> {
        let mut enforcer = Self::new();
        let trimmed = yaml.trim();
        if trimmed.is_empty() {
            return Ok(enforcer);
        }
        let overrides: HashMap<String, String> =
            serde_yaml::from_str(trimmed).map_err(|e| PolicyError::LoadError(e.to_string()))?;
        enforcer.rules.extend(overrides);
        Ok(enforcer)
    }

    /// Load a [`PolicyEnforcer`] from an optional `policy.yaml` file path.
    ///
    /// Returns default rules when `path` is `None`. When `path` is `Some`,
    /// returns [`PolicyError::LoadError`] if the file cannot be read or parsed.
    pub fn from_file(path: Option<&Path>) -> Result<Self, PolicyError> {
        let Some(p) = path else {
            return Ok(Self::new());
        };
        let raw = std::fs::read_to_string(p)
            .map_err(|e| PolicyError::LoadError(format!("{}: {e}", p.display())))?;
        Self::from_yaml(&raw)
    }

    /// Register or override a single named policy rule.
    pub fn add_rule(&mut self, name: impl Into<String>, expr: impl Into<String>) {
        self.rules.insert(name.into(), expr.into());
    }

    /// Return the expression currently bound to `rule`, if present.
    pub fn rule(&self, rule: &str) -> Option<&str> {
        self.rules.get(rule).map(String::as_str)
    }

    /// Enforce a named policy rule against `ctx` and `target`.
    ///
    /// Unknown rules fail closed with [`PolicyError::UnknownRule`].
    /// Indeterminate Kleene results (cycles, depth limits, syntax errors,
    /// unknown referenced rules) fail closed with [`PolicyError::Forbidden`].
    pub fn enforce(
        &self,
        rule: &str,
        ctx: &PolicyContext,
        target: &PolicyTarget,
    ) -> Result<(), PolicyError> {
        if !self.rules.contains_key(rule) {
            return Err(PolicyError::UnknownRule(rule.to_string()));
        }

        let mut visiting = HashSet::new();
        match eval_rule_kleene(rule, &self.rules, ctx, target, &mut visiting, 0) {
            Some(true) => Ok(()),
            Some(false) => Err(PolicyError::Forbidden {
                rule: rule.to_string(),
                reason: "caller lacks required role or project scope".to_string(),
            }),
            None => Err(PolicyError::Forbidden {
                rule: rule.to_string(),
                reason: "policy evaluation indeterminate (cycle, invalid syntax, or unknown sub-rule; fail-closed)".to_string(),
            }),
        }
    }

    /// Return `true` if [`PolicyEnforcer::enforce`] succeeds for the rule.
    pub fn is_allowed(&self, rule: &str, ctx: &PolicyContext, target: &PolicyTarget) -> bool {
        self.enforce(rule, ctx, target).is_ok()
    }
}

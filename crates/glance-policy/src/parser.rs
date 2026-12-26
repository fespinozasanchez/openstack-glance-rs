//! `oslo.policy` AST parser and Kleene 3-valued (`Option<bool>`) evaluator.
//!
//! Using Kleene 3-valued logic guarantees that indeterminate evaluations
//! (negation cycles, recursion depth exhaustion, unknown rule references,
//! and syntax errors) propagate as `None` and **fail closed** at the
//! top level (`unwrap_or(false)`).

use std::collections::{HashMap, HashSet};

use crate::{PolicyContext, PolicyTarget};

const MAX_RULE_DEPTH: u8 = 32;

/// Parsed `oslo.policy` boolean expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAst {
    AllowAll,
    DenyAll,
    Check { lhs: String, rhs: String },
    Not(Box<PolicyAst>),
    And(Box<PolicyAst>, Box<PolicyAst>),
    Or(Box<PolicyAst>, Box<PolicyAst>),
}

/// Tokenize an `oslo.policy` rule string, keeping quoted strings and `%(...)s`
/// placeholders intact as single tokens.
pub fn tokenize(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' | '"' => {
                let quote = ch;
                cur.push(quote);
                let mut closed = false;
                for inner in chars.by_ref() {
                    cur.push(inner);
                    if inner == quote {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(format!("unterminated quoted string starting with {quote}"));
                }
            }
            '(' if cur.ends_with('%') => {
                cur.push('(');
                let mut closed = false;
                for inner in chars.by_ref() {
                    cur.push(inner);
                    if inner == ')' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated '%(' placeholder".to_string());
                }
            }
            '(' | ')' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }

    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

/// Parse an `oslo.policy` rule expression into a [`PolicyAst`].
pub fn parse_expression(expr: &str) -> Result<PolicyAst, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed == "@" {
        return Ok(PolicyAst::AllowAll);
    }
    if trimmed == "!" {
        return Ok(PolicyAst::DenyAll);
    }

    let tokens = tokenize(trimmed)?;
    let mut pos = 0;
    let ast = parse_or(&tokens, &mut pos)?;
    if pos != tokens.len() {
        return Err(format!("unexpected trailing token '{}'", tokens[pos]));
    }
    Ok(ast)
}

fn parse_or(tokens: &[String], pos: &mut usize) -> Result<PolicyAst, String> {
    let mut left = parse_and(tokens, pos)?;
    while *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("or") {
        *pos += 1;
        let right = parse_and(tokens, pos)?;
        left = PolicyAst::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(tokens: &[String], pos: &mut usize) -> Result<PolicyAst, String> {
    let mut left = parse_not(tokens, pos)?;
    while *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("and") {
        *pos += 1;
        let right = parse_not(tokens, pos)?;
        left = PolicyAst::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_not(tokens: &[String], pos: &mut usize) -> Result<PolicyAst, String> {
    if *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("not") {
        *pos += 1;
        let inner = parse_not(tokens, pos)?;
        return Ok(PolicyAst::Not(Box::new(inner)));
    }
    parse_atom(tokens, pos)
}

fn parse_atom(tokens: &[String], pos: &mut usize) -> Result<PolicyAst, String> {
    if *pos >= tokens.len() {
        return Err("unexpected end of policy expression".to_string());
    }
    if tokens[*pos] == "(" {
        *pos += 1;
        let inner = parse_or(tokens, pos)?;
        if *pos < tokens.len() && tokens[*pos] == ")" {
            *pos += 1;
            return Ok(inner);
        }
        return Err("missing closing ')'".to_string());
    }
    if tokens[*pos] == ")" {
        return Err("unexpected ')'".to_string());
    }

    let atom = &tokens[*pos];
    *pos += 1;
    match atom.as_str() {
        "@" => Ok(PolicyAst::AllowAll),
        "!" => Ok(PolicyAst::DenyAll),
        other => {
            let Some((lhs, rhs)) = split_check(other) else {
                return Err(format!("invalid policy check '{other}' (expected lhs:rhs)"));
            };
            Ok(PolicyAst::Check {
                lhs: lhs.to_string(),
                rhs: rhs.to_string(),
            })
        }
    }
}

/// Split `lhs:rhs` on the first `:` that is outside single/double quotes and `%(...)s`.
fn split_check(atom: &str) -> Option<(&str, &str)> {
    let mut in_quote: Option<char> = None;
    let mut in_placeholder = false;
    let bytes = atom.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i] as char;
        if let Some(q) = in_quote {
            if ch == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if in_placeholder {
            if ch == ')' {
                in_placeholder = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '\'' | '"' => in_quote = Some(ch),
            '%' if i + 1 < bytes.len() && bytes[i + 1] == b'(' => {
                in_placeholder = true;
                i += 1;
            }
            ':' => return Some((&atom[..i], &atom[i + 1..])),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Kleene 3-valued NOT: `not(None) = None`.
#[inline]
pub fn kleene_not(val: Option<bool>) -> Option<bool> {
    val.map(|b| !b)
}

/// Kleene 3-valued AND: `false` absorbs `None`, `true` preserves `None`.
#[inline]
pub fn kleene_and(left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match (left, right) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

/// Kleene 3-valued OR: `true` absorbs `None`, `false` preserves `None`.
#[inline]
pub fn kleene_or(left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match (left, right) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Evaluate a named rule with Kleene 3-valued logic and cycle detection.
///
/// Returns `None` when the rule is unknown, cyclic, exceeds depth limits, or fails to parse.
pub fn eval_rule_kleene(
    rule_name: &str,
    rules: &HashMap<String, String>,
    ctx: &PolicyContext,
    target: &PolicyTarget,
    visiting: &mut HashSet<String>,
    depth: u8,
) -> Option<bool> {
    if depth > MAX_RULE_DEPTH || visiting.contains(rule_name) {
        return None;
    }
    let expr = rules.get(rule_name)?;
    let ast = parse_expression(expr).ok()?;

    visiting.insert(rule_name.to_string());
    let result = eval_ast_kleene(&ast, rules, ctx, target, visiting, depth + 1);
    visiting.remove(rule_name);
    result
}

/// Evaluate an inline expression string with Kleene 3-valued logic.
pub fn eval_expression_kleene(
    expr: &str,
    rules: &HashMap<String, String>,
    ctx: &PolicyContext,
    target: &PolicyTarget,
) -> Option<bool> {
    let ast = parse_expression(expr).ok()?;
    let mut visiting = HashSet::new();
    eval_ast_kleene(&ast, rules, ctx, target, &mut visiting, 0)
}

/// Evaluate a parsed [`PolicyAst`] using Kleene 3-valued logic.
pub fn eval_ast_kleene(
    ast: &PolicyAst,
    rules: &HashMap<String, String>,
    ctx: &PolicyContext,
    target: &PolicyTarget,
    visiting: &mut HashSet<String>,
    depth: u8,
) -> Option<bool> {
    match ast {
        PolicyAst::AllowAll => Some(true),
        PolicyAst::DenyAll => Some(false),
        PolicyAst::Not(inner) => {
            kleene_not(eval_ast_kleene(inner, rules, ctx, target, visiting, depth))
        }
        PolicyAst::And(left, right) => {
            let l = eval_ast_kleene(left, rules, ctx, target, visiting, depth);
            let r = eval_ast_kleene(right, rules, ctx, target, visiting, depth);
            kleene_and(l, r)
        }
        PolicyAst::Or(left, right) => {
            let l = eval_ast_kleene(left, rules, ctx, target, visiting, depth);
            let r = eval_ast_kleene(right, rules, ctx, target, visiting, depth);
            kleene_or(l, r)
        }
        PolicyAst::Check { lhs, rhs } => eval_check(lhs, rhs, rules, ctx, target, visiting, depth),
    }
}

fn eval_check(
    lhs: &str,
    rhs: &str,
    rules: &HashMap<String, String>,
    ctx: &PolicyContext,
    target: &PolicyTarget,
    visiting: &mut HashSet<String>,
    depth: u8,
) -> Option<bool> {
    match lhs {
        "rule" => eval_rule_kleene(rhs, rules, ctx, target, visiting, depth),
        "role" => {
            let role = resolve_value(rhs, ctx, target)?;
            Some(ctx.roles.iter().any(|r| r.eq_ignore_ascii_case(&role)))
        }
        "is_admin" => {
            let expected = parse_bool_literal(rhs)?;
            Some(ctx.is_admin == expected)
        }
        "is_public" => {
            let expected = parse_bool_literal(rhs)?;
            Some(target.is_public == expected)
        }
        "is_none" => {
            if let Some(field) = extract_placeholder(rhs) {
                Some(lookup_field(field, ctx, target).is_none())
            } else {
                None
            }
        }
        "None" => {
            if let Some(field) = extract_placeholder(rhs) {
                Some(lookup_field(field, ctx, target).is_none())
            } else {
                Some(false)
            }
        }
        "system_scope" => {
            let val = resolve_value(rhs, ctx, target)?;
            Some(ctx.system_scope.as_deref() == Some(val.as_str()))
        }
        "user_id" => {
            let val = resolve_value(rhs, ctx, target);
            Some(matches!(val, Some(ref v) if !v.is_empty() && ctx.user_id == *v))
        }
        "project_id" => {
            let val = resolve_value(rhs, ctx, target);
            Some(matches!(val, Some(ref v) if !v.is_empty() && ctx.project_id == *v))
        }
        _ if is_literal_or_placeholder(lhs) => {
            let lval = resolve_value(lhs, ctx, target);
            let rval = resolve_value(rhs, ctx, target);
            match (lval, rval) {
                (Some(l), Some(r)) => {
                    if let (Some(lb), Some(rb)) = (parse_bool_literal(&l), parse_bool_literal(&r)) {
                        Some(lb == rb)
                    } else {
                        Some(l == r)
                    }
                }
                _ => Some(false),
            }
        }
        // Unknown check kind fails closed (indeterminate -> denied even under `not`).
        _ => None,
    }
}

fn is_literal_or_placeholder(s: &str) -> bool {
    (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
        || (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || extract_placeholder(s).is_some()
}

fn extract_placeholder(s: &str) -> Option<&str> {
    s.strip_prefix("%(").and_then(|rest| rest.strip_suffix(")s"))
}

fn resolve_value(raw: &str, ctx: &PolicyContext, target: &PolicyTarget) -> Option<String> {
    if let Some(field) = extract_placeholder(raw) {
        return lookup_field(field, ctx, target);
    }
    if raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')))
    {
        return Some(raw[1..raw.len() - 1].to_string());
    }
    Some(raw.to_string())
}

fn lookup_field(field: &str, ctx: &PolicyContext, target: &PolicyTarget) -> Option<String> {
    match field {
        "user_id" => Some(ctx.user_id.clone()),
        "project_id" => {
            if let Some(owner) = &target.owner {
                Some(owner.clone())
            } else if ctx.project_id.is_empty() {
                None
            } else {
                Some(ctx.project_id.clone())
            }
        }
        "system_scope" => ctx.system_scope.clone(),
        "is_admin" => Some(if ctx.is_admin { "True" } else { "False" }.to_string()),
        "owner" | "target.image.owner" | "target.owner" => target.owner.clone(),
        "visibility" | "target.image.visibility" => target.visibility.clone(),
        "member" | "target.member" | "member_id" => target.member.clone(),
        "is_public" | "target.is_public" => {
            Some(if target.is_public { "True" } else { "False" }.to_string())
        }
        _ => None,
    }
}

fn parse_bool_literal(raw: &str) -> Option<bool> {
    let trimmed = raw
        .trim()
        .trim_matches('\'')
        .trim_matches('"')
        .to_ascii_lowercase();
    match trimmed.as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

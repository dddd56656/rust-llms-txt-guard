use crate::date::CivilDate;
use crate::error::LtgError;
use crate::json_strict::{parse_strict_json, read_bounded_utf8, MAX_FILE_BYTES, MAX_JSON_DEPTH};
use crate::model::{ExpiredSuppression, Severity};
use crate::rules::find_rule;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub const DEFAULT_MAX_AGE_DAYS: i64 = 90;
pub const DEFAULT_MAX_CHUNK_TOKENS: usize = 4_000;
pub const DEFAULT_MAX_TOTAL_TOKENS: usize = 24_000;
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.85;

#[derive(Debug, Clone)]
pub struct RuleOverride {
    pub enabled: Option<bool>,
    pub severity: Option<Severity>,
}

#[derive(Debug, Clone)]
pub struct Suppression {
    pub rule_id: String,
    pub path: Option<String>,
    pub reason: String,
    pub expires: Option<CivilDate>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub max_age_days: i64,
    pub max_chunk_tokens: usize,
    pub max_total_tokens: usize,
    pub similarity_threshold: f64,
    pub rules: BTreeMap<String, RuleOverride>,
    pub suppressions: Vec<Suppression>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_age_days: DEFAULT_MAX_AGE_DAYS,
            max_chunk_tokens: DEFAULT_MAX_CHUNK_TOKENS,
            max_total_tokens: DEFAULT_MAX_TOTAL_TOKENS,
            similarity_threshold: DEFAULT_SIMILARITY_THRESHOLD,
            rules: BTreeMap::new(),
            suppressions: Vec::new(),
        }
    }
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self, LtgError> {
        let raw = read_bounded_utf8(path, MAX_FILE_BYTES)?;
        let display = path.display().to_string();
        Self::parse_str(&raw, &display)
    }

    pub fn parse_str(raw: &str, path: &str) -> Result<Self, LtgError> {
        let value = parse_strict_json(raw, path, MAX_JSON_DEPTH)
            .map_err(|e| LtgError::policy(path, e.to_string()))?;
        let obj = value
            .as_object()
            .ok_or_else(|| LtgError::policy(path, "policy root must be a JSON object"))?;

        let allowed = [
            "max_age_days",
            "max_chunk_tokens",
            "max_total_tokens",
            "similarity_threshold",
            "rules",
            "suppressions",
        ];
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(LtgError::policy(
                    path,
                    format!("unknown policy field '{key}'"),
                ));
            }
        }

        let mut policy = Self::default();

        if let Some(v) = obj.get("max_age_days") {
            let days = v
                .as_i64()
                .ok_or_else(|| LtgError::policy(path, "max_age_days must be an integer"))?;
            if days < 0 {
                return Err(LtgError::policy(path, "max_age_days must be >= 0"));
            }
            policy.max_age_days = days;
        }

        if let Some(v) = obj.get("max_chunk_tokens") {
            let n = v
                .as_u64()
                .ok_or_else(|| LtgError::policy(path, "max_chunk_tokens must be a positive integer"))?;
            if n == 0 {
                return Err(LtgError::policy(path, "max_chunk_tokens must be > 0"));
            }
            policy.max_chunk_tokens = n as usize;
        }

        if let Some(v) = obj.get("max_total_tokens") {
            let n = v
                .as_u64()
                .ok_or_else(|| LtgError::policy(path, "max_total_tokens must be a positive integer"))?;
            if n == 0 {
                return Err(LtgError::policy(path, "max_total_tokens must be > 0"));
            }
            policy.max_total_tokens = n as usize;
        }

        if let Some(v) = obj.get("similarity_threshold") {
            let sim = v
                .as_f64()
                .ok_or_else(|| LtgError::policy(path, "similarity_threshold must be a number"))?;
            if !(sim > 0.0 && sim <= 1.0) {
                return Err(LtgError::policy(
                    path,
                    "similarity_threshold must be in (0.0, 1.0]",
                ));
            }
            policy.similarity_threshold = sim;
        }

        if let Some(v) = obj.get("rules") {
            let rules_obj = v
                .as_object()
                .ok_or_else(|| LtgError::policy(path, "rules must be an object"))?;
            for (rule_id, cfg) in rules_obj {
                if find_rule(rule_id).is_none() {
                    return Err(LtgError::policy(
                        path,
                        format!("unknown rule id '{rule_id}' in rules"),
                    ));
                }
                let cfg_obj = cfg.as_object().ok_or_else(|| {
                    LtgError::policy(path, format!("rules.{rule_id} must be an object"))
                })?;
                for key in cfg_obj.keys() {
                    if key != "enabled" && key != "severity" {
                        return Err(LtgError::policy(
                            path,
                            format!("unknown field '{key}' in rules.{rule_id}"),
                        ));
                    }
                }
                let enabled = match cfg_obj.get("enabled") {
                    None => None,
                    Some(b) => Some(b.as_bool().ok_or_else(|| {
                        LtgError::policy(path, format!("rules.{rule_id}.enabled must be boolean"))
                    })?),
                };
                let severity = match cfg_obj.get("severity") {
                    None => None,
                    Some(s) => Some(parse_severity(s, path, rule_id)?),
                };
                policy
                    .rules
                    .insert(rule_id.clone(), RuleOverride { enabled, severity });
            }
        }

        if let Some(v) = obj.get("suppressions") {
            let arr = v
                .as_array()
                .ok_or_else(|| LtgError::policy(path, "suppressions must be an array"))?;
            for (idx, item) in arr.iter().enumerate() {
                let s_obj = item.as_object().ok_or_else(|| {
                    LtgError::policy(path, format!("suppressions[{idx}] must be an object"))
                })?;
                for key in s_obj.keys() {
                    if !["rule_id", "path", "reason", "expires"].contains(&key.as_str()) {
                        return Err(LtgError::policy(
                            path,
                            format!("unknown field '{key}' in suppressions[{idx}]"),
                        ));
                    }
                }
                let rule_id = s_obj
                    .get("rule_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        LtgError::policy(path, format!("suppressions[{idx}].rule_id is required"))
                    })?
                    .to_string();
                if find_rule(&rule_id).is_none() {
                    return Err(LtgError::policy(
                        path,
                        format!("unknown rule id '{rule_id}' in suppressions[{idx}]"),
                    ));
                }
                let reason = s_obj
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        LtgError::policy(
                            path,
                            format!("suppressions[{idx}].reason must be a non-empty string"),
                        )
                    })?
                    .to_string();
                let path_pat = match s_obj.get("path") {
                    None | Some(Value::Null) => None,
                    Some(p) => Some(
                        p.as_str()
                            .ok_or_else(|| {
                                LtgError::policy(
                                    path,
                                    format!("suppressions[{idx}].path must be a string"),
                                )
                            })?
                            .replace('\\', "/"),
                    ),
                };
                let expires = match s_obj.get("expires") {
                    None | Some(Value::Null) => None,
                    Some(e) => {
                        let s = e.as_str().ok_or_else(|| {
                            LtgError::policy(
                                path,
                                format!("suppressions[{idx}].expires must be YYYY-MM-DD string"),
                            )
                        })?;
                        Some(CivilDate::parse(s).map_err(|err| {
                            LtgError::policy(
                                path,
                                format!("suppressions[{idx}].expires invalid: {err}"),
                            )
                        })?)
                    }
                };
                policy.suppressions.push(Suppression {
                    rule_id,
                    path: path_pat,
                    reason,
                    expires,
                });
            }
        }

        Ok(policy)
    }

    pub fn is_rule_enabled(&self, rule_id: &str) -> bool {
        self.rules
            .get(rule_id)
            .and_then(|r| r.enabled)
            .unwrap_or(true)
    }

    pub fn effective_severity(&self, rule_id: &str, default: Severity) -> Severity {
        self.rules
            .get(rule_id)
            .and_then(|r| r.severity)
            .unwrap_or(default)
    }

    pub fn match_suppression(&self, rule_id: &str, file_rel: &str, as_of: CivilDate) -> Option<&str> {
        let norm_file = file_rel.replace('\\', "/");
        for sup in &self.suppressions {
            if sup.rule_id != rule_id {
                continue;
            }
            if let Some(exp) = sup.expires {
                if exp < as_of {
                    continue;
                }
            }
            if matches_path_pattern(&norm_file, sup.path.as_deref()) {
                return Some(&sup.reason);
            }
        }
        None
    }

    pub fn expired_suppressions(&self, as_of: CivilDate) -> Vec<ExpiredSuppression> {
        self.suppressions
            .iter()
            .filter_map(|sup| {
                let exp = sup.expires?;
                if exp < as_of {
                    Some(ExpiredSuppression {
                        rule_id: sup.rule_id.clone(),
                        path: sup.path.clone(),
                        expires: exp.to_string(),
                        reason: sup.reason.clone(),
                    })
                } else {
                    None
                }
            })
            .collect()
    }
}

fn parse_severity(val: &Value, path: &str, rule_id: &str) -> Result<Severity, LtgError> {
    let s = val
        .as_str()
        .ok_or_else(|| LtgError::policy(path, format!("rules.{rule_id}.severity must be string")))?;
    match s.to_ascii_lowercase().as_str() {
        "error" => Ok(Severity::Error),
        "warning" | "warn" => Ok(Severity::Warning),
        "info" | "note" => Ok(Severity::Info),
        _ => Err(LtgError::policy(
            path,
            format!("invalid severity '{s}' in rules.{rule_id}"),
        )),
    }
}

pub fn matches_path_pattern(file: &str, pattern: Option<&str>) -> bool {
    let Some(pat) = pattern else {
        return true;
    };
    let pat = pat.replace('\\', "/");
    if pat.is_empty() || pat == "*" {
        return true;
    }
    if !pat.contains('*') {
        return file == pat || file.ends_with(&format!("/{pat}")) || file.ends_with(&pat);
    }
    wildcard_match(&pat, file)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

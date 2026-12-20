use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "note",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub default_severity: Severity,
    pub description: &'static str,
    pub remediation: &'static str,
    pub reference: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub evidence: String,
    pub remediation: String,
    #[serde(default)]
    pub suppressed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExpiredSuppression {
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub expires: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    pub files_scanned: usize,
    pub active_count: usize,
    pub suppressed_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub expired_suppressions: usize,
    pub estimated_tokens: usize,
    pub by_rule: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub as_of: String,
    pub max_total_tokens: usize,
    pub max_chunk_tokens: usize,
    pub summary: AuditSummary,
    pub findings: Vec<Finding>,
    pub suppressed: Vec<Finding>,
    pub expired_suppressions: Vec<ExpiredSuppression>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkCheckItem {
    pub file: String,
    pub line: usize,
    pub target: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkCheckReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub files_scanned: usize,
    pub total_links: usize,
    pub local_ok: usize,
    pub external_skipped: usize,
    pub broken_or_unsafe: usize,
    pub items: Vec<LinkCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub tool: String,
    pub version: String,
    pub baseline_target: String,
    pub candidate_target: String,
    pub as_of: String,
    pub status: String,
    pub baseline_active_count: usize,
    pub candidate_active_count: usize,
    pub delta: isize,
    pub by_rule_delta: BTreeMap<String, isize>,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoReport {
    pub tool: String,
    pub version: String,
    pub all_passed: bool,
    pub temp_dir_cleaned: bool,
    pub rules_expected: usize,
    pub rules_hit: Vec<String>,
    pub missing_rules: Vec<String>,
    pub clean_summary: AuditSummary,
    pub vulnerable_summary: AuditSummary,
}

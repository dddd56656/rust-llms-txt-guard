use crate::auditor::{TOOL_NAME, TOOL_VERSION};
use crate::model::{AuditReport, DemoReport, DiffReport, LinkCheckReport, RuleInfo};
use serde_json::{json, Value};

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const REPO_URL: &str = "https://github.com/dddd56656/rust-llms-txt-guard";

pub fn format_rules_text(rules: &[RuleInfo]) -> String {
    let mut out = String::new();
    for r in rules {
        out.push_str(&format!(
            "{}  [{:<7}] {:<12} {} — {}\n",
            r.id,
            r.default_severity.as_str(),
            r.category,
            r.name,
            r.description
        ));
    }
    out
}

pub fn format_rules_json(rules: &[RuleInfo]) -> String {
    serde_json::to_string_pretty(rules).expect("serialize rules")
}

pub fn format_audit_text(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} — target: {} (as-of: {})\n",
        report.tool, report.version, report.target, report.as_of
    ));
    out.push_str(&format!(
        "files={} active={} (error={} warning={} info={}) suppressed={} expired_suppressions={} est_tokens={} (budget {}/{})\n",
        report.summary.files_scanned,
        report.summary.active_count,
        report.summary.error_count,
        report.summary.warning_count,
        report.summary.info_count,
        report.summary.suppressed_count,
        report.summary.expired_suppressions,
        report.summary.estimated_tokens,
        report.max_chunk_tokens,
        report.max_total_tokens
    ));
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {} {}:{}:{} — {} | {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.file,
            f.line,
            f.column,
            f.message,
            f.evidence
        ));
    }
    for exp in &report.expired_suppressions {
        out.push_str(&format!(
            "  [expired-suppression] {} path={} expires={} reason={}\n",
            exp.rule_id,
            exp.path.as_deref().unwrap_or("*"),
            exp.expires,
            exp.reason
        ));
    }
    if report.findings.is_empty() {
        out.push_str("  OK: 0 active findings.\n");
    }
    out
}

pub fn format_audit_json(report: &AuditReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize audit report")
}

pub fn format_audit_markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {} Audit Report\n\n", report.tool));
    out.push_str(&format!(
        "- Target: `{}`\n- As of: `{}`\n- Files scanned: {}\n- Active findings: {} (error: {}, warning: {}, info: {})\n- Suppressed findings: {}\n- Expired suppressions: {}\n- Estimated tokens: {} (chunk budget: {}, total budget: {})\n\n",
        report.target,
        report.as_of,
        report.summary.files_scanned,
        report.summary.active_count,
        report.summary.error_count,
        report.summary.warning_count,
        report.summary.info_count,
        report.summary.suppressed_count,
        report.summary.expired_suppressions,
        report.summary.estimated_tokens,
        report.max_chunk_tokens,
        report.max_total_tokens
    ));
    if report.findings.is_empty() {
        out.push_str("No active findings.\n");
    } else {
        out.push_str("| Rule | Severity | Location | Message | Evidence |\n");
        out.push_str("| --- | --- | --- | --- | --- |\n");
        for f in &report.findings {
            out.push_str(&format!(
                "| {} | {} | `{}:{}:{}` | {} | `{}` |\n",
                f.rule_id,
                f.severity.as_str(),
                f.file,
                f.line,
                f.column,
                escape_md(&f.message),
                escape_md(&f.evidence)
            ));
        }
    }
    out
}

pub fn format_audit_sarif(report: &AuditReport, rules: &[RuleInfo]) -> String {
    let sarif_rules: Vec<Value> = rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.description },
                "fullDescription": { "text": r.description },
                "defaultConfiguration": { "level": r.default_severity.sarif_level() },
                "help": { "text": r.remediation },
                "helpUri": r.reference,
                "properties": { "category": r.category }
            })
        })
        .collect();

    let mut results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} ({})", f.message, f.evidence) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": { "startLine": f.line, "startColumn": f.column }
                    }
                }]
            })
        })
        .collect();

    for f in &report.suppressed {
        results.push(json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": { "text": format!("{} ({})", f.message, f.evidence) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.file },
                    "region": { "startLine": f.line, "startColumn": f.column }
                }
            }],
            "suppressions": [{
                "kind": "external",
                "justification": f.suppression_reason.as_deref().unwrap_or("policy suppression")
            }]
        }));
    }

    let doc = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": REPO_URL,
                    "rules": sarif_rules
                }
            },
            "results": results,
            "properties": {
                "asOf": report.as_of,
                "filesScanned": report.summary.files_scanned,
                "activeFindings": report.summary.active_count,
                "suppressedFindings": report.summary.suppressed_count,
                "expiredSuppressions": report.summary.expired_suppressions,
                "estimatedTokens": report.summary.estimated_tokens
            }
        }]
    });
    serde_json::to_string_pretty(&doc).expect("serialize SARIF report")
}

pub fn format_link_check_text(report: &LinkCheckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} check-links — target: {}\n",
        report.tool, report.version, report.target
    ));
    out.push_str(&format!(
        "files={} total_links={} local_ok={} external_skipped={} broken_or_unsafe={}\n",
        report.files_scanned,
        report.total_links,
        report.local_ok,
        report.external_skipped,
        report.broken_or_unsafe
    ));
    for item in &report.items {
        if item.status != "ok" && item.status != "external_skipped" && item.status != "fragment_skipped" {
            out.push_str(&format!(
                "  [{}] {}:{} -> {} ({})\n",
                item.status, item.file, item.line, item.target, item.detail
            ));
        }
    }
    out
}

pub fn format_link_check_json(report: &LinkCheckReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize link check report")
}

pub fn format_diff_text(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} diff-audit — status: {} ({} -> {}, delta={:+})\n",
        report.tool,
        report.version,
        report.status,
        report.baseline_active_count,
        report.candidate_active_count,
        report.delta
    ));
    out.push_str(&format!(
        "baseline={} candidate={} as-of={}\n",
        report.baseline_target, report.candidate_target, report.as_of
    ));
    for f in &report.new_findings {
        out.push_str(&format!(
            "  [+{}] {} {}:{} — {} | {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.file,
            f.line,
            f.message,
            f.evidence
        ));
    }
    for f in &report.resolved_findings {
        out.push_str(&format!(
            "  [-{}] {} {}:{} — {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.file,
            f.line,
            f.message
        ));
    }
    out
}

pub fn format_diff_json(report: &DiffReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize diff report")
}

pub fn format_demo_text(report: &DemoReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} demo — all_passed={} temp_dir_cleaned={} rules_hit={}/{}\n",
        report.tool,
        report.version,
        report.all_passed,
        report.temp_dir_cleaned,
        report.rules_hit.len(),
        report.rules_expected
    ));
    out.push_str(&format!(
        "clean: files={} active={} suppressed={}\n",
        report.clean_summary.files_scanned,
        report.clean_summary.active_count,
        report.clean_summary.suppressed_count
    ));
    out.push_str(&format!(
        "vulnerable: files={} active={} (error={} warning={}) hit=[{}]\n",
        report.vulnerable_summary.files_scanned,
        report.vulnerable_summary.active_count,
        report.vulnerable_summary.error_count,
        report.vulnerable_summary.warning_count,
        report.rules_hit.join(", ")
    ));
    if !report.missing_rules.is_empty() {
        out.push_str(&format!("missing=[{}]\n", report.missing_rules.join(", ")));
    }
    out
}

pub fn format_demo_json(report: &DemoReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize demo report")
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

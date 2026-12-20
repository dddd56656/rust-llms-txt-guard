use crate::auditor::{audit_path, check_links, diff_audit, run_demo, TOOL_VERSION};
use crate::date::CivilDate;
use crate::error::LtgError;
use crate::format::{
    format_audit_json, format_audit_markdown, format_audit_sarif, format_audit_text,
    format_demo_json, format_demo_text, format_diff_json, format_diff_text,
    format_link_check_json, format_link_check_text, format_rules_json, format_rules_text,
};
use crate::policy::Policy;
use crate::rules::ALL_RULES;
use std::path::PathBuf;

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_FINDINGS: i32 = 2;

const USAGE: &str = "\
ltg — Offline Rust auditor for llms.txt and AI-agent docs context packs

USAGE:
  ltg --version
  ltg rules [--format text|json]
  ltg audit <path> [--format text|json|sarif|markdown] [--policy <file>] [--as-of YYYY-MM-DD] [--max-tokens N] [--strict]
  ltg check-links <path> [--format text|json] [--strict]
  ltg diff-audit <baseline> <candidate> [--policy <file>] [--as-of YYYY-MM-DD] [--max-tokens N] [--format text|json] [--strict]
  ltg demo [--format text|json]

EXIT CODES:
  0  Clean / OK
  1  CLI, IO, parse, or policy error
  2  Findings under --strict, or regression in diff-audit
";

pub fn run_cli<I, S>(args: I) -> (i32, String, String)
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    match dispatch(&items) {
        Ok((code, stdout)) => (code, stdout, String::new()),
        Err(err) => (EXIT_ERROR, String::new(), format!("{err}\n")),
    }
}

fn dispatch(args: &[String]) -> Result<(i32, String), LtgError> {
    if args.is_empty() {
        return Err(LtgError::cli("missing command; try --help"));
    }
    match args[0].as_str() {
        "--version" | "-V" => {
            if args.len() > 1 {
                return Err(LtgError::cli("unexpected arguments after --version"));
            }
            Ok((EXIT_OK, format!("ltg {TOOL_VERSION}\n")))
        }
        "--help" | "-h" | "help" => Ok((EXIT_OK, USAGE.to_string())),
        "rules" => cmd_rules(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "check-links" => cmd_check_links(&args[1..]),
        "diff-audit" => cmd_diff_audit(&args[1..]),
        "demo" => cmd_demo(&args[1..]),
        other => Err(LtgError::cli(format!("unknown command '{other}'; try --help"))),
    }
}

fn cmd_rules(args: &[String]) -> Result<(i32, String), LtgError> {
    let mut format = "text".to_string();
    let mut format_seen = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                set_once(&mut format_seen, "--format")?;
                format = take_value(args, &mut i, "--format")?;
            }
            flag => return Err(LtgError::cli(format!("unexpected argument '{flag}' for rules"))),
        }
        i += 1;
    }
    match format.as_str() {
        "text" => Ok((EXIT_OK, format_rules_text(ALL_RULES))),
        "json" => Ok((EXIT_OK, format!("{}\n", format_rules_json(ALL_RULES)))),
        other => Err(LtgError::cli(format!(
            "unsupported rules format '{other}' (expected text|json)"
        ))),
    }
}

fn cmd_audit(args: &[String]) -> Result<(i32, String), LtgError> {
    let mut target: Option<PathBuf> = None;
    let mut format = "text".to_string();
    let mut format_seen = false;
    let mut policy_path: Option<PathBuf> = None;
    let mut as_of_raw: Option<String> = None;
    let mut max_tokens: Option<usize> = None;
    let mut strict = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                set_once(&mut format_seen, "--format")?;
                format = take_value(args, &mut i, "--format")?;
            }
            "--policy" => {
                if policy_path.is_some() {
                    return Err(LtgError::cli("duplicate flag '--policy'"));
                }
                policy_path = Some(PathBuf::from(take_value(args, &mut i, "--policy")?));
            }
            "--as-of" => {
                if as_of_raw.is_some() {
                    return Err(LtgError::cli("duplicate flag '--as-of'"));
                }
                as_of_raw = Some(take_value(args, &mut i, "--as-of")?);
            }
            "--max-tokens" => {
                if max_tokens.is_some() {
                    return Err(LtgError::cli("duplicate flag '--max-tokens'"));
                }
                let raw = take_value(args, &mut i, "--max-tokens")?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| LtgError::cli(format!("invalid --max-tokens value '{raw}'")))?;
                if n == 0 {
                    return Err(LtgError::cli("--max-tokens must be > 0"));
                }
                max_tokens = Some(n);
            }
            "--strict" => strict = true,
            flag if flag.starts_with('-') => {
                return Err(LtgError::cli(format!("unknown flag '{flag}' for audit")));
            }
            pos => {
                if target.is_some() {
                    return Err(LtgError::cli(format!(
                        "unexpected extra positional argument '{pos}'"
                    )));
                }
                target = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    let target = target.ok_or_else(|| LtgError::cli("audit requires <path>"))?;
    let mut policy = load_optional_policy(policy_path.as_deref())?;
    apply_max_tokens_override(&mut policy, max_tokens);
    let as_of = resolve_as_of(as_of_raw.as_deref())?;
    let report = audit_path(&target, &policy, as_of)?;

    let out = match format.as_str() {
        "text" => format_audit_text(&report),
        "json" => format!("{}\n", format_audit_json(&report)),
        "sarif" => format!("{}\n", format_audit_sarif(&report, ALL_RULES)),
        "markdown" | "md" => format_audit_markdown(&report),
        other => {
            return Err(LtgError::cli(format!(
                "unsupported audit format '{other}' (expected text|json|sarif|markdown)"
            )))
        }
    };

    let code = if strict && report.summary.active_count > 0 {
        EXIT_FINDINGS
    } else {
        EXIT_OK
    };
    Ok((code, out))
}

fn cmd_check_links(args: &[String]) -> Result<(i32, String), LtgError> {
    let mut target: Option<PathBuf> = None;
    let mut format = "text".to_string();
    let mut format_seen = false;
    let mut strict = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                set_once(&mut format_seen, "--format")?;
                format = take_value(args, &mut i, "--format")?;
            }
            "--strict" => strict = true,
            flag if flag.starts_with('-') => {
                return Err(LtgError::cli(format!("unknown flag '{flag}' for check-links")));
            }
            pos => {
                if target.is_some() {
                    return Err(LtgError::cli(format!(
                        "unexpected extra positional argument '{pos}'"
                    )));
                }
                target = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    let target = target.ok_or_else(|| LtgError::cli("check-links requires <path>"))?;
    let report = check_links(&target)?;
    let out = match format.as_str() {
        "text" => format_link_check_text(&report),
        "json" => format!("{}\n", format_link_check_json(&report)),
        other => {
            return Err(LtgError::cli(format!(
                "unsupported check-links format '{other}' (expected text|json)"
            )))
        }
    };
    let code = if strict && report.broken_or_unsafe > 0 {
        EXIT_FINDINGS
    } else {
        EXIT_OK
    };
    Ok((code, out))
}

fn cmd_diff_audit(args: &[String]) -> Result<(i32, String), LtgError> {
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut format = "text".to_string();
    let mut format_seen = false;
    let mut policy_path: Option<PathBuf> = None;
    let mut as_of_raw: Option<String> = None;
    let mut max_tokens: Option<usize> = None;
    let mut strict = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                set_once(&mut format_seen, "--format")?;
                format = take_value(args, &mut i, "--format")?;
            }
            "--policy" => {
                if policy_path.is_some() {
                    return Err(LtgError::cli("duplicate flag '--policy'"));
                }
                policy_path = Some(PathBuf::from(take_value(args, &mut i, "--policy")?));
            }
            "--as-of" => {
                if as_of_raw.is_some() {
                    return Err(LtgError::cli("duplicate flag '--as-of'"));
                }
                as_of_raw = Some(take_value(args, &mut i, "--as-of")?);
            }
            "--max-tokens" => {
                if max_tokens.is_some() {
                    return Err(LtgError::cli("duplicate flag '--max-tokens'"));
                }
                let raw = take_value(args, &mut i, "--max-tokens")?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| LtgError::cli(format!("invalid --max-tokens value '{raw}'")))?;
                if n == 0 {
                    return Err(LtgError::cli("--max-tokens must be > 0"));
                }
                max_tokens = Some(n);
            }
            "--strict" => strict = true,
            flag if flag.starts_with('-') => {
                return Err(LtgError::cli(format!("unknown flag '{flag}' for diff-audit")));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
        i += 1;
    }

    if positionals.len() != 2 {
        return Err(LtgError::cli(
            "diff-audit requires exactly two positional paths: <baseline> <candidate>",
        ));
    }
    let mut policy = load_optional_policy(policy_path.as_deref())?;
    apply_max_tokens_override(&mut policy, max_tokens);
    let as_of = resolve_as_of(as_of_raw.as_deref())?;
    let report = diff_audit(&positionals[0], &positionals[1], &policy, as_of)?;

    let out = match format.as_str() {
        "text" => format_diff_text(&report),
        "json" => format!("{}\n", format_diff_json(&report)),
        other => {
            return Err(LtgError::cli(format!(
                "unsupported diff-audit format '{other}' (expected text|json)"
            )))
        }
    };

    let code = if report.status == "regressed" || (strict && report.candidate_active_count > 0) {
        EXIT_FINDINGS
    } else {
        EXIT_OK
    };
    Ok((code, out))
}

fn cmd_demo(args: &[String]) -> Result<(i32, String), LtgError> {
    let mut format = "text".to_string();
    let mut format_seen = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                set_once(&mut format_seen, "--format")?;
                format = take_value(args, &mut i, "--format")?;
            }
            flag => return Err(LtgError::cli(format!("unexpected argument '{flag}' for demo"))),
        }
        i += 1;
    }

    let report = run_demo()?;
    let out = match format.as_str() {
        "text" => format_demo_text(&report),
        "json" => format!("{}\n", format_demo_json(&report)),
        other => {
            return Err(LtgError::cli(format!(
                "unsupported demo format '{other}' (expected text|json)"
            )))
        }
    };
    let code = if report.all_passed { EXIT_OK } else { EXIT_ERROR };
    Ok((code, out))
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, LtgError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| LtgError::cli(format!("missing value for '{flag}'")))
}

fn set_once(flag: &mut bool, name: &str) -> Result<(), LtgError> {
    if *flag {
        return Err(LtgError::cli(format!("duplicate flag '{name}'")));
    }
    *flag = true;
    Ok(())
}

fn load_optional_policy(path: Option<&std::path::Path>) -> Result<Policy, LtgError> {
    match path {
        Some(p) => Policy::load(p),
        None => Ok(Policy::default()),
    }
}

fn apply_max_tokens_override(policy: &mut Policy, max_tokens: Option<usize>) {
    if let Some(n) = max_tokens {
        policy.max_total_tokens = n;
        if policy.max_chunk_tokens > n {
            policy.max_chunk_tokens = n;
        }
    }
}

fn resolve_as_of(raw: Option<&str>) -> Result<CivilDate, LtgError> {
    match raw {
        Some(s) => CivilDate::parse(s)
            .map_err(|err| LtgError::cli(format!("invalid --as-of date: {err}"))),
        None => Ok(CivilDate::today_utc()),
    }
}

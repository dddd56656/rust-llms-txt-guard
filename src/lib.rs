#![forbid(unsafe_code)]

pub mod auditor;
pub mod cli;
pub mod date;
pub mod error;
pub mod format;
pub mod json_strict;
pub mod model;
pub mod parser;
pub mod policy;
pub mod rules;

pub use auditor::{audit_path, check_links, diff_audit, estimate_tokens, run_demo};
pub use date::CivilDate;
pub use error::LtgError;
pub use model::{AuditReport, DemoReport, DiffReport, Finding, LinkCheckReport, RuleInfo, Severity};
pub use policy::Policy;
pub use rules::{find_rule, ALL_RULES};

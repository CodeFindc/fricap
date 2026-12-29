pub mod attribution;
pub mod canary;
pub mod credentials;
pub mod diff;
pub mod digest;
pub mod ioc;
pub mod privacy;
pub mod protobuf_analyzer;
pub mod redact;

use fricap_proto::{Finding, Flow};

pub use attribution::AttributionEngine;
pub use canary::{CanaryHit, CanaryQuery, find_canary_values};
pub use diff::{DiffReport, diff_flows};
pub use digest::{DigestReport, build_digest};

#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    pub show_values: bool,
    pub include_private_ips: bool,
    pub scanners: Vec<String>, // empty = all built-ins
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            show_values: false,
            include_private_ips: false,
            scanners: Vec::new(),
        }
    }
}

impl AnalysisOptions {
    pub fn wants(&self, name: &str) -> bool {
        self.scanners.is_empty()
            || self
                .scanners
                .iter()
                .any(|s| s.eq_ignore_ascii_case("all") || s.eq_ignore_ascii_case(name))
    }
}

/// Runs all enabled passive analyzers against a single `Flow`.
pub fn analyze_flow(flow: &Flow, opts: &AnalysisOptions) -> Vec<Finding> {
    let mut findings = Vec::new();
    if opts.wants("credentials") {
        findings.extend(credentials::scan_flow(flow, opts.show_values));
    }
    if opts.wants("privacy") {
        findings.extend(privacy::scan_flow(flow, opts.show_values));
    }
    if opts.wants("ioc") {
        findings.extend(ioc::scan_flow(flow, opts.include_private_ips, opts.show_values));
    }
    if opts.wants("protobuf") {
        findings.extend(protobuf_analyzer::scan_flow(flow));
    }
    findings
}

/// Runs enabled analyzers across a slice of flows, sorted most-severe first.
pub fn analyze_flows(flows: &[Flow], opts: &AnalysisOptions) -> Vec<Finding> {
    let mut all = Vec::new();
    for flow in flows {
        all.extend(analyze_flow(flow, opts));
    }
    all.sort_by_key(|f| f.severity.rank());
    all
}

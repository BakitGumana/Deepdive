use crate::types::{Finding, Severity, Verdict};
use serde::Serialize;
use std::collections::BTreeMap;

/// How a finding contributes to the verdict.
///
/// * `Malware` - direct evidence of malicious behavior or a leaked secret.
///   Only this bucket can produce `BLOCK`, and only through a qualifying
///   Critical finding.
/// * `Capability` - dangerous API usage that is common in legitimate tooling
///   (`child_process`, process execution). Capped so it alone never escalates
///   a repository beyond `REVIEW`.
/// * `Misconfig` - configuration, build, and dependency hygiene. Never blocks.
/// * `Hygiene` - broad low-signal indicators (`fetch`, `chmod`, ...). These
///   exist for context but barely move the score.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bucket {
    Hygiene,
    Capability,
    Misconfig,
    Malware,
}

impl Bucket {
    const ALL: [Bucket; 4] = [
        Bucket::Malware,
        Bucket::Capability,
        Bucket::Misconfig,
        Bucket::Hygiene,
    ];

    fn key(self) -> &'static str {
        match self {
            Bucket::Hygiene => "hygiene",
            Bucket::Capability => "capability",
            Bucket::Misconfig => "misconfig",
            Bucket::Malware => "malware",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Bucket::Hygiene => "Hygiene / noise",
            Bucket::Capability => "Dangerous capability",
            Bucket::Misconfig => "Misconfiguration / supply chain",
            Bucket::Malware => "Malware / exposure",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Bucket::Hygiene => {
                "Low-signal API usage such as fetch(), sockets, chmod, and base64 decoding."
            }
            Bucket::Capability => {
                "Process execution and dangerous call primitives that legitimate tools also use."
            }
            Bucket::Misconfig => {
                "Configuration, build, and dependency findings; never blocking by themselves."
            }
            Bucket::Malware => {
                "Direct malware indicators, obfuscation, leaked secrets, and high-confidence threats."
            }
        }
    }

    fn limit(self) -> u32 {
        match self {
            Bucket::Hygiene => HYGIENE_CAP,
            Bucket::Capability => CAPABILITY_CAP,
            Bucket::Misconfig => MISCONFIG_CAP,
            Bucket::Malware => 100,
        }
    }
}

/// Maximum points a single rule may add. This prevents a noisy rule that
/// matches hundreds of lines from deciding the verdict on its own.
const PER_RULE_CAP: u32 = 35;
/// Category caps for non-malware buckets.
const CAPABILITY_CAP: u32 = 20;
const MISCONFIG_CAP: u32 = 25;
const HYGIENE_CAP: u32 = 5;

fn bucket(finding: &Finding) -> Bucket {
    let rule = finding.rule.as_str();
    if rule.starts_with("config.") || rule.starts_with("build.") || rule.starts_with("deps.") {
        return Bucket::Misconfig;
    }
    if matches!(
        rule,
        "dangerous.child-process"
            | "dangerous.exec-call"
            | "dangerous.spawn-call"
            | "ast.js-process-call"
            | "ast.py-process-call"
    ) {
        return Bucket::Capability;
    }
    if matches!(
        rule,
        "dangerous.network-fetch"
            | "dangerous.network-requests"
            | "dangerous.network-socket"
            | "dangerous.fs-chmod"
            | "dangerous.fs-rmtree"
            | "dangerous.base64-decode"
    ) {
        return Bucket::Hygiene;
    }
    Bucket::Malware
}

fn base_weight(severity: Severity) -> f32 {
    match severity {
        Severity::Critical => 25.0,
        Severity::High => 15.0,
        Severity::Medium => 8.0,
        Severity::Low => 3.0,
        Severity::Info => 1.0,
    }
}

fn effective_severity(finding: &Finding, bucket: Bucket) -> Severity {
    // Misconfigurations are risks, not malware. Never let one of these carry
    // Critical weight into the verdict.
    if bucket == Bucket::Misconfig && finding.severity == Severity::Critical {
        Severity::High
    } else {
        finding.severity
    }
}

/// True when this finding is strong enough to require `BLOCK` by itself.
pub fn is_blocking(finding: &Finding) -> bool {
    finding.severity == Severity::Critical
        && finding.confidence >= 0.7
        && bucket(finding) == Bucket::Malware
}

/// Per-bucket explanation of how the risk score was assembled.
#[derive(Debug, Clone, Serialize)]
pub struct BucketScore {
    pub bucket: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub findings: usize,
    /// Sum of all deduplicated contributions before caps.
    pub raw_points: u32,
    /// Points actually counted after per-rule and bucket caps.
    pub capped_points: u32,
    pub cap: u32,
}

/// Full score decomposition used by the report and analyst dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct ScoreDetails {
    pub score: u8,
    /// Findings that survived same-line deduplication.
    pub deduplicated_signals: usize,
    pub total_findings: usize,
    pub buckets: Vec<BucketScore>,
}

struct BucketAgg<'a> {
    rules: BTreeMap<&'a str, u32>,
    findings: usize,
}

/// Compute the score together with a per-bucket breakdown.
pub fn score_details(findings: &[Finding]) -> ScoreDetails {
    // Keep the strongest finding per (bucket, path, line). Overlapping rules
    // such as a line regex + AST finding for the same call count once.
    let mut strongest: BTreeMap<(Bucket, &str, Option<usize>), (u32, &str)> = BTreeMap::new();
    for finding in findings {
        let bucket = bucket(finding);
        let weight = base_weight(effective_severity(finding, bucket));
        let contribution = (weight * finding.confidence.clamp(0.0, 1.0)) as u32;
        let key = (
            bucket,
            finding.location.path.as_str(),
            finding.location.line,
        );
        let entry = strongest.entry(key).or_insert((0, ""));
        if contribution > entry.0 {
            *entry = (contribution, finding.rule.as_str());
        }
    }

    // Group the deduplicated evidence by bucket and rule.
    let mut by_bucket: BTreeMap<Bucket, BucketAgg<'_>> = BTreeMap::new();
    let deduplicated_signals = strongest.len();
    for ((bucket, _, _), (contribution, rule)) in strongest {
        let agg = by_bucket.entry(bucket).or_insert_with(|| BucketAgg {
            rules: BTreeMap::new(),
            findings: 0,
        });
        agg.findings += 1;
        *agg.rules.entry(rule).or_insert(0) += contribution;
    }

    let mut buckets = Vec::with_capacity(Bucket::ALL.len());
    let mut total = 0u32;
    for bucket in Bucket::ALL {
        let (raw, capped, count) = match by_bucket.get(&bucket) {
            Some(agg) => {
                let raw: u32 = agg.rules.values().sum();
                let per_rule_capped: u32 = agg
                    .rules
                    .values()
                    .map(|points| (*points).min(PER_RULE_CAP))
                    .sum();
                let capped = per_rule_capped.min(bucket.limit());
                (raw, capped, agg.findings)
            }
            None => (0, 0, 0),
        };
        total += capped;
        buckets.push(BucketScore {
            bucket: bucket.key(),
            label: bucket.label(),
            description: bucket.description(),
            findings: count,
            raw_points: raw,
            capped_points: capped,
            cap: bucket.limit(),
        });
    }

    ScoreDetails {
        score: total.min(100) as u8,
        deduplicated_signals,
        total_findings: findings.len(),
        buckets,
    }
}

/// Compute the 0-100 risk score from deduplicated, category-capped evidence.
pub fn score(findings: &[Finding]) -> u8 {
    score_details(findings).score
}

pub fn verdict(score: u8, findings: &[Finding]) -> Verdict {
    if findings.iter().any(is_blocking) {
        return Verdict::Block;
    }

    match score {
        0..=10 => Verdict::Safe,
        11..=40 => Verdict::Review,
        _ => Verdict::Unsafe,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Location;

    fn finding(rule: &str, severity: Severity, confidence: f32, path: &str, line: usize) -> Finding {
        Finding {
            id: format!("{}-{}-{}", rule, path, line),
            severity,
            confidence,
            rule: rule.to_string(),
            category: "test".to_string(),
            location: Location {
                path: path.to_string(),
                line: Some(line),
                column: None,
            },
            message: String::new(),
            snippet: None,
            tags: vec![],
        }
    }

    #[test]
    fn many_hygiene_signals_stay_safe() {
        let findings: Vec<Finding> = (0..200)
            .map(|i| {
                finding(
                    "dangerous.network-fetch",
                    Severity::Low,
                    0.7,
                    &format!("src/file{i}.js"),
                    1,
                )
            })
            .collect();
        let score = score(&findings);
        assert!(score <= HYGIENE_CAP as u8, "score was {score}");
        assert_eq!(verdict(score, &findings), Verdict::Safe);
    }

    #[test]
    fn repeated_single_rule_is_capped_below_unsafe() {
        let findings: Vec<Finding> = (0..50)
            .map(|i| {
                finding(
                    "ast.js-process-call",
                    Severity::High,
                    0.85,
                    &format!("scripts/tool{i}.js"),
                    10,
                )
            })
            .collect();
        let score = score(&findings);
        assert!(score <= CAPABILITY_CAP as u8, "score was {score}");
        assert_eq!(verdict(score, &findings), Verdict::Review);
    }

    #[test]
    fn no_single_non_critical_rule_reaches_unsafe() {
        let findings: Vec<Finding> = (0..100)
            .map(|i| {
                finding(
                    "obfuscation.python-compile",
                    Severity::Medium,
                    0.7,
                    &format!("pkg/mod{i}.py"),
                    5,
                )
            })
            .collect();
        let score = score(&findings);
        assert!(score <= PER_RULE_CAP as u8, "score was {score}");
        assert!(verdict(score, &findings) != Verdict::Unsafe);
    }

    #[test]
    fn misconfiguration_critical_never_blocks() {
        let findings = vec![finding(
            "config.kubernetes-privileged",
            Severity::Critical,
            0.9,
            "deploy/app.yaml",
            12,
        )];
        let score = score(&findings);
        assert!(score <= MISCONFIG_CAP as u8, "score was {score}");
        assert_ne!(verdict(score, &findings), Verdict::Block);
    }

    #[test]
    fn malware_critical_blocks() {
        let findings = vec![finding(
            "secrets.aws-access-key",
            Severity::Critical,
            0.85,
            "config.js",
            3,
        )];
        let score = score(&findings);
        assert_eq!(verdict(score, &findings), Verdict::Block);
    }

    #[test]
    fn overlapping_findings_on_one_line_count_once() {
        let findings = vec![
            finding("dangerous.exec-eval", Severity::High, 0.7, "a.js", 3),
            finding("ast.js-dangerous-call", Severity::High, 0.85, "a.js", 3),
        ];
        let score = score(&findings);
        assert_eq!(score, 12, "expected only the strongest contribution");
    }

    #[test]
    fn independent_malware_rules_can_reach_unsafe() {
        let findings = vec![
            finding("secrets.jwt", Severity::Medium, 0.85, "a.js", 1),
            finding("obfuscation.python-compile", Severity::Medium, 0.75, "a.py", 1),
            finding("dangerous.exec-eval", Severity::High, 0.7, "b.js", 1),
            finding("ast.js-dangerous-call", Severity::High, 0.85, "c.js", 1),
            finding("secrets.slack-token", Severity::High, 0.85, "d.js", 1),
        ];
        let score = score(&findings);
        assert!(score > 40, "score was {score}");
        assert_eq!(verdict(score, &findings), Verdict::Unsafe);
    }

    #[test]
    fn score_details_explains_bucket_caps() {
        let findings: Vec<Finding> = (0..50)
            .map(|i| {
                finding(
                    "dangerous.network-fetch",
                    Severity::Low,
                    0.7,
                    &format!("src/file{i}.js"),
                    1,
                )
            })
            .collect();
        let details = score_details(&findings);
        let hygiene = details
            .buckets
            .iter()
            .find(|b| b.bucket == "hygiene")
            .unwrap();
        assert_eq!(hygiene.findings, 50);
        assert_eq!(hygiene.capped_points, HYGIENE_CAP);
        assert!(hygiene.raw_points > hygiene.capped_points);
    }
}

use crate::types::{Finding, Location, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct Rule {
    id: &'static str,
    re: Regex,
    severity: Severity,
    message: &'static str,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str, Severity, &str)] = &[
            ("secrets.aws-access-key", r"AKIA[0-9A-Z]{16}", Severity::Critical, "AWS access key ID"),
            ("secrets.aws-secret", r#"(?i)aws.{0,20}secret.{0,20}['"][0-9a-zA-Z/+]{40}['"]"#, Severity::Critical, "AWS secret access key"),
            ("secrets.github-token", r"gh[ousr]_[A-Za-z0-9]{36,}", Severity::Critical, "GitHub token"),
            ("secrets.github-classic", r"ghp_[A-Za-z0-9]{36}", Severity::Critical, "GitHub personal access token"),
            ("secrets.slack-token", r"xox[baprs]-[A-Za-z0-9-]{10,}", Severity::High, "Slack token"),
            ("secrets.stripe-key", r"sk_live_[A-Za-z0-9]{24,}", Severity::Critical, "Stripe live secret key"),
            ("secrets.google-api", r"AIza[0-9A-Za-z\-_]{35}", Severity::High, "Google API key"),
            ("secrets.private-key", r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", Severity::Critical, "Private key"),
            ("secrets.jwt", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", Severity::Medium, "JWT token"),
            ("secrets.generic-api-key", r#"(?i)(api[_-]?key|apikey|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_\-]{20,}['"]"#, Severity::Medium, "Generic secret assignment"),
        ];
        specs
            .iter()
            .filter_map(|(id, pat, sev, msg)| {
                Regex::new(pat).ok().map(|re| Rule {
                    id,
                    re,
                    severity: *sev,
                    message: msg,
                })
            })
            .collect()
    })
}

/// Return true when a matched secret is a well-known placeholder/example value
/// (e.g., the AWS documentation key, or tokens made of a single repeated char).
pub(crate) fn is_placeholder(candidate: &str) -> bool {
    let lower = candidate.to_lowercase();
    const MARKERS: &[&str] = &[
        "example",
        "do-not-use",
        "placeholder",
        "dummy",
        "fake",
        "redacted",
        "changeme",
        "change-me",
        "sample",
        "your-",
        "your_",
        "replace-me",
        "replace_me",
    ];
    if MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    // Strip well-known prefixes before the all-same-character heuristic.
    let stripped = {
        let mut s = candidate;
        for p in [
            "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
            "sk_live_", "AKIA", "AIza",
        ] {
            if let Some(rest) = s.strip_prefix(p) {
                s = rest;
                break;
            }
        }
        s
    };
    let core: Vec<char> = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if core.len() >= 20 && core.iter().all(|c| *c == core[0]) {
        return true;
    }
    // Tokens made mostly of sequential runs (`1234567890-abcdefghij`) are
    // synthetic test fixtures, not real credentials.
    let chars: Vec<char> = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if chars.len() >= 12 {
        let mut longest = 0usize;
        let mut covered = 0usize;
        let mut run = 1usize;
        for i in 1..chars.len() {
            let ascending = chars[i] as u32 == chars[i - 1] as u32 + 1;
            if ascending {
                run += 1;
            } else {
                if run >= 4 {
                    covered += run;
                }
                longest = longest.max(run);
                run = 1;
            }
        }
        if run >= 4 {
            covered += run;
        }
        longest = longest.max(run);
        let ratio = covered as f32 / chars.len() as f32;
        if longest >= 6 && ratio >= 0.6 {
            return true;
        }
    }
    false
}

/// Extract the first single/double-quoted value from a `key = "value"` style match.
fn extract_quoted_value(s: &str) -> Option<&str> {
    for q in ['"', '\''] {
        if let Some(a) = s.find(q) {
            if let Some(b) = s[a + 1..].find(q) {
                return Some(&s[a + 1..a + 1 + b]);
            }
        }
    }
    None
}

pub fn scan(path: &Path, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let path_str = path.display().to_string();
    let lines: Vec<&str> = content.lines().collect();
    for (line_no, line) in lines.iter().enumerate() {
        let line = *line;
        for rule in rules() {
            if let Some(m) = rule.re.find(line) {
                // For generic key/value patterns, test the *value* for placeholder markers.
                if rule.id == "secrets.generic-api-key" {
                    if let Some(value) = extract_quoted_value(m.as_str()) {
                        if is_placeholder(value) {
                            continue;
                        }
                    }
                }
                if is_placeholder(m.as_str()) {
                    continue;
                }
                // A PEM header alone is not a key: require a base64 body nearby.
                if rule.id == "secrets.private-key" {
                    let has_body = lines.iter().skip(line_no + 1).take(6).any(|l| {
                        let t = l.trim();
                        t.len() >= 40
                            && t.chars().all(|c| {
                                c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
                            })
                    });
                    if !has_body {
                        continue;
                    }
                }
                out.push(Finding {
                    id: format!("{}-{}-{}", rule.id, path_str, line_no + 1),
                    severity: rule.severity,
                    confidence: 0.85,
                    rule: rule.id.to_string(),
                    category: "secrets".to_string(),
                    location: Location {
                        path: path_str.clone(),
                        line: Some(line_no + 1),
                        column: None,
                    },
                    message: rule.message.to_string(),
                    snippet: Some(redact(line.trim())),
                    tags: vec![],
                });
            }
        }
    }
    out
}

fn redact(line: &str) -> String {
    // Truncate long lines to avoid leaking full secrets in output.
    if line.len() > 120 {
        format!("{}...", &line[..120])
    } else {
        line.to_string()
    }
}

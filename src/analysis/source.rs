use crate::types::{Finding, Location, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

struct Rule {
    id: &'static str,
    re: Regex,
    severity: Severity,
    message: &'static str,
    /// Optional post-match filter. Receives the matching line and whether the
    /// file references a process-launching API; returning false drops the hit.
    keep: Option<fn(&str, bool) -> bool>,
}

/// Tokens that show a JavaScript/TypeScript file can actually launch a process.
const PROCESS_API_MARKERS: &[&str] = &[
    "child_process",
    "childprocess",
    "child-process",
    "execa",
    "cross-spawn",
];

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// True when the file imports or otherwise names a process-launching module.
pub(crate) fn mentions_process_api(content: &str) -> bool {
    PROCESS_API_MARKERS
        .iter()
        .any(|marker| contains_ignore_ascii_case(content, marker))
}

/// The identifier immediately before `text` (e.g. `child_process` in
/// `child_process` from `child_process.exec`), if there is one.
pub(crate) fn trailing_identifier(text: &str) -> Option<&str> {
    let trimmed = text.trim_end();
    let bytes = trimmed.as_bytes();
    let mut start = bytes.len();
    while start > 0 {
        let c = bytes[start - 1];
        if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
            start -= 1;
        } else {
            break;
        }
    }
    if start < bytes.len() {
        Some(&trimmed[start..])
    } else {
        None
    }
}

/// Receivers whose `.exec()`/`.spawn()` actually start a process. Everything
/// else (`RegExp.prototype.exec`, `db.exec`, `device.spawn`, helper objects)
/// is not a command runner.
pub(crate) fn is_process_receiver(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "child_process"
            | "childprocess"
            | "cp"
            | "child"
            | "subprocess"
            | "execa"
            | "shell"
            | "sh"
            | "bash"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "pty"
            | "fork"
    ) || name.ends_with("childprocess")
        || name.ends_with("_process")
        || name.ends_with("subprocess")
}

fn keeps_process_call(line: &str, has_process_api: bool, method: &str) -> bool {
    if !has_process_api {
        return false;
    }
    let mut offset = 0;
    while let Some(found) = line[offset..].find(method) {
        let index = offset + found;
        let after = &line[index + method.len()..];
        if after.trim_start().starts_with('(') {
            let receiver = trailing_identifier(&line[..index]);
            if receiver.map(is_process_receiver).unwrap_or(false) {
                return true;
            }
            // Handle `require("child_process").exec(...)`.
            if contains_ignore_ascii_case(&line[..index], "child_process") {
                return true;
            }
        }
        offset = index + method.len();
    }
    false
}

fn keeps_exec_call(line: &str, has_process_api: bool) -> bool {
    keeps_process_call(line, has_process_api, ".exec")
}

fn keeps_spawn_call(line: &str, has_process_api: bool) -> bool {
    keeps_process_call(line, has_process_api, ".spawn")
}

/// Drop matches that are inside a comment or a documentation string.
fn not_comment(line: &str, _has_process_api: bool) -> bool {
    let t = line.trim_start();
    !(t.starts_with('#') || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*'))
}

fn keeps_system_call(line: &str, _has_process_api: bool) -> bool {
    if !not_comment(line, false) {
        return false;
    }
    let lower = line.trim_start().to_ascii_lowercase();
    // A definition named `system` is not a call into the OS.
    if lower.starts_with("def ")
        || lower.starts_with("function ")
        || lower.starts_with("fn ")
        || lower.starts_with("func ")
        || lower.starts_with("class ")
    {
        return false;
    }
    !lower.contains("platform.system")
}

/// Configuration, markup, and prose files are handled by the config, build,
/// and document analyzers. Running code-call regexes on them mostly produces
/// false positives from data strings and example snippets.
fn is_non_code_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if name == "dockerfile"
        || name.starts_with("dockerfile.")
        || name == ".env"
        || name.starts_with(".env.")
    {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        ext.as_str(),
        "json"
            | "json5"
            | "jsonc"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "ini"
            | "cfg"
            | "conf"
            | "properties"
            | "csv"
            | "tsv"
            | "md"
            | "rst"
            | "adoc"
            | "lock"
            | "gradle"
            | "csproj"
            | "vbproj"
            | "fsproj"
            | "sln"
            | "cmake"
            | "mk"
            | "tf"
            | "tfvars"
            | "hcl"
    )
}

/// Strip a trailing line comment while respecting quoted strings.
fn strip_comments(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' | b'`' => quote = Some(c),
            b'#' => return &line[..i],
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// Replace string-literal contents with spaces so regex rules do not match
/// code examples inside strings. Comments should already be stripped.
fn mask_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                out.push(' ');
                continue;
            }
            if c == '\\' {
                escaped = true;
                out.push(' ');
                continue;
            }
            if c == q {
                quote = None;
                out.push(c);
                continue;
            }
            out.push(' ');
            continue;
        }
        match c {
            '"' | '\'' | '`' => {
                quote = Some(c);
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn keep_filter(id: &str) -> Option<fn(&str, bool) -> bool> {
    match id {
        "dangerous.exec-call" => Some(keeps_exec_call),
        "dangerous.spawn-call" => Some(keeps_spawn_call),
        "dangerous.exec-eval" | "dangerous.child-process" => Some(not_comment),
        "dangerous.system-call" => Some(keeps_system_call),
        _ => None,
    }
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str, Severity, &str)] = &[
            (
                "dangerous.exec-eval",
                r"(?i)(?:^|[^A-Za-z0-9_.$])eval\s*\(",
                Severity::High,
                "Use of eval()",
            ),
            (
                "dangerous.child-process",
                r#"(?i)child_process\s*\.\s*(exec|spawn|fork|execFile|execSync|spawnSync)|require\(["']child_process["']\)\s*\.\s*(exec|spawn|fork)"#,
                Severity::High,
                "Node child_process exec/spawn",
            ),
            (
                "dangerous.exec-call",
                r"(?i)\.exec\s*\(",
                Severity::High,
                "exec() call",
            ),
            (
                "dangerous.spawn-call",
                r"(?i)\.spawn\s*\(",
                Severity::Medium,
                "spawn() call",
            ),
            (
                "dangerous.system-call",
                r"(?i)(?:^|[^A-Za-z0-9_.$])system\s*\(",
                Severity::High,
                "system() call",
            ),
            (
                "dangerous.os-system",
                r"(?i)os\.system",
                Severity::High,
                "os.system()",
            ),
            (
                "dangerous.subprocess",
                r"(?i)subprocess\.(call|run|Popen|check_output|check_call)\s*\([^)]*shell\s*=\s*(True|true|1)",
                Severity::High,
                "subprocess with shell=True",
            ),
            (
                "dangerous.runtime-exec",
                r"(?i)Runtime\.getRuntime\(\)\.exec",
                Severity::Critical,
                "Java Runtime.exec",
            ),
            (
                "dangerous.process-builder",
                r"(?i)\bnew\s+ProcessBuilder\b",
                Severity::High,
                "new ProcessBuilder(...)",
            ),
            (
                "dangerous.powershell-iex",
                r"(?i)\bIEX\b|Invoke-Expression",
                Severity::Critical,
                "PowerShell Invoke-Expression",
            ),
            (
                "dangerous.powershell-encoded",
                r"(?i)-enc(?:odedcommand)?\b",
                Severity::Critical,
                "PowerShell encoded command",
            ),
            (
                "dangerous.powershell-download",
                r"(?i)DownloadString|DownloadFile|DownloadData",
                Severity::High,
                "PowerShell download cradle",
            ),
            (
                "dangerous.powershell-hidden",
                r"(?i)-w(?:indowstyle)?\s+hidden|-hidden",
                Severity::Medium,
                "Hidden window style",
            ),
            (
                "dangerous.powershell-b64",
                r"(?i)FromBase64String",
                Severity::High,
                "Base64 decode in PowerShell",
            ),
            (
                "dangerous.lolbin-certutil",
                r"(?i)certutil",
                Severity::Medium,
                "certutil (LOLBin)",
            ),
            (
                "dangerous.lolbin-bitsadmin",
                r"(?i)bitsadmin",
                Severity::Medium,
                "bitsadmin (LOLBin)",
            ),
            (
                "dangerous.lolbin-regsvr32",
                r"(?i)regsvr32",
                Severity::Medium,
                "regsvr32 (LOLBin)",
            ),
            (
                "dangerous.lolbin-rundll32",
                r"(?i)rundll32",
                Severity::Medium,
                "rundll32 (LOLBin)",
            ),
            (
                "dangerous.lolbin-mshta",
                r"(?i)mshta",
                Severity::Medium,
                "mshta (LOLBin)",
            ),
            (
                "dangerous.network-fetch",
                r"(?i)\bfetch\s*\(",
                Severity::Low,
                "fetch() call",
            ),
            (
                "dangerous.network-requests",
                r"(?i)requests\.(get|post|put|delete)",
                Severity::Low,
                "requests HTTP call",
            ),
            (
                "dangerous.network-socket",
                r"(?i)\bsocket\.(socket|connect)",
                Severity::Medium,
                "socket usage",
            ),
            (
                "dangerous.fs-chmod",
                r"(?i)\bchmod\b",
                Severity::Low,
                "chmod",
            ),
            (
                "dangerous.fs-rmtree",
                r"(?i)shutil\.rmtree|(?:^|[^A-Za-z0-9_-])rmtree\b",
                Severity::Medium,
                "recursive delete",
            ),
            (
                "dangerous.base64-decode",
                r"(?i)base64\.b64decode|atob\s*\(|Buffer\.from\([^)]*base64",
                Severity::Medium,
                "Base64 decode",
            ),
        ];
        specs
            .iter()
            .filter_map(|(id, pat, sev, msg)| {
                Regex::new(pat).ok().map(|re| Rule {
                    id,
                    re,
                    severity: *sev,
                    message: msg,
                    keep: keep_filter(id),
                })
            })
            .collect()
    })
}

pub fn scan(path: &Path, content: &str) -> Vec<Finding> {
    if is_non_code_path(path) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let path_str = path.display().to_string();
    let has_process_api = mentions_process_api(content);
    for (line_no, line) in content.lines().enumerate() {
        let stripped = strip_comments(line);
        let masked = mask_strings(stripped);
        if masked.trim().is_empty() {
            continue;
        }
        for rule in rules() {
            // Buffer.from(..., 'base64') needs the string argument visible.
            let haystack = if rule.id == "dangerous.base64-decode" {
                stripped
            } else {
                masked.as_str()
            };
            if !rule.re.is_match(haystack) {
                continue;
            }
            if let Some(keep) = rule.keep {
                if !keep(haystack, has_process_api) {
                    continue;
                }
            }
            out.push(Finding {
                id: format!("{}-{}-{}", rule.id, path_str, line_no + 1),
                severity: rule.severity,
                confidence: 0.7,
                rule: rule.id.to_string(),
                category: "dangerous-api".to_string(),
                location: Location {
                    path: path_str.clone(),
                    line: Some(line_no + 1),
                    column: None,
                },
                message: rule.message.to_string(),
                snippet: Some(line.trim().to_string()),
                tags: vec![],
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_hit(path: &str, content: &str) -> Vec<String> {
        scan(Path::new(path), content)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    #[test]
    fn regex_exec_is_not_a_command_call() {
        let content = "const m = /^(?<name>.+)$/u.exec(line);\n";
        assert!(!rules_hit("a.js", content).contains(&"dangerous.exec-call".to_string()));
    }

    #[test]
    fn database_exec_is_not_a_command_call() {
        let content =
            "import Database from \"better-sqlite3\";\ndb.exec(\"PRAGMA query_only=ON\");\n";
        assert!(!rules_hit("a.ts", content).contains(&"dangerous.exec-call".to_string()));
    }

    #[test]
    fn child_process_exec_is_a_command_call() {
        let content = "import { exec } from \"node:child_process\";\n\
                       exec(\"tar -xf \" + path);\n\
                       child_process.exec(cmd);\n";
        assert!(rules_hit("a.js", content).contains(&"dangerous.exec-call".to_string()));
    }

    #[test]
    fn helper_spawn_is_not_a_command_call() {
        let content = "import { spawn } from \"node:child_process\";\n\
                       device.spawn(program);\n\
                       ComputerHelper.spawn({ command });\n";
        assert!(!rules_hit("a.ts", content).contains(&"dangerous.spawn-call".to_string()));
    }

    #[test]
    fn child_process_spawn_is_a_command_call() {
        let content = "import { spawn } from \"node:child_process\";\n\
                       child_process.spawn(cmd, args);\n";
        assert!(rules_hit("a.js", content).contains(&"dangerous.spawn-call".to_string()));
    }

    #[test]
    fn exec_without_process_api_is_ignored() {
        let content = "const token = /x/.exec(line);\n";
        assert!(!rules_hit("a.js", content).contains(&"dangerous.exec-call".to_string()));
    }
}

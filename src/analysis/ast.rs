use crate::types::{Finding, Location, Severity};
use std::collections::BTreeMap;
use std::path::Path;

use super::source::{is_process_receiver, mentions_process_api, trailing_identifier};

const JS_SOURCES: &[&str] = &[
    "process.argv",
    "process.env",
    "process.stdin",
    "req.body",
    "req.query",
    "req.params",
    "req.headers",
    "request.body",
    "request.query",
    "request.params",
    "location.search",
    "location.hash",
    "location.href",
    "document.URL",
    "document.referrer",
    "window.name",
    "Deno.args",
    "Bun.argv",
];

const PY_SOURCES: &[&str] = &[
    "sys.argv",
    "sys.stdin",
    "os.environ",
    "os.getenv",
    "request.args",
    "request.form",
    "request.json",
    "flask.request",
    "input(",
];

/// True when `text` contains `name` as a standalone identifier.
fn mentions(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut from = 0;
    while let Some(index) = text[from..].find(name) {
        let start = from + index;
        let end = start + name.len();
        let before_ok = start == 0
            || !text.as_bytes()[start - 1].is_ascii_alphanumeric()
                && text.as_bytes()[start - 1] != b'_'
                && text.as_bytes()[start - 1] != b'$';
        let after_ok = end == text.len()
            || !text.as_bytes()[end].is_ascii_alphanumeric()
                && text.as_bytes()[end] != b'_'
                && text.as_bytes()[end] != b'$';
        if before_ok && after_ok {
            return true;
        }
        from = start + name.len();
    }
    false
}

fn tainted_by(value: &str, taint: &BTreeMap<String, String>) -> Option<String> {
    taint
        .iter()
        .find(|(name, _)| mentions(value, name))
        .map(|(_, source)| source.clone())
}

fn source_in(value: &str, sources: &[&str]) -> Option<String> {
    sources
        .iter()
        .find(|source| value.contains(**source))
        .map(|source| (*source).to_string())
}

pub fn scan_ast(path: &Path, content: &str) -> Vec<Finding> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "js" | "jsx" | "mjs" | "cjs" => scan_js(path, content, false),
        "ts" | "tsx" => scan_js(path, content, true),
        "py" => scan_python(path, content),
        _ => Vec::new(),
    }
}

fn scan_js(path: &Path, content: &str, typescript: bool) -> Vec<Finding> {
    let mut parser = tree_sitter::Parser::new();
    let lang: tree_sitter::Language = if typescript {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    } else {
        tree_sitter_javascript::LANGUAGE.into()
    };
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(content, None) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let path_str = path.display().to_string();
    let mut taint = BTreeMap::new();
    let has_process_api = mentions_process_api(content);
    walk_js(
        tree.root_node(),
        content,
        &path_str,
        &mut out,
        &mut taint,
        has_process_api,
    );
    out
}

fn js_sink(func: &str, has_process_api: bool) -> Option<&'static str> {
    if matches!(func, "eval" | "Function") {
        return Some("code injection");
    }
    if js_process_call(func, has_process_api) {
        return Some("command injection");
    }
    if func.ends_with(".runInNewContext")
        || func.ends_with(".runInThisContext")
        || func.ends_with(".runInContext")
        || func == "document.write"
    {
        return Some("code injection");
    }
    if func.ends_with(".query")
        || func.ends_with(".execute")
        || func.ends_with(".raw")
        || func.ends_with(".queryRaw")
    {
        return Some("SQL injection");
    }
    None
}

/// Split `a.b.exec` into `(Some("a.b"), "exec")`, and `exec` into `(None, "exec")`.
fn callee_parts(func: &str) -> (Option<&str>, &str) {
    match func.rsplit_once('.') {
        Some((receiver, property)) => (Some(receiver), property),
        None => (None, func),
    }
}

fn receiver_is_process(receiver: &str) -> bool {
    if trailing_identifier(receiver)
        .map(is_process_receiver)
        .unwrap_or(false)
    {
        return true;
    }
    // Handles `require("child_process")` and `getChildProcess()` receivers.
    ["child_process", "childprocess", "execa", "subprocess"]
        .iter()
        .any(|marker| receiver.to_ascii_lowercase().contains(marker))
}

/// True only for calls that actually launch a process. `regex.exec(...)` and
/// `db.exec(...)` are matches/queries, not command execution.
fn js_process_call(func: &str, has_process_api: bool) -> bool {
    const PROCESS_METHODS: &[&str] = &[
        "exec",
        "spawn",
        "execSync",
        "spawnSync",
        "execFile",
        "execFileSync",
        "fork",
    ];
    let (receiver, property) = callee_parts(func);
    if !PROCESS_METHODS.contains(&property) {
        return false;
    }
    match receiver {
        Some(receiver) => receiver_is_process(receiver),
        // A bare `exec(...)` is only interesting when the module is imported.
        None => has_process_api,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_taint(
    out: &mut Vec<Finding>,
    path_str: &str,
    node: tree_sitter::Node,
    content: &str,
    language: &str,
    sink_desc: &str,
    sink: &str,
    source: &str,
) {
    let row = node.start_position().row + 1;
    out.push(Finding {
        id: format!("ast.{}-tainted-sink-{}-{}", language, path_str, row),
        severity: Severity::High,
        confidence: 0.8,
        rule: format!("ast.{}-tainted-sink", language),
        category: "ast".to_string(),
        location: Location {
            path: path_str.to_string(),
            line: Some(row),
            column: Some(node.start_position().column + 1),
        },
        message: format!(
            "AST: user-controlled input '{}' reaches '{}' ({})",
            source, sink, sink_desc
        ),
        snippet: node
            .utf8_text(content.as_bytes())
            .ok()
            .map(|s| s.chars().take(120).collect()),
        tags: vec!["ast".to_string(), language.to_string(), "taint".to_string()],
    });
}

/// Text of the first `max` positional arguments of a call, excluding keyword
/// arguments such as `env=...` / `{ cwd, env }`. This lets us distinguish
/// "user input reaches the command" from "user input is only in options".
fn positional_args_text(call: tree_sitter::Node, content: &str, max: usize) -> Option<String> {
    let args = call.child_by_field_name("arguments")?;
    let mut parts: Vec<String> = Vec::new();
    let mut cursor = args.walk();
    for child in args.children(&mut cursor) {
        if !child.is_named() {
            continue;
        }
        // Python keyword arguments and JS object properties are not argv.
        if matches!(child.kind(), "keyword_argument" | "pair" | "comment") {
            continue;
        }
        if parts.len() >= max {
            break;
        }
        if let Ok(text) = child.utf8_text(content.as_bytes()) {
            parts.push(text.to_string());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

/// True when a call's options object/keyword arguments explicitly enable a
/// shell (`shell=True`, `shell = 1`, `shell: true`). `shell=False` must not
/// be treated as a shell invocation.
fn enables_shell(args: &str) -> bool {
    let compact: String = args
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    compact.contains("shell=true") || compact.contains("shell=1") || compact.contains("shell:true")
}

fn simple_identifier(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn walk_js(
    node: tree_sitter::Node,
    content: &str,
    path_str: &str,
    out: &mut Vec<Finding>,
    taint: &mut BTreeMap<String, String>,
    has_process_api: bool,
) {
    // Propagate taint through simple assignments and direct member writes.
    if matches!(node.kind(), "variable_declarator" | "assignment_expression") {
        let name_field = if node.kind() == "variable_declarator" {
            "name"
        } else {
            "left"
        };
        let value_field = if node.kind() == "variable_declarator" {
            "value"
        } else {
            "right"
        };
        if let (Some(name_node), Some(value_node)) = (
            node.child_by_field_name(name_field),
            node.child_by_field_name(value_field),
        ) {
            let name = name_node.utf8_text(content.as_bytes()).unwrap_or("");
            let value = value_node.utf8_text(content.as_bytes()).unwrap_or("");
            let source = tainted_by(value, taint).or_else(|| source_in(value, JS_SOURCES));
            if let Some(source) = source {
                if simple_identifier(name) {
                    taint.insert(name.to_string(), source.clone());
                }
                if name.ends_with(".innerHTML") || name.ends_with(".outerHTML") {
                    push_taint(
                        out,
                        path_str,
                        node,
                        content,
                        "javascript",
                        "cross-site scripting",
                        name,
                        &source,
                    );
                }
            }
        }
    }

    // Detect call expressions.
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            let func_text = func.utf8_text(content.as_bytes()).unwrap_or("");
            // Only report a process launch when it is actually risky: a bare
            // eval/Function, `shell: true`, or user-controlled arguments.
            // Constant-argv `execFile(bin, [...])` is not a finding.
            let bare_danger = func_text == "eval" || func_text == "Function";
            let args_text = node
                .child_by_field_name("arguments")
                .and_then(|a| a.utf8_text(content.as_bytes()).ok())
                .unwrap_or("");
            let command_text = positional_args_text(node, content, 2).unwrap_or_default();
            let shell_invocation = enables_shell(args_text)
                || func_text == "exec"
                || func_text == "execSync"
                || func_text.ends_with(".exec")
                || func_text.ends_with(".execSync");
            let risky_args = shell_invocation
                || tainted_by(&command_text, taint).is_some()
                || source_in(&command_text, JS_SOURCES).is_some();
            let danger = if bare_danger {
                Some((
                    "ast.js-dangerous-call",
                    format!("AST: dangerous call '{}'", func_text),
                ))
            } else if js_process_call(func_text, has_process_api) && risky_args {
                Some((
                    "ast.js-process-call",
                    format!("AST: process execution '{}'", func_text),
                ))
            } else {
                None
            };
            if let Some((rule, message)) = danger {
                let row = node.start_position().row + 1;
                out.push(Finding {
                    id: format!("{}-{}-{}", rule, path_str, row),
                    severity: Severity::High,
                    confidence: 0.85,
                    rule: rule.to_string(),
                    category: "ast".to_string(),
                    location: Location {
                        path: path_str.to_string(),
                        line: Some(row),
                        column: Some(node.start_position().column + 1),
                    },
                    message,
                    snippet: node
                        .utf8_text(content.as_bytes())
                        .ok()
                        .map(|s| s.chars().take(120).collect()),
                    tags: vec!["ast".to_string(), "javascript".to_string()],
                });
            }
            if let (Some(sink_desc), Some(args)) = (
                js_sink(func_text, has_process_api),
                node.child_by_field_name("arguments"),
            ) {
                // Only user input in command/argv is a sink. Options objects
                // with `env` or `cwd` are not command injection.
                let args_text = positional_args_text(node, content, 2)
                    .or_else(|| {
                        args.utf8_text(content.as_bytes())
                            .ok()
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default();
                if let Some(source) =
                    tainted_by(&args_text, taint).or_else(|| source_in(&args_text, JS_SOURCES))
                {
                    push_taint(
                        out,
                        path_str,
                        node,
                        content,
                        "javascript",
                        sink_desc,
                        func_text,
                        &source,
                    );
                }
            }
            // Note: importing/requiring `child_process` is only a capability,
            // not a vulnerability. Dangerous *calls* are reported above.
        }
    }
    // Recurse.
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_js(child, content, path_str, out, taint, has_process_api);
    }
}

fn scan_python(path: &Path, content: &str) -> Vec<Finding> {
    let mut parser = tree_sitter::Parser::new();
    let lang: tree_sitter::Language = tree_sitter_python::LANGUAGE.into();
    if parser.set_language(&lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(content, None) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let path_str = path.display().to_string();
    let mut taint = BTreeMap::new();
    let has_process_api = mentions_py_process_api(content);
    walk_py(
        tree.root_node(),
        content,
        &path_str,
        &mut out,
        &mut taint,
        has_process_api,
    );
    out
}

/// Whether the file references a Python process-launching API. A bare
/// `system(...)`/`spawn(...)` without one is far more likely a user-defined
/// helper than an OS call.
fn mentions_py_process_api(content: &str) -> bool {
    [
        "os.system",
        "os.popen",
        "os.spawn",
        "subprocess",
        "from os import system",
        "from os import popen",
        "from os import spawn",
        "pty.spawn",
    ]
    .iter()
    .any(|marker| content.contains(marker))
}

/// True only when a Python call actually launches a process or runs code.
/// `server.run(...)`, `asyncio.run(...)`, `platform.system()`,
/// `subprocess.CompletedProcess(...)`, `subprocess.TimeoutExpired(...)`, and
/// Neo4j `session.run(...)` are matches/constructors, not command execution.
fn py_process_call(func: &str, has_process_api: bool) -> bool {
    const PROCESS_METHODS: &[&str] = &[
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "system",
        "popen",
        "spawn",
    ];
    let (receiver, property) = callee_parts(func);
    if !PROCESS_METHODS.contains(&property) {
        return false;
    }
    if receiver.is_none() {
        // Bare helpers must be backed by an actual process import.
        return has_process_api && matches!(property, "system" | "popen" | "spawn");
    }
    // Non-executing subprocess helpers (constructors and result types).
    if let Some(receiver) = receiver {
        if receiver.contains("subprocess") {
            return !matches!(property, "CompletedProcess" | "TimeoutExpired");
        }
    }
    match receiver {
        Some(receiver) => {
            let lower = receiver.to_ascii_lowercase();
            lower == "os"
                || lower == "sp"
                || lower == "_sp"
                || lower.ends_with("_sp")
                || lower.ends_with("subprocess")
        }
        None => false,
    }
}

fn py_sink(func: &str, has_process_api: bool) -> Option<&'static str> {
    if matches!(func, "eval" | "exec" | "compile") {
        return Some("code injection");
    }
    if py_process_call(func, has_process_api) {
        return Some("command injection");
    }
    if func.ends_with("pickle.loads")
        || func.ends_with("yaml.load")
        || func.ends_with("marshal.loads")
    {
        return Some("unsafe deserialization");
    }
    if func.ends_with(".execute")
        || func.ends_with(".executemany")
        || func.ends_with(".executescript")
        || func.ends_with(".raw")
    {
        return Some("SQL injection");
    }
    if func.ends_with("render_template_string") {
        return Some("template injection");
    }
    None
}

fn walk_py(
    node: tree_sitter::Node,
    content: &str,
    path_str: &str,
    out: &mut Vec<Finding>,
    taint: &mut BTreeMap<String, String>,
    has_process_api: bool,
) {
    if matches!(node.kind(), "assignment" | "augmented_assignment") {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let name = left.utf8_text(content.as_bytes()).unwrap_or("");
            let value = right.utf8_text(content.as_bytes()).unwrap_or("");
            if let Some(source) = tainted_by(value, taint).or_else(|| source_in(value, PY_SOURCES))
            {
                if simple_identifier(name) {
                    taint.insert(name.to_string(), source);
                }
            }
        }
    }

    if node.kind() == "call" {
        if let Some(func) = node.child_by_field_name("function") {
            let func_text = func.utf8_text(content.as_bytes()).unwrap_or("");
            // Only report code/process execution when it is actually risky:
            // bare eval/exec, `shell=True`, or actual process imports.
            // `re.compile(...)` and user-defined `system()` helpers are not.
            let code_danger = matches!(func_text, "eval" | "exec");
            let args_text = node
                .child_by_field_name("arguments")
                .and_then(|a| a.utf8_text(content.as_bytes()).ok())
                .unwrap_or("");
            let shell_invocation = enables_shell(args_text)
                || matches!(func_text, "system" | "popen" | "spawn")
                || func_text.ends_with(".system")
                || func_text.ends_with(".popen");
            let process_danger =
                py_process_call(func_text, has_process_api) && shell_invocation;
            let danger = if code_danger {
                Some((
                    "ast.py-dangerous-call",
                    format!("AST: dangerous call '{}'", func_text),
                ))
            } else if process_danger {
                Some((
                    "ast.py-process-call",
                    format!("AST: process execution '{}'", func_text),
                ))
            } else {
                None
            };
            if let Some((rule, message)) = danger {
                let row = node.start_position().row + 1;
                out.push(Finding {
                    id: format!("{}-{}-{}", rule, path_str, row),
                    severity: Severity::High,
                    confidence: 0.85,
                    rule: rule.to_string(),
                    category: "ast".to_string(),
                    location: Location {
                        path: path_str.to_string(),
                        line: Some(row),
                        column: Some(node.start_position().column + 1),
                    },
                    message,
                    snippet: node
                        .utf8_text(content.as_bytes())
                        .ok()
                        .map(|s| s.chars().take(120).collect()),
                    tags: vec!["ast".to_string(), "python".to_string()],
                });
            }
            if let (Some(sink_desc), Some(args)) = (
                py_sink(func_text, has_process_api),
                node.child_by_field_name("arguments"),
            ) {
                // Only user input in the command/argv is a sink. `env=...`,
                // `cwd=...`, and other options are not command injection.
                // List-argv subprocess calls are not shell injection either;
                // only `shell=True` / `os.system` / `os.popen` are.
                let argv_text = positional_args_text(node, content, 1)
                    .or_else(|| {
                        args.utf8_text(content.as_bytes())
                            .ok()
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default();
                let command_injection = sink_desc == "command injection";
                let shell_invocation = enables_shell(args_text)
                    || matches!(func_text, "system" | "popen" | "spawn")
                    || func_text.ends_with(".system")
                    || func_text.ends_with(".popen");
                let relevant = !command_injection || shell_invocation;
                if let (true, Some(source)) = (
                    relevant,
                    tainted_by(&argv_text, taint).or_else(|| source_in(&argv_text, PY_SOURCES)),
                ) {
                    push_taint(
                        out, path_str, node, content, "python", sink_desc, func_text, &source,
                    );
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_py(child, content, path_str, out, taint, has_process_api);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule.as_str()).collect()
    }

    #[test]
    fn js_tainted_input_reaches_eval() {
        let findings = scan_ast(
            Path::new("app.js"),
            "const cmd = process.argv[2];\neval(cmd);\n",
        );
        assert!(rules(&findings).contains(&"ast.javascript-tainted-sink"));
    }

    #[test]
    fn js_taint_propagates_through_assignments() {
        let findings = scan_ast(
            Path::new("app.js"),
            "const a = req.query.q;\nconst b = a;\nchild_process.exec(b);\n",
        );
        assert!(rules(&findings).contains(&"ast.javascript-tainted-sink"));
    }

    #[test]
    fn js_constant_input_is_not_tainted() {
        let findings = scan_ast(Path::new("app.js"), "const cmd = \"ls\";\neval(cmd);\n");
        assert!(!rules(&findings).contains(&"ast.javascript-tainted-sink"));
    }

    #[test]
    fn js_tainted_inner_html_is_flagged() {
        let findings = scan_ast(
            Path::new("app.js"),
            "const value = location.search;\nel.innerHTML = value;\n",
        );
        assert!(rules(&findings).contains(&"ast.javascript-tainted-sink"));
    }

    #[test]
    fn python_tainted_input_reaches_system() {
        let findings = scan_ast(
            Path::new("app.py"),
            "import sys, os\ncmd = sys.argv[1]\nos.system(cmd)\n",
        );
        assert!(rules(&findings).contains(&"ast.python-tainted-sink"));
    }

    #[test]
    fn python_input_reaches_exec() {
        let findings = scan_ast(Path::new("app.py"), "value = input('> ')\nexec(value)\n");
        assert!(rules(&findings).contains(&"ast.python-tainted-sink"));
    }

    #[test]
    fn python_constant_input_is_not_tainted() {
        let findings = scan_ast(Path::new("app.py"), "value = 'ls'\nos.system(value)\n");
        assert!(!rules(&findings).contains(&"ast.python-tainted-sink"));
    }

    #[test]
    fn regex_exec_is_not_a_dangerous_call() {
        let findings = scan_ast(
            Path::new("app.ts"),
            "const boundaries = /^(?<parent>.+)\\/children\\/[^/]+$/u;\n\
             const match = boundaries.exec(text);\n",
        );
        assert!(!rules(&findings).contains(&"ast.js-dangerous-call"));
    }

    #[test]
    fn database_exec_is_not_a_dangerous_call() {
        let findings = scan_ast(
            Path::new("app.ts"),
            "import Database from \"better-sqlite3\";\n\
             const db = new Database(\"file\");\n\
             db.exec(\"PRAGMA query_only=ON\");\n",
        );
        assert!(!rules(&findings).contains(&"ast.js-dangerous-call"));
    }

    #[test]
    fn helper_spawn_is_not_a_dangerous_call() {
        let findings = scan_ast(
            Path::new("app.ts"),
            "import { spawn } from \"node:child_process\";\n\
             device.spawn(program);\n\
             ComputerHelper.spawn({ command });\n",
        );
        assert!(!rules(&findings).contains(&"ast.js-dangerous-call"));
    }

    #[test]
    fn child_process_exec_is_a_dangerous_call() {
        let findings = scan_ast(
            Path::new("app.js"),
            "const { exec } = require(\"node:child_process\");\n\
             child_process.exec(command);\n",
        );
        assert!(rules(&findings).contains(&"ast.js-process-call"));
    }

    #[test]
    fn python_re_compile_is_not_dynamic_compile() {
        let findings = scan_ast(
            Path::new("app.py"),
            "import re\npattern = re.compile(r'[a-z]+')\n",
        );
        assert!(!rules(&findings).contains(&"ast.py-dangerous-call"));
    }

    #[test]
    fn python_shell_false_is_not_a_shell_invocation() {
        let findings = scan_ast(
            Path::new("app.py"),
            "import subprocess\nsubprocess.run(['git', 'status'], shell=False)\n",
        );
        assert!(!rules(&findings).contains(&"ast.py-process-call"));
    }

    #[test]
    fn python_user_defined_system_without_process_import_is_ignored() {
        let findings = scan_ast(
            Path::new("app.py"),
            "def system(command):\n    return command\n\nsystem('hello')\n",
        );
        assert!(!rules(&findings).contains(&"ast.py-process-call"));
    }

    #[test]
    fn javascript_shell_false_is_not_a_shell_invocation() {
        let findings = scan_ast(
            Path::new("app.js"),
            "const { spawn } = require('node:child_process');\n\
             spawn('git', ['status'], { shell: false });\n",
        );
        assert!(!rules(&findings).contains(&"ast.js-process-call"));
    }
}

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

fn deepdive() -> Command {
    Command::cargo_bin("deepdive").unwrap()
}

fn scan_json(path: &std::path::Path) -> Value {
    let output = deepdive()
        .args([
            "scan",
            path.to_str().unwrap(),
            "--format",
            "json",
            "--offline",
        ])
        .output()
        .unwrap();
    serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).unwrap()
}

fn rules(report: &Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn known_false_positives_are_not_reported() {
    let dir = TempDir::new().unwrap();

    // Python: list-argv subprocess calls are not shell injection, even when
    // the child environment is extended.
    std::fs::write(
        dir.path().join("subprocess_argv.py"),
        r#"
import os
import subprocess

subprocess.run(["git", "status"], capture_output=True)
subprocess.run(["git", "diff"], env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
subprocess.Popen(["node", "--version"])
"#,
    )
    .unwrap();

    // JS: importing child_process is a capability, not a vulnerability.
    std::fs::write(
        dir.path().join("child_process_import.js"),
        r#"
const { execFile } = require("child_process");
import { spawn } from "node:child_process";
"#,
    )
    .unwrap();

    // JS: a single character code is a portable path-separator idiom, not
    // obfuscation.
    std::fs::write(
        dir.path().join("portable_path.js"),
        r#"
const sep = String.fromCharCode(92);
console.log(sep);
"#,
    )
    .unwrap();

    // JS: executing a fixed expression with data bound as a value is not code
    // injection.
    std::fs::write(
        dir.path().join("vm_fixed_code.js"),
        r#"
const vm = require("node:vm");
const re = /safe/;
const value = "input";
console.log(vm.runInNewContext("re.test(s)", { re, s: value }));
"#,
    )
    .unwrap();

    // CI: GitHub Actions OIDC permissions are not hardcoded secrets.
    std::fs::write(
        dir.path().join("publish.yml"),
        r#"
jobs:
  publish:
    permissions:
      contents: read
      id-token: write
"#,
    )
    .unwrap();

    let report = scan_json(dir.path());
    let found = rules(&report);
    assert!(
        found.is_empty(),
        "expected no findings for known false positives, got: {found:?}"
    );
}

#[test]
fn true_positives_are_still_reported() {
    let dir = TempDir::new().unwrap();

    std::fs::write(
        dir.path().join("shell_injection.py"),
        r#"
import subprocess
import sys

command = sys.argv[1]
subprocess.run(command, shell=True)
"#,
    )
    .unwrap();

    std::fs::write(
        dir.path().join("code_injection.js"),
        r#"
const input = process.argv[2];
eval(input);
"#,
    )
    .unwrap();

    std::fs::write(
        dir.path().join("aws_key.txt"),
        "aws_key = AKIAQ7F2W9X4T8Z6P5K3",
    )
    .unwrap();

    let report = scan_json(dir.path());
    let found = rules(&report);
    assert!(
        found.iter().any(|r| r == "ast.python-tainted-sink"),
        "expected Python command injection, got: {found:?}"
    );
    assert!(
        found.iter().any(|r| r == "ast.javascript-tainted-sink"),
        "expected JS code injection, got: {found:?}"
    );
    assert!(
        found.iter().any(|r| r == "secrets.aws-access-key"),
        "expected AWS key, got: {found:?}"
    );
    assert!(matches!(
        report["verdict"].as_str().unwrap(),
        "UNSAFE" | "BLOCK"
    ));
}

#[test]
fn docs_and_test_paths_are_downgraded_to_low() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("docs")).unwrap();
    std::fs::write(
        dir.path().join("docs/commands.md"),
        "Run `system(\"ls\")` here.\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("tests")).unwrap();
    std::fs::write(dir.path().join("tests/test_helpers.js"), "eval(input);\n").unwrap();

    let output = deepdive()
        .args(["scan", dir.path().to_str().unwrap(), "--format", "json"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        !stdout.contains("\"severity\": \"High\"") && !stdout.contains("\"severity\":\"High\""),
        "docs/tests should not produce High findings: {stdout}"
    );
}

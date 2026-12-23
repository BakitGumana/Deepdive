use ignore::WalkBuilder;
use std::path::{Path, PathBuf};

/// Directories that contain packages, build artifacts, caches, or version
/// control internals rather than the project's own code. Scanning them
/// produces thousands of findings for code the user did not write and did not
/// ask to audit, so they are skipped by default.
pub const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "bower_components",
    "Pods",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".cache",
    ".nyc_output",
    ".terraform",
    ".dart_tool",
    "coverage",
    "dist",
    "build",
];

fn is_skipped_dir(name: &str) -> bool {
    SKIPPED_DIRS.contains(&name)
}

/// Directories intentionally excluded from a default walk. Reports include
/// this list so an analyst knows what was not inspected.
pub fn skipped_directories() -> &'static [&'static str] {
    SKIPPED_DIRS
}

/// Walk a root directory, respecting .gitignore, returning file paths.
pub fn walk_files(root: &Path, max_size: u64) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false) // scan hidden files too
        .git_ignore(true)
        .git_global(false)
        .filter_entry(|e| {
            // Always keep the explicitly requested root, even if it is named
            // like a skipped directory (e.g. scanning `vendor/` on purpose).
            if e.depth() == 0 {
                return true;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                let name = e.file_name().to_string_lossy();
                return !is_skipped_dir(&name);
            }
            true
        })
        .build();
    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Ok(meta) = path.metadata() {
            if meta.len() > max_size * 1024 * 1024 {
                continue;
            }
        }
        out.push(path.to_path_buf());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_dependency_and_build_directories() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
        std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        std::fs::write(dir.path().join("src/main.js"), "const x = 1;").unwrap();
        std::fs::write(dir.path().join("node_modules/pkg/index.js"), "eval(x);").unwrap();
        std::fs::write(dir.path().join("target/debug/out.js"), "eval(x);").unwrap();

        let files = walk_files(dir.path(), 100);
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("src/main.js"));
    }

    #[test]
    fn explicit_root_is_not_skipped() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("vendor");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("lib.js"), "const x = 1;").unwrap();

        let files = walk_files(&root, 100);
        assert_eq!(files.len(), 1);
    }
}

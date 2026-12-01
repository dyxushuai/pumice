//! Merge-back path security guards: unconditional `.git` hard block and host-RCE warnings.

use serde::{Deserialize, Serialize};

use crate::diff::DiffEntry;
use crate::error::{CasError, Result};
use crate::types::RelPath;

/// Security warning raised when a merge-back diff touches a high-risk host auto-execution surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeSecurityWarning {
    /// Workspace-relative path flagged as high-risk.
    pub path: RelPath,
    /// Human-readable explanation of the host auto-execution risk.
    pub reason: String,
}

/// Return `true` if `path` is `.git`, inside `.git/`, or contains any `.git` segment.
#[must_use]
pub(crate) fn is_blocked_git_path(path: &RelPath) -> bool {
    let raw = path.as_str();
    raw == ".git" || raw.starts_with(".git/") || path.has_git_dir_component()
}

/// Unconditionally reject any path targeting `.git` metadata during merge-back.
///
/// # Errors
///
/// Returns [`CasError::UnsafeMergePath`] on the first blocked `.git` path encountered.
pub(crate) fn ensure_no_unsafe_git_paths<'a>(
    paths: impl IntoIterator<Item = &'a RelPath>,
) -> Result<()> {
    for path in paths {
        if is_blocked_git_path(path) {
            return Err(CasError::UnsafeMergePath {
                path: path.clone(),
                reason: "merge-back into `.git` or `.git/**` is unconditionally forbidden"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

/// Classify a single workspace-relative path against high-risk host auto-execution surfaces.
#[must_use]
pub fn classify_high_risk_path(path: &RelPath) -> Option<MergeSecurityWarning> {
    let raw = path.as_str();
    let file_name = path.file_name();

    let reason = if raw == ".vscode" || raw.starts_with(".vscode/") {
        Some("VS Code configuration (.vscode/**) can trigger automatic tasks or extensions")
    } else if raw == ".cursor" || raw.starts_with(".cursor/") {
        Some("Cursor configuration (.cursor/**) can alter editor rules or tool execution")
    } else if raw == ".claude" || raw.starts_with(".claude/") {
        Some("Claude Code configuration (.claude/**) can alter hooks or local command execution")
    } else if raw == ".github/workflows" || raw.starts_with(".github/workflows/") {
        Some("GitHub Actions workflow (.github/workflows/**) defines CI/CD execution")
    } else if file_name == ".envrc" {
        Some("direnv (.envrc) can execute shell commands automatically on directory entry")
    } else if file_name == "Makefile" {
        Some("Makefile defines build recipes executed by make")
    } else if file_name == "GNUmakefile" {
        Some("GNUmakefile defines build recipes executed by GNU make")
    } else if file_name == "build.rs" {
        Some("Cargo build script (build.rs) runs arbitrary code at compile time")
    } else if file_name == "package.json" {
        Some("package.json can define lifecycle scripts executed during install or build")
    } else if file_name == "pyproject.toml" {
        Some("pyproject.toml can configure Python build backends or hooks executed on build")
    } else if file_name == "Cargo.toml" {
        Some("Cargo.toml configures build scripts, proc-macros, and dependencies")
    } else {
        None
    };

    reason.map(|msg| MergeSecurityWarning {
        path: path.clone(),
        reason: msg.to_owned(),
    })
}

/// Collect deterministic security warnings for every high-risk path touched by `entries`.
#[must_use]
pub fn classify_high_risk_diff(entries: &[DiffEntry]) -> Vec<MergeSecurityWarning> {
    entries
        .iter()
        .filter_map(|entry| classify_high_risk_path(entry.path()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_hard_block_detects_root_nested_and_case_variants() {
        for raw in [
            ".git",
            ".git/hooks/pre-commit",
            ".GIT/config",
            "sub/.git/HEAD",
        ] {
            let p = RelPath::parse(raw).expect("valid relpath");
            assert!(is_blocked_git_path(&p), "expected blocked: {raw}");
        }
        for raw in [".gitignore", ".github/README.md", "src/git_helper.rs"] {
            let p = RelPath::parse(raw).expect("valid relpath");
            assert!(!is_blocked_git_path(&p), "unexpected block: {raw}");
        }
    }

    #[test]
    fn high_risk_classifier_matches_expected_surfaces_and_ignores_normal_files() {
        let risky = [
            ".vscode/tasks.json",
            ".cursor/mcp.json",
            ".claude/settings.json",
            ".github/workflows/ci.yml",
            ".envrc",
            "Makefile",
            "GNUmakefile",
            "build.rs",
            "crates/worker/build.rs",
            "package.json",
            "pyproject.toml",
            "Cargo.toml",
            "crates/worker/Cargo.toml",
        ];
        for raw in risky {
            let p = RelPath::parse(raw).expect("valid relpath");
            assert!(
                classify_high_risk_path(&p).is_some(),
                "expected high-risk warning for {raw}"
            );
        }

        let safe = [
            "src/main.rs",
            "src/lib.rs",
            "README.md",
            ".gitignore",
            ".github/ISSUE_TEMPLATE.md",
            "docs/Makefile.md",
        ];
        for raw in safe {
            let p = RelPath::parse(raw).expect("valid relpath");
            assert!(
                classify_high_risk_path(&p).is_none(),
                "unexpected high-risk warning for {raw}"
            );
        }
    }
}

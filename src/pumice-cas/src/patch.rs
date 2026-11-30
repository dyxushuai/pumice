//! Reviewable Git-compatible unified diff renderer backed by a bounded Myers line diff.

use std::cmp::Ordering;
use std::fmt::Write as _;

use crate::diff::{DiffEntry, TreeDiff};
use crate::error::Result;
use crate::object::FlatEntry;
use crate::store::WorkspaceStore;
use crate::types::RelPath;

/// Configuration for [`WorkspaceStore::render_unified_diff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnifiedDiffOptions {
    /// Number of unchanged context lines around each hunk (default `3`).
    pub context_lines: usize,
    /// Files larger than this byte threshold render as binary/summary diffs (default `1 MiB`).
    pub max_file_bytes: usize,
    /// Files with more lines than this threshold fall back to a replace-all hunk (default `10_000`).
    pub max_lines_per_file: usize,
    /// Maximum Myers edit distance before falling back to a replace-all hunk (default `4_096`).
    pub max_edit_distance: usize,
}

impl Default for UnifiedDiffOptions {
    fn default() -> Self {
        Self {
            context_lines: 3,
            max_file_bytes: 1024 * 1024,
            max_lines_per_file: 10_000,
            max_edit_distance: 4_096,
        }
    }
}

impl WorkspaceStore {
    /// Render a reviewable, Git-compatible unified diff patch for `diff`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CasError::ObjectNotFound`] or [`crate::CasError::CorruptObject`] if any
    /// referenced blob cannot be loaded.
    pub fn render_unified_diff(
        &self,
        diff: &TreeDiff,
        options: &UnifiedDiffOptions,
    ) -> Result<String> {
        let mut out = String::new();
        for item in &diff.entries {
            match item {
                DiffEntry::Added { path, entry } => {
                    self.render_added(&mut out, path, entry, options)?;
                }
                DiffEntry::Deleted { path, previous } => {
                    self.render_deleted(&mut out, path, previous, options)?;
                }
                DiffEntry::Modified {
                    path,
                    previous,
                    current,
                } => {
                    self.render_modified(&mut out, path, previous, current, options)?;
                }
                DiffEntry::TypeChanged {
                    path,
                    previous,
                    current,
                } => {
                    self.render_deleted(&mut out, path, previous, options)?;
                    self.render_added(&mut out, path, current, options)?;
                }
            }
        }
        Ok(out)
    }

    fn render_added(
        &self,
        out: &mut String,
        path: &RelPath,
        entry: &FlatEntry,
        options: &UnifiedDiffOptions,
    ) -> Result<()> {
        let a_path = format_git_path("a/", path);
        let b_path = format_git_path("b/", path);
        match entry {
            FlatEntry::Dir { .. } => Ok(()),
            FlatEntry::File { digest, mode, .. } => {
                let bytes = self.objects().get_blob(*digest)?;
                let _ = writeln!(out, "diff --git {a_path} {b_path}");
                let _ = writeln!(out, "new file mode {}", mode.git_file_mode());
                if is_binary_or_oversized(&bytes, options.max_file_bytes) {
                    let _ = writeln!(out, "Binary files /dev/null and {b_path} differ");
                    return Ok(());
                }
                let text = std::str::from_utf8(&bytes).unwrap_or("");
                let _ = writeln!(out, "--- /dev/null");
                let _ = writeln!(out, "+++ {b_path}");
                write_unified_text_diff(out, "", text, options);
                Ok(())
            }
            FlatEntry::Symlink { target } => {
                let _ = writeln!(out, "diff --git {a_path} {b_path}");
                let _ = writeln!(out, "new file mode 120000");
                let _ = writeln!(out, "--- /dev/null");
                let _ = writeln!(out, "+++ {b_path}");
                let _ = writeln!(out, "@@ -0,0 +1 @@");
                let _ = writeln!(out, "+{target}");
                let _ = writeln!(out, "\\ No newline at end of file");
                Ok(())
            }
        }
    }

    fn render_deleted(
        &self,
        out: &mut String,
        path: &RelPath,
        previous: &FlatEntry,
        options: &UnifiedDiffOptions,
    ) -> Result<()> {
        let a_path = format_git_path("a/", path);
        let b_path = format_git_path("b/", path);
        match previous {
            FlatEntry::Dir { .. } => Ok(()),
            FlatEntry::File { digest, mode, .. } => {
                let bytes = self.objects().get_blob(*digest)?;
                let _ = writeln!(out, "diff --git {a_path} {b_path}");
                let _ = writeln!(out, "deleted file mode {}", mode.git_file_mode());
                if is_binary_or_oversized(&bytes, options.max_file_bytes) {
                    let _ = writeln!(out, "Binary files {a_path} and /dev/null differ");
                    return Ok(());
                }
                let text = std::str::from_utf8(&bytes).unwrap_or("");
                let _ = writeln!(out, "--- {a_path}");
                let _ = writeln!(out, "+++ /dev/null");
                write_unified_text_diff(out, text, "", options);
                Ok(())
            }
            FlatEntry::Symlink { target } => {
                let _ = writeln!(out, "diff --git {a_path} {b_path}");
                let _ = writeln!(out, "deleted file mode 120000");
                let _ = writeln!(out, "--- {a_path}");
                let _ = writeln!(out, "+++ /dev/null");
                let _ = writeln!(out, "@@ -1 +0,0 @@");
                let _ = writeln!(out, "-{target}");
                let _ = writeln!(out, "\\ No newline at end of file");
                Ok(())
            }
        }
    }

    fn render_modified(
        &self,
        out: &mut String,
        path: &RelPath,
        previous: &FlatEntry,
        current: &FlatEntry,
        options: &UnifiedDiffOptions,
    ) -> Result<()> {
        let a_path = format_git_path("a/", path);
        let b_path = format_git_path("b/", path);
        match (previous, current) {
            (
                FlatEntry::File {
                    digest: d1,
                    mode: m1,
                    ..
                },
                FlatEntry::File {
                    digest: d2,
                    mode: m2,
                    ..
                },
            ) => {
                let git_mode_changed = m1.git_file_mode() != m2.git_file_mode();
                if !git_mode_changed && d1 == d2 {
                    return Ok(());
                }
                let _ = writeln!(out, "diff --git {a_path} {b_path}");
                if git_mode_changed {
                    let _ = writeln!(out, "old mode {}", m1.git_file_mode());
                    let _ = writeln!(out, "new mode {}", m2.git_file_mode());
                }
                if d1 == d2 {
                    return Ok(());
                }
                let old_bytes = self.objects().get_blob(*d1)?;
                let new_bytes = self.objects().get_blob(*d2)?;
                if is_binary_or_oversized(&old_bytes, options.max_file_bytes)
                    || is_binary_or_oversized(&new_bytes, options.max_file_bytes)
                {
                    let _ = writeln!(out, "Binary files {a_path} and {b_path} differ");
                    return Ok(());
                }
                let old_text = std::str::from_utf8(&old_bytes).unwrap_or("");
                let new_text = std::str::from_utf8(&new_bytes).unwrap_or("");
                let _ = writeln!(out, "--- {a_path}");
                let _ = writeln!(out, "+++ {b_path}");
                write_unified_text_diff(out, old_text, new_text, options);
                Ok(())
            }
            (FlatEntry::Symlink { target: t1 }, FlatEntry::Symlink { target: t2 }) => {
                let _ = writeln!(out, "diff --git {a_path} {b_path}");
                let _ = writeln!(out, "--- {a_path}");
                let _ = writeln!(out, "+++ {b_path}");
                let _ = writeln!(out, "@@ -1 +1 @@");
                let _ = writeln!(out, "-{t1}");
                let _ = writeln!(out, "\\ No newline at end of file");
                let _ = writeln!(out, "+{t2}");
                let _ = writeln!(out, "\\ No newline at end of file");
                Ok(())
            }
            (FlatEntry::Dir { .. }, FlatEntry::Dir { .. }) => Ok(()),
            _ => Ok(()),
        }
    }
}

/// Format a prefixed Git diff path (`a/<path>` or `b/<path>`), C-quoting when special characters
/// (quotes, backslashes, or control characters) are present.
fn format_git_path(prefix: &str, path: &RelPath) -> String {
    let raw = path.as_str();
    let needs_quoting = raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\');
    if !needs_quoting {
        return format!("{prefix}{raw}");
    }
    let mut quoted = String::with_capacity(prefix.len() + raw.len() + 8);
    quoted.push('"');
    quoted.push_str(prefix);
    for ch in raw.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(quoted, "\\{:03o}", c as u32);
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn is_binary_or_oversized(bytes: &[u8], max_bytes: usize) -> bool {
    if bytes.len() > max_bytes {
        return true;
    }
    let inspect_len = bytes.len().min(8192);
    if bytes[..inspect_len].contains(&0) {
        return true;
    }
    std::str::from_utf8(bytes).is_err()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn split_lines_preserving_newline(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split_inclusive('\n').collect()
}

fn write_unified_text_diff(out: &mut String, old: &str, new: &str, options: &UnifiedDiffOptions) {
    let old_lines = split_lines_preserving_newline(old);
    let new_lines = split_lines_preserving_newline(new);
    if old_lines.is_empty() && new_lines.is_empty() {
        return;
    }

    let ops = if old_lines.len() > options.max_lines_per_file
        || new_lines.len() > options.max_lines_per_file
    {
        replace_all_ops(&old_lines, &new_lines)
    } else {
        myers_diff(&old_lines, &new_lines, options.max_edit_distance)
            .unwrap_or_else(|| replace_all_ops(&old_lines, &new_lines))
    };

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| (!matches!(op, EditOp::Equal(_))).then_some(i))
        .collect();
    if change_indices.is_empty() {
        return;
    }

    let ctx = options.context_lines;
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut hunk_start = change_indices[0].saturating_sub(ctx);
    let mut hunk_end = (change_indices[0] + ctx + 1).min(ops.len());

    for &idx in &change_indices[1..] {
        let next_start = idx.saturating_sub(ctx);
        let next_end = (idx + ctx + 1).min(ops.len());
        if next_start <= hunk_end {
            hunk_end = hunk_end.max(next_end);
        } else {
            hunks.push((hunk_start, hunk_end));
            hunk_start = next_start;
            hunk_end = next_end;
        }
    }
    hunks.push((hunk_start, hunk_end));

    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let (mut oi, mut ni) = (1usize, 1usize);
    for op in &ops {
        old_pos.push(oi);
        new_pos.push(ni);
        match op {
            EditOp::Equal(_) => {
                oi += 1;
                ni += 1;
            }
            EditOp::Delete(_) => oi += 1,
            EditOp::Insert(_) => ni += 1,
        }
    }
    old_pos.push(oi);
    new_pos.push(ni);

    for (start, end) in hunks {
        let old_count = ops[start..end]
            .iter()
            .filter(|op| matches!(op, EditOp::Equal(_) | EditOp::Delete(_)))
            .count();
        let new_count = ops[start..end]
            .iter()
            .filter(|op| matches!(op, EditOp::Equal(_) | EditOp::Insert(_)))
            .count();
        let old_start = if old_count == 0 {
            old_pos[start].saturating_sub(1)
        } else {
            old_pos[start]
        };
        let new_start = if new_count == 0 {
            new_pos[start].saturating_sub(1)
        } else {
            new_pos[start]
        };

        let _ = writeln!(
            out,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );
        for op in &ops[start..end] {
            let (prefix, line) = match op {
                EditOp::Equal(l) => (' ', *l),
                EditOp::Delete(l) => ('-', *l),
                EditOp::Insert(l) => ('+', *l),
            };
            out.push(prefix);
            out.push_str(line);
            if !line.ends_with('\n') {
                out.push('\n');
                out.push_str("\\ No newline at end of file\n");
            }
        }
    }
}

fn replace_all_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<EditOp<'a>> {
    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    ops.extend(old_lines.iter().copied().map(EditOp::Delete));
    ops.extend(new_lines.iter().copied().map(EditOp::Insert));
    ops
}

fn myers_diff<'a>(old: &[&'a str], new: &[&'a str], max_d: usize) -> Option<Vec<EditOp<'a>>> {
    if max_d == 0 {
        return (old == new).then(|| old.iter().copied().map(EditOp::Equal).collect());
    }
    let n = old.len();
    let m = new.len();
    let max_steps = (n + m).min(max_d);
    let offset = max_steps;
    let width = 2 * max_steps + 1;
    let mut v = vec![0usize; width];
    let mut trace: Vec<Vec<usize>> = Vec::new();

    'outer: for d in 0..=max_steps {
        trace.push(v.clone());
        let mut k = -(isize::try_from(d).ok()?);
        let d_isize = isize::try_from(d).ok()?;
        while k <= d_isize {
            let k_idx = usize::try_from(k + isize::try_from(offset).ok()?).ok()?;
            let mut x = if d == 0 {
                0
            } else if k == -d_isize || (k != d_isize && v[k_idx - 1] < v[k_idx + 1]) {
                v[k_idx + 1]
            } else {
                v[k_idx - 1] + 1
            };
            let mut y = usize::try_from(isize::try_from(x).ok()? - k).ok()?;
            while x < n && y < m && old[x] == new[y] {
                x += 1;
                y += 1;
            }
            v[k_idx] = x;
            if x >= n && y >= m {
                break 'outer;
            }
            k += 2;
        }
        if d == max_steps {
            return None;
        }
    }

    let mut ops = Vec::new();
    let mut x = n;
    let mut y = m;
    let offset_i = isize::try_from(offset).ok()?;

    for d in (0..trace.len()).rev() {
        let v_prev = &trace[d];
        let k = isize::try_from(x).ok()? - isize::try_from(y).ok()?;
        let d_i = isize::try_from(d).ok()?;
        let k_idx = usize::try_from(k + offset_i).ok()?;

        if d == 0 {
            while x > 0 && y > 0 {
                x -= 1;
                y -= 1;
                ops.push(EditOp::Equal(old[x]));
            }
            break;
        }

        let prev_k = if k == -d_i || (k != d_i && v_prev[k_idx - 1] < v_prev[k_idx + 1]) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = v_prev[usize::try_from(prev_k + offset_i).ok()?];
        let prev_y = usize::try_from(isize::try_from(prev_x).ok()? - prev_k).ok()?;

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            ops.push(EditOp::Equal(old[x]));
        }

        match x.cmp(&prev_x) {
            Ordering::Greater => {
                x -= 1;
                ops.push(EditOp::Delete(old[x]));
            }
            Ordering::Equal => {
                y -= 1;
                ops.push(EditOp::Insert(new[y]));
            }
            Ordering::Less => return None,
        }
    }

    ops.reverse();
    Some(ops)
}

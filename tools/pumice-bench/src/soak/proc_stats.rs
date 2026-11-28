//! `/proc` file-descriptor, RSS/PSS, and zombie descendant inspection helpers for soak mode.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::gates::{SmapsRollup, read_smaps_rollup};

pub(super) const FD_SETTLE_TIMEOUT: Duration = Duration::from_secs(8);
const FD_SETTLE_STEP: Duration = Duration::from_millis(150);
const FD_SETTLE_STREAK: usize = 3;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct ProcResourceSnapshot {
    pub open_fds: usize,
    pub rss_kib: u64,
    pub pss_kib: u64,
    pub shared_clean_kib: u64,
    pub private_dirty_kib: u64,
    pub zombie_processes: usize,
    pub child_processes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LeakedFdInfo {
    pub fd: String,
    pub target: String,
}

/// Snapshot all open file descriptors (`fd_name -> read_link target`) for `pid`.
pub(crate) fn snapshot_fd_targets(pid: u32) -> Result<BTreeMap<String, String>> {
    let fd_dir = format!("/proc/{pid}/fd");
    let entries = std::fs::read_dir(&fd_dir).with_context(|| format!("failed reading {fd_dir}"))?;
    let mut map = BTreeMap::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let target = std::fs::read_link(entry.path())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<closed>".to_owned());
        map.insert(name, target);
    }
    Ok(map)
}

/// Count currently open file descriptors for `pid`.
pub(crate) fn count_open_fds(pid: u32) -> Result<usize> {
    let fd_dir = format!("/proc/{pid}/fd");
    let entries = std::fs::read_dir(&fd_dir).with_context(|| format!("failed reading {fd_dir}"))?;
    Ok(entries.filter_map(Result::ok).count())
}

/// Return FD entries present in `after` that were absent or changed from `before`.
pub(crate) fn diff_fd_targets(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<LeakedFdInfo> {
    let mut leaks = Vec::new();
    for (fd, target) in after {
        if before.get(fd) != Some(target) {
            leaks.push(LeakedFdInfo {
                fd: fd.clone(),
                target: target.clone(),
            });
        }
    }
    leaks
}

/// Parse `(state, ppid)` from a `/proc/<pid>/stat` line.
pub(crate) fn parse_proc_stat_state_and_ppid(stat_line: &str) -> Result<(char, u32)> {
    let rparen = stat_line
        .rfind(')')
        .context("malformed /proc/<pid>/stat line (missing ')')")?;
    let after = stat_line
        .get(rparen + 1..)
        .context("malformed /proc/<pid>/stat tail")?
        .trim_start();
    let mut fields = after.split_whitespace();
    let state_str = fields.next().context("missing process state")?;
    let state = state_str.chars().next().context("empty process state")?;
    let ppid: u32 = fields
        .next()
        .context("missing ppid field")?
        .parse()
        .context("invalid ppid field")?;
    Ok((state, ppid))
}

/// Collect zombie `(pid, ppid)` pairs among descendants of `root_pids` from `/proc`.
pub(crate) fn find_zombie_descendants(root_pids: &[u32]) -> Result<Vec<(u32, u32)>> {
    let entries = read_proc_stat_table()?;
    Ok(collect_zombie_descendants_from_table(root_pids, &entries))
}

fn read_proc_stat_table() -> Result<Vec<(u32, u32, char)>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir("/proc").context("failed reading /proc")? {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let stat_path = entry.path().join("stat");
        let Ok(raw) = std::fs::read_to_string(&stat_path) else {
            continue;
        };
        if let Ok((state, ppid)) = parse_proc_stat_state_and_ppid(&raw) {
            entries.push((pid, ppid, state));
        }
    }
    Ok(entries)
}

/// Count direct child processes of `parent_pid` from `/proc`.
pub(crate) fn count_direct_children(parent_pid: u32) -> Result<usize> {
    let entries = read_proc_stat_table()?;
    Ok(entries
        .into_iter()
        .filter(|&(_, ppid, _)| ppid == parent_pid)
        .count())
}

pub(super) fn collect_zombie_descendants_from_table(
    root_pids: &[u32],
    entries: &[(u32, u32, char)],
) -> Vec<(u32, u32)> {
    let mut children_by_ppid: HashMap<u32, Vec<(u32, char)>> = HashMap::new();
    for &(pid, ppid, state) in entries {
        children_by_ppid.entry(ppid).or_default().push((pid, state));
    }

    let mut visited: HashSet<u32> = root_pids.iter().copied().collect();
    let mut queue: Vec<u32> = root_pids.to_vec();
    let mut zombies = Vec::new();

    while let Some(parent) = queue.pop() {
        if let Some(children) = children_by_ppid.get(&parent) {
            for &(child_pid, state) in children {
                if state == 'Z' {
                    zombies.push((child_pid, parent));
                }
                if visited.insert(child_pid) {
                    queue.push(child_pid);
                }
            }
        }
    }
    zombies.sort_unstable();
    zombies
}

pub(super) fn signed_delta_usize(after: usize, before: usize) -> isize {
    if after >= before {
        isize::try_from(after - before).unwrap_or(isize::MAX)
    } else {
        -isize::try_from(before - after).unwrap_or(isize::MAX)
    }
}

pub(super) fn signed_delta_u64(after: u64, before: u64) -> i64 {
    if after >= before {
        i64::try_from(after - before).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(before - after).unwrap_or(i64::MAX)
    }
}

pub(super) fn sample_proc_resources(
    pumiced_pid: u32,
    root_pids: &[u32],
) -> Result<ProcResourceSnapshot> {
    let open_fds = count_open_fds(pumiced_pid)?;
    let SmapsRollup {
        rss_kib,
        pss_kib,
        shared_clean_kib,
        private_dirty_kib,
    } = read_smaps_rollup(pumiced_pid)?;
    let entries = read_proc_stat_table()?;
    let zombie_processes = collect_zombie_descendants_from_table(root_pids, &entries).len();
    let child_processes = entries
        .iter()
        .filter(|&&(_, ppid, _)| ppid == pumiced_pid)
        .count();
    Ok(ProcResourceSnapshot {
        open_fds,
        rss_kib,
        pss_kib,
        shared_clean_kib,
        private_dirty_kib,
        zombie_processes,
        child_processes,
    })
}

pub(super) async fn wait_for_proc_settle(pid: u32, timeout: Duration) -> Result<usize> {
    tokio::time::sleep(Duration::from_millis(200)).await;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut prev = (count_open_fds(pid)?, count_direct_children(pid)?);
    let mut stable_streak = 0usize;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Ok(prev.0);
        }
        tokio::time::sleep(FD_SETTLE_STEP).await;
        let cur = (count_open_fds(pid)?, count_direct_children(pid)?);
        if cur == prev {
            stable_streak += 1;
            if stable_streak >= FD_SETTLE_STREAK {
                return Ok(cur.0);
            }
        } else {
            stable_streak = 0;
            prev = cur;
        }
    }
}

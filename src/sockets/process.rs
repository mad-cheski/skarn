//! Finds which process holds a socket, from the open files in `/proc`.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    path::Path,
};

use anyhow::{Context, Result};

/// Size of a process name in the kernel.
const NAME_BYTES: usize = 16;
/// Some sockets belong to the kernel and never have a process.
const ATTEMPTS: u8 = 3;
/// A socket can move to another process, so the owners are searched again after this many
/// calls.
const CALLS_BEFORE_FULL_SEARCH: u32 = 30;
const INIT_PID: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Process {
    /// UTF-8, filled with zeros.
    name: [u8; NAME_BYTES],
    pid: u32,
}

impl Process {
    pub(crate) fn new(pid: u32, name: &str) -> Self {
        let mut bytes = [0; NAME_BYTES];
        let mut length = 0;
        for character in name.chars() {
            // A process chooses its name, which must not control the terminal.
            let character = if character.is_control() {
                '?'
            } else {
                character
            };
            let end = length + character.len_utf8();
            if end > NAME_BYTES {
                break;
            }
            character.encode_utf8(&mut bytes[length..end]);
            length = end;
        }
        Self { name: bytes, pid }
    }

    pub(crate) fn name(&self) -> &str {
        let length = self.name.iter().position(|&byte| byte == 0);
        std::str::from_utf8(&self.name[..length.unwrap_or(NAME_BYTES)]).unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
}

impl fmt::Display for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name(), self.pid)
    }
}

#[derive(Default)]
pub(super) struct ProcessFinder {
    found: HashMap<u32, Process>,
    failed: HashMap<u32, u8>,
    calls: u32,
}

impl ProcessFinder {
    /// Returns the process of each socket inode. Searches every process, but only when there is a
    /// new socket.
    pub(super) fn find(&mut self, inodes: &HashSet<u32>) -> Result<&HashMap<u32, Process>> {
        self.calls += 1;
        if self.calls.is_multiple_of(CALLS_BEFORE_FULL_SEARCH) {
            self.found.clear();
            self.failed.clear();
        }
        self.found.retain(|inode, _| inodes.contains(inode));
        self.failed.retain(|inode, _| inodes.contains(inode));
        let pending: HashSet<_> = inodes
            .iter()
            .copied()
            .filter(|inode| {
                !self.found.contains_key(inode)
                    && self.failed.get(inode).is_none_or(|&count| count < ATTEMPTS)
            })
            .collect();
        if !pending.is_empty() {
            for inode in search(Path::new("/proc"), pending, &mut self.found)? {
                *self.failed.entry(inode).or_default() += 1;
            }
        }
        Ok(&self.found)
    }
}

/// Moves the inodes that have a process to `found`, and returns the others.
fn search(
    proc: &Path,
    mut pending: HashSet<u32>,
    found: &mut HashMap<u32, Process>,
) -> Result<HashSet<u32>> {
    let entries = fs::read_dir(proc).context("Failed to read the processes")?;
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    // Processes can share a socket, and the first one is usually the parent. systemd keeps
    // the sockets of the services that it starts on demand, so it comes last.
    pids.sort_unstable_by_key(|&pid| (pid == INIT_PID, pid));
    for pid in pids {
        if pending.is_empty() {
            break;
        }
        let directory = proc.join(pid.to_string());
        // The process can end at any time.
        let Ok(files) = fs::read_dir(directory.join("fd")) else {
            continue;
        };
        let mut process = None;
        for file in files.flatten() {
            let Some(inode) = fs::read_link(file.path())
                .ok()
                .and_then(|target| socket_inode(target.to_str()?))
                .filter(|inode| pending.remove(inode))
            else {
                continue;
            };
            let process = *process.get_or_insert_with(|| {
                let name = fs::read(directory.join("comm")).unwrap_or_default();
                Process::new(pid, String::from_utf8_lossy(&name).trim_end_matches('\n'))
            });
            found.insert(inode, process);
        }
    }
    Ok(pending)
}

/// Reads the inode from a link such as `socket:[1234]`.
fn socket_inode(target: &str) -> Option<u32> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn keeps_a_name_safe_and_short() {
        for (name, expected) in [
            ("firefox", "firefox"),
            ("\x1b[2Jevil", "?[2Jevil"),
            ("1234567890123456789", "1234567890123456"),
            ("ééééééééé", "éééééééé"),
        ] {
            assert_eq!(Process::new(1, name).name(), expected);
        }
        assert_eq!(Process::new(42, "sshd").to_string(), "sshd (42)");
    }

    #[test]
    fn prefers_the_parent_and_leaves_systemd_for_last() -> Result<()> {
        let proc = std::env::temp_dir().join(format!("skarn-proc-{}", std::process::id()));
        for (pid, name, sockets) in [
            (1, "systemd", &[10, 30][..]),
            (200, "nginx", &[10, 20]),
            (201, "worker", &[20, 40]),
        ] {
            let directory = proc.join(pid.to_string());
            fs::create_dir_all(directory.join("fd"))?;
            fs::write(directory.join("comm"), format!("{name}\n"))?;
            for inode in sockets {
                symlink(
                    format!("socket:[{inode}]"),
                    directory.join(format!("fd/{inode}")),
                )?;
            }
            symlink("/dev/null", directory.join("fd/0"))?;
        }
        let mut found = HashMap::new();
        let result = search(&proc, [10, 20, 30, 50].into(), &mut found);
        fs::remove_dir_all(&proc)?;
        assert_eq!(result?, [50].into());
        let nginx = Process::new(200, "nginx");
        let systemd = Process::new(1, "systemd");
        assert_eq!(found, [(10, nginx), (20, nginx), (30, systemd)].into());
        Ok(())
    }

    #[test]
    fn reads_only_socket_links() {
        assert_eq!(socket_inode("socket:[1234]"), Some(1234));
        for target in ["pipe:[1234]", "/dev/null", "socket:[]", "socket:[12"] {
            assert_eq!(socket_inode(target), None);
        }
    }
}

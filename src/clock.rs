use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local, TimeZone};
use serde::{Deserialize, Deserializer, Serialize};

pub const MAX_CLOCK_ENTRIES: usize = 64;

/// Compact sorted vector clock: list of (device_short_u64, monotonic_counter).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VersionVector {
    pub counters: Vec<(u64, u64)>,
}

impl<'de> Deserialize<'de> for VersionVector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            counters: Vec<(u64, u64)>,
        }
        let raw = Raw::deserialize(deserializer)?;
        if raw.counters.len() > MAX_CLOCK_ENTRIES {
            return Err(serde::de::Error::custom("version vector exceeds max entries"));
        }
        Ok(Self::from_normalized(raw.counters))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockOrder {
    Equal,
    Greater,
    Less,
    Concurrent,
}

impl VersionVector {
    pub fn new() -> Self {
        Self {
            counters: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.counters.is_empty()
    }

    pub fn get(&self, device: u64) -> u64 {
        self.counters
            .binary_search_by_key(&device, |&(d, _)| d)
            .map(|idx| self.counters[idx].1)
            .unwrap_or(0)
    }

    /// Set `device`'s counter to at least `new_counter` (strictly monotonic per folder).
    pub fn update(&mut self, device: u64, new_counter: u64) {
        match self.counters.binary_search_by_key(&device, |&(d, _)| d) {
            Ok(idx) => {
                if new_counter > self.counters[idx].1 {
                    self.counters[idx].1 = new_counter;
                } else {
                    self.counters[idx].1 = self.counters[idx].1.saturating_add(1);
                }
            }
            Err(idx) => {
                self.counters.insert(idx, (device, new_counter.max(1)));
            }
        }
    }

    pub fn from_normalized(mut counters: Vec<(u64, u64)>) -> Self {
        counters.sort_unstable_by_key(|&(d, _)| d);
        let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(counters.len());
        for (d, c) in counters {
            if let Some(last) = deduped.last_mut()
                && last.0 == d
            {
                last.1 = last.1.max(c);
            } else {
                deduped.push((d, c));
            }
        }
        Self { counters: deduped }
    }

    /// Merge component-wise maximum of two vector clocks.
    pub fn merge(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.counters.len().max(other.counters.len()));
        let mut i = 0;
        let mut j = 0;
        while i < self.counters.len() && j < other.counters.len() {
            let (d1, c1) = self.counters[i];
            let (d2, c2) = other.counters[j];
            match d1.cmp(&d2) {
                Ordering::Less => {
                    out.push((d1, c1));
                    i += 1;
                }
                Ordering::Greater => {
                    out.push((d2, c2));
                    j += 1;
                }
                Ordering::Equal => {
                    out.push((d1, c1.max(c2)));
                    i += 1;
                    j += 1;
                }
            }
        }
        out.extend_from_slice(&self.counters[i..]);
        out.extend_from_slice(&other.counters[j..]);
        Self { counters: out }
    }

    pub fn compare(&self, other: &Self) -> ClockOrder {
        let mut self_greater = false;
        let mut other_greater = false;
        let mut i = 0;
        let mut j = 0;
        while i < self.counters.len() || j < other.counters.len() {
            let (c1, c2) = if i < self.counters.len() && j < other.counters.len() {
                let (d1, v1) = self.counters[i];
                let (d2, v2) = other.counters[j];
                match d1.cmp(&d2) {
                    Ordering::Less => {
                        i += 1;
                        (v1, 0)
                    }
                    Ordering::Greater => {
                        j += 1;
                        (0, v2)
                    }
                    Ordering::Equal => {
                        i += 1;
                        j += 1;
                        (v1, v2)
                    }
                }
            } else if i < self.counters.len() {
                let v1 = self.counters[i].1;
                i += 1;
                (v1, 0)
            } else {
                let v2 = other.counters[j].1;
                j += 1;
                (0, v2)
            };

            if c1 > c2 {
                self_greater = true;
            } else if c2 > c1 {
                other_greater = true;
            }
            if self_greater && other_greater {
                return ClockOrder::Concurrent;
            }
        }

        match (self_greater, other_greater) {
            (false, false) => ClockOrder::Equal,
            (true, false) => ClockOrder::Greater,
            (false, true) => ClockOrder::Less,
            (true, true) => ClockOrder::Concurrent,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.counters.len() * 16);
        for &(d, c) in &self.counters {
            out.extend_from_slice(&d.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut counters = Vec::with_capacity((bytes.len() / 16).min(MAX_CLOCK_ENTRIES));
        for chunk in bytes.chunks_exact(16).take(MAX_CLOCK_ENTRIES) {
            let d = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let c = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            counters.push((d, c));
        }
        Self::from_normalized(counters)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictSide {
    LocalWins,
    RemoteWins,
}

#[derive(Debug, Clone, Copy)]
pub struct ConflictCandidate<'a> {
    pub deleted: bool,
    pub mtime_ns: i64,
    pub modified_by: u64,
    pub hash: &'a [u8; 32],
}

/// Strict total order on two concurrent versions, matching Syncthing's semantics:
/// 1. Non-deleted ALWAYS beats deleted (never silently lose a concurrently edited file).
/// 2. Newer mtime_ns beats older mtime_ns.
/// 3. Larger modified_by device ID tiebreaker.
/// 4. Larger content hash final tiebreaker.
pub fn resolve_conflict(local: ConflictCandidate<'_>, remote: ConflictCandidate<'_>) -> ConflictSide {
    match (local.deleted, remote.deleted) {
        (false, true) => return ConflictSide::LocalWins,
        (true, false) => return ConflictSide::RemoteWins,
        _ => {}
    }
    match local.mtime_ns.cmp(&remote.mtime_ns) {
        Ordering::Greater => return ConflictSide::LocalWins,
        Ordering::Less => return ConflictSide::RemoteWins,
        Ordering::Equal => {}
    }
    match local.modified_by.cmp(&remote.modified_by) {
        Ordering::Greater => return ConflictSide::LocalWins,
        Ordering::Less => return ConflictSide::RemoteWins,
        Ordering::Equal => {}
    }
    if local.hash >= remote.hash {
        ConflictSide::LocalWins
    } else {
        ConflictSide::RemoteWins
    }
}

/// Format a Syncthing-compatible conflict filename:
/// `dir/stem.sync-conflict-YYYYMMDD-HHMMSS-SHORTID.ext`
/// or `dir/name.sync-conflict-YYYYMMDD-HHMMSS-SHORTID` if no extension or dotfile.
pub fn conflict_name(rel_path: &str, mtime_ns: i64, short_device_id: &str) -> String {
    let secs = mtime_ns.div_euclid(1_000_000_000);
    let dt: DateTime<Local> = Local
        .timestamp_opt(secs, 0)
        .single()
        .unwrap_or_else(Local::now);
    let stamp = dt.format("%Y%m%d-%H%M%S");
    let tag = format!("sync-conflict-{stamp}-{short_device_id}");

    let path = Path::new(rel_path);
    let parent = path.parent().and_then(|p| {
        let s = p.to_string_lossy();
        if s.is_empty() { None } else { Some(s) }
    });
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();

    let conflict_file = match split_stem_ext(&file_name) {
        Some((stem, ext)) => format!("{stem}.{tag}.{ext}"),
        None => format!("{file_name}.{tag}"),
    };

    match parent {
        Some(p) => format!("{p}/{conflict_file}"),
        None => conflict_file,
    }
}

/// Check if a file name already looks like a Syncthing conflict copy.
pub fn is_conflict_file(name: &str) -> bool {
    name.contains(".sync-conflict-")
}

/// Count existing conflict copies in the same directory for `rel_path`.
pub fn count_existing_conflicts(folder_root: &Path, rel_path: &str) -> usize {
    let full = folder_root.join(rel_path);
    let Some(parent) = full.parent() else {
        return 0;
    };
    let Some(file_name) = full.file_name().map(|s| s.to_string_lossy()) else {
        return 0;
    };
    let (prefix, suffix) = match split_stem_ext(&file_name) {
        Some((stem, ext)) => (format!("{stem}.sync-conflict-"), format!(".{ext}")),
        None => (format!("{file_name}.sync-conflict-"), String::new()),
    };

    let Ok(entries) = std::fs::read_dir(parent) else {
        return 0;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with(&prefix) && s.ends_with(&suffix)
        })
        .count()
}

/// Pick a non-colliding conflict path on disk if the exact timestamped conflict name already exists.
pub fn unique_conflict_path(folder_root: &Path, rel_path: &str, mtime_ns: i64, short_id: &str) -> PathBuf {
    let base = conflict_name(rel_path, mtime_ns, short_id);
    let candidate = folder_root.join(&base);
    if !candidate.exists() {
        return candidate;
    }
    for n in 1..1000u32 {
        let p = Path::new(&base);
        let file_name = p.file_name().unwrap().to_string_lossy();
        let alt = match split_stem_ext(&file_name) {
            Some((stem, ext)) => format!("{stem}-{n}.{ext}"),
            None => format!("{file_name}-{n}"),
        };
        let full = match p.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => folder_root.join(dir).join(alt),
            _ => folder_root.join(alt),
        };
        if !full.exists() {
            return full;
        }
    }
    candidate
}

pub(crate) fn split_stem_ext(file_name: &str) -> Option<(&str, &str)> {
    // Dotfiles like ".env" have no extension.
    let dot = file_name.rfind('.')?;
    if dot == 0 || dot == file_name.len() - 1 {
        return None;
    }
    Some((&file_name[..dot], &file_name[dot + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_clock_ordering_and_merge() {
        let mut a = VersionVector::new();
        a.update(1, 1);
        let mut b = a.clone();
        b.update(2, 1);
        assert_eq!(a.compare(&b), ClockOrder::Less);
        assert_eq!(b.compare(&a), ClockOrder::Greater);

        a.update(1, 2);
        assert_eq!(a.compare(&b), ClockOrder::Concurrent);
        assert_eq!(b.compare(&a), ClockOrder::Concurrent);

        let m = a.merge(&b);
        assert_eq!(m.compare(&a), ClockOrder::Greater);
        assert_eq!(m.compare(&b), ClockOrder::Greater);
        assert_eq!(VersionVector::from_bytes(&m.to_bytes()), m);
    }

    #[test]
    fn conflict_resolution_symmetry_and_delete_safety() {
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        // Live always beats delete even if delete has newer mtime.
        let live = ConflictCandidate {
            deleted: false,
            mtime_ns: 100,
            modified_by: 1,
            hash: &h1,
        };
        let del = ConflictCandidate {
            deleted: true,
            mtime_ns: 999,
            modified_by: 2,
            hash: &h2,
        };
        assert_eq!(resolve_conflict(live, del), ConflictSide::LocalWins);
        assert_eq!(resolve_conflict(del, live), ConflictSide::RemoteWins);

        // Newer mtime wins, symmetric across nodes.
        let newer = ConflictCandidate {
            deleted: false,
            mtime_ns: 200,
            modified_by: 1,
            hash: &h1,
        };
        let older = ConflictCandidate {
            deleted: false,
            mtime_ns: 100,
            modified_by: 2,
            hash: &h2,
        };
        assert_eq!(resolve_conflict(newer, older), ConflictSide::LocalWins);
        assert_eq!(resolve_conflict(older, newer), ConflictSide::RemoteWins);
    }

    #[test]
    fn conflict_filename_matches_syncthing_format() {
        let name = conflict_name("docs/notes.md", 1_760_000_000_000_000_000, "AAAAAAA");
        assert!(name.starts_with("docs/notes.sync-conflict-"));
        assert!(name.ends_with("-AAAAAAA.md"));

        let dotfile = conflict_name(".env", 1_760_000_000_000_000_000, "BBBBBBB");
        assert!(dotfile.starts_with(".env.sync-conflict-"));
        assert!(dotfile.ends_with("-BBBBBBB"));
    }
}

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use rand::Rng;
use walkdir::WalkDir;

use crate::clock::split_stem_ext;
use crate::hasher::open_regular_file_nofollow;

#[derive(Debug, Clone)]
pub struct StaggeredConfig {
    pub enabled: bool,
    /// Path to versions directory. If None/empty, uses `<folder_root>/.stversions`.
    pub fs_path: Option<PathBuf>,
    /// Maximum age in seconds (`0` = keep forever).
    pub max_age_s: u64,
    /// Cleanup interval in seconds (`0` = disabled).
    pub cleanup_interval_s: u64,
}

impl Default for StaggeredConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fs_path: None,
            max_age_s: 31_536_000,
            cleanup_interval_s: 3600,
        }
    }
}

impl StaggeredConfig {
    pub fn versions_dir(&self, folder_root: &Path) -> PathBuf {
        match &self.fs_path {
            Some(p) if !p.as_os_str().is_empty() => p.clone(),
            _ => folder_root.join(".stversions"),
        }
    }
}

/// Archive an existing local file into the staggered versions directory before overwriting
/// or deleting it, using exact Syncthing naming: `<stem>~YYYYMMDD-HHMMSS.<ext>`.
pub fn archive_file(
    cfg: &StaggeredConfig,
    folder_root: &Path,
    rel_path: &str,
) -> std::io::Result<Option<PathBuf>> {
    if !cfg.enabled {
        return Ok(None);
    }
    let src = folder_root.join(rel_path);
    let meta = match fs::symlink_metadata(&src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() {
        return Ok(None);
    }

    let versions_root = cfg.versions_dir(folder_root);
    // Reject symlink ancestors inside either the sync root or the versions tree,
    // AND reject `versions_root` itself being a symlink!
    ensure_no_symlink_ancestors(folder_root, rel_path)?;
    ensure_not_symlink(&versions_root)?;

    let now = Local::now();
    let stamp = now.format("%Y%m%d-%H%M%S").to_string();

    let rel = Path::new(rel_path);
    let file_name = rel
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let versioned_name = match split_stem_ext(&file_name) {
        Some((stem, ext)) => format!("{stem}~{stamp}.{ext}"),
        None => format!("{file_name}~{stamp}"),
    };

    fs::create_dir_all(&versions_root)?;
    ensure_not_symlink(&versions_root)?;
    // Pass full `rel_path` (not `rel.parent()`) so every parent directory up to AND INCLUDING
    // `dst_dir` is checked for symlinks!
    ensure_no_symlink_ancestors(&versions_root, rel_path)?;
    let dst_dir = match rel.parent() {
        Some(p) if !p.as_os_str().is_empty() => versions_root.join(p),
        _ => versions_root.clone(),
    };
    fs::create_dir_all(&dst_dir)?;
    ensure_not_symlink(&dst_dir)?;
    let dst = dst_dir.join(versioned_name);

    // Try fast atomic rename first; fall back to O_NOFOLLOW copy -> O_CREAT|O_EXCL temp -> rename
    // ONLY on cross-device rename errors (EXDEV).
    match fs::rename(&src, &dst) {
        Ok(()) => Ok(Some(dst)),
        Err(e) if is_cross_device_error(&e) => {
            let mut src_f = open_regular_file_nofollow(&src)?;
            let rnd: u32 = rand::rng().random();
            let tmp = dst_dir.join(format!(".syncthing-rs.ver.{rnd:08x}.tmp"));
            let mut tmp_f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            if let Err(copy_err) = io::copy(&mut src_f, &mut tmp_f) {
                let _ = fs::remove_file(&tmp);
                return Err(copy_err);
            }
            if let Ok(mtime) = meta.modified() {
                let _ = tmp_f.set_modified(mtime);
            }
            drop(tmp_f);
            drop(src_f);
            fs::rename(&tmp, &dst).map_err(|re| {
                let _ = fs::remove_file(&tmp);
                re
            })?;
            fs::remove_file(&src)?;
            Ok(Some(dst))
        }
        Err(e) => Err(e),
    }
}

/// Run Syncthing's exact staggered cleanup intervals:
/// - age < 1h: keep at most 1 per 30s
/// - 1h .. 1d: keep at most 1 per 1h
/// - 1d .. 30d: keep at most 1 per 1d
/// - 30d .. maxAge: keep at most 1 per 7d
/// - age > maxAge (if maxAge > 0): delete
/// Returns the number of deleted version files.
pub fn cleanup_versions(cfg: &StaggeredConfig, folder_root: &Path) -> std::io::Result<usize> {
    cleanup_versions_at(cfg, folder_root, Local::now())
}

pub fn cleanup_versions_at(
    cfg: &StaggeredConfig,
    folder_root: &Path,
    now: DateTime<Local>,
) -> std::io::Result<usize> {
    if !cfg.enabled {
        return Ok(0);
    }
    let root = cfg.versions_dir(folder_root);
    if !root.exists() {
        return Ok(0);
    }
    ensure_not_symlink(&root)?;

    // Group versioned files by (parent_dir, original_file_name).
    let mut groups: HashMap<(PathBuf, String), Vec<(i64, PathBuf)>> = HashMap::new();
    for entry in WalkDir::new(&root)
        .follow_root_links(false)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path().to_path_buf();
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some((orig_name, ts)) = parse_versioned_name(file_name) else {
            continue;
        };
        let parent = path.parent().unwrap_or(&root).to_path_buf();
        groups.entry((parent, orig_name)).or_default().push((ts, path));
    }

    let now_ts = now.timestamp();
    let intervals: [(i64, i64); 4] = [
        (3600, 30),                   // first hour: 1 per 30s
        (86_400, 3600),               // first day: 1 per 1h
        (30 * 86_400, 86_400),        // first 30 days: 1 per 1d
        (cfg.max_age_s as i64, 7 * 86_400), // up to maxAge: 1 per 7d
    ];

    let mut deleted = 0usize;
    for (_, mut versions) in groups {
        // Sort oldest -> newest and track a SINGLE `prev_kept` timestamp across buckets
        // (matches Syncthing's `lib/versioner/staggered.go` boundary retention).
        versions.sort_by_key(|(ts, _)| *ts);

        let mut prev_kept: Option<i64> = None;
        for (ts, path) in versions {
            let age = (now_ts - ts).max(0);
            if cfg.max_age_s > 0 && age > cfg.max_age_s as i64 {
                if fs::remove_file(&path).is_ok() {
                    deleted += 1;
                }
                continue;
            }

            let step = if age < intervals[0].0 {
                intervals[0].1
            } else if age < intervals[1].0 {
                intervals[1].1
            } else if age < intervals[2].0 {
                intervals[2].1
            } else {
                intervals[3].1
            };
            if let Some(prev_ts) = prev_kept
                && (ts - prev_ts) < step
            {
                if fs::remove_file(&path).is_ok() {
                    deleted += 1;
                }
                continue;
            }
            prev_kept = Some(ts);
        }
    }

    // Prune empty directories bottom-up (keeping `root` itself).
    prune_empty_dirs(&root);
    Ok(deleted)
}

/// Parse `<stem>~YYYYMMDD-HHMMSS.<ext>` or `<name>~YYYYMMDD-HHMMSS` into `(original_name, unix_ts)`.
/// UTF-8 safe: never slices across non-ASCII character boundaries.
pub fn parse_versioned_name(name: &str) -> Option<(String, i64)> {
    let tilde = name.rfind('~')?;
    let before = &name[..tilde];
    let after = &name[tilde + 1..];
    if after.len() < 15 || !after.is_char_boundary(15) {
        return None;
    }
    let stamp = &after[..15];
    if !stamp.is_ascii() {
        return None;
    }
    let rest = &after[15..];
    if !rest.is_empty() && (!rest.starts_with('.') || rest[1..].contains('.')) {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(stamp, "%Y%m%d-%H%M%S").ok()?;
    let dt = Local.from_local_datetime(&naive).earliest()?;
    let orig = format!("{before}{rest}");
    Some((orig, dt.timestamp()))
}

pub fn ensure_no_symlink_ancestors(root: &Path, rel_path: &str) -> std::io::Result<()> {
    let mut cur = root.to_path_buf();
    let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    // Check all parent directories (all components except final leaf).
    for seg in segs.iter().take(segs.len().saturating_sub(1)) {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing to traverse symlink ancestor: {}", cur.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn is_cross_device_error(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EXDEV)
}

fn prune_empty_dirs(root: &Path) {
    if ensure_not_symlink(root).is_err() {
        return;
    }
    let mut dirs: Vec<PathBuf> = WalkDir::new(root)
        .min_depth(1)
        .follow_root_links(false)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_dir())
        .map(|e| e.into_path())
        .collect();
    // Deepest first
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        let _ = fs::remove_dir(&d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use tempfile::tempdir;

    #[test]
    fn archive_and_staggered_cleanup() {
        let dir = tempdir().unwrap();
        let cfg = StaggeredConfig {
            enabled: true,
            fs_path: None,
            max_age_s: 90 * 86_400,
            cleanup_interval_s: 3600,
        };
        let sub = dir.path().join("notes");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("todo.md"), "v1").unwrap();

        let archived = archive_file(&cfg, dir.path(), "notes/todo.md")
            .unwrap()
            .unwrap();
        assert!(archived.exists());
        assert!(!sub.join("todo.md").exists());

        // Create artificial versions at various ages and verify cleanup.
        let vdir = dir.path().join(".stversions/notes");
        let now = Local::now();
        let make = |ago_secs: i64| {
            let dt = now - Duration::seconds(ago_secs);
            let p = vdir.join(format!("a~{}.txt", dt.format("%Y%m%d-%H%M%S")));
            fs::write(&p, "x").unwrap();
            p
        };
        let old = make(100 * 86_400); // > 90d -> deleted
        let recent1 = make(100);
        let recent2 = make(90); // 10s apart (< 30s) -> deleted
        let recent3 = make(50); // 50s after recent1 -> kept

        let removed = cleanup_versions_at(&cfg, dir.path(), now).unwrap();
        assert_eq!(removed, 2);
        assert!(!old.exists());
        assert!(recent1.exists());
        assert!(!recent2.exists());
        assert!(recent3.exists());

        // Unicode tilde filename must NEVER panic on char boundary!
        assert!(parse_versioned_name("foo~éééééééé.txt").is_none());
        assert!(parse_versioned_name("foo~20261220-120000.tar.gz").is_none());
        assert!(parse_versioned_name("foo~20261220-120000.txt").is_some());

        // Cross-bucket boundary retention (3605s and 3595s are 10s apart < 30s -> remove 2nd).
        let b1 = make(3605);
        let b2 = make(3595);
        let r2 = cleanup_versions_at(&cfg, dir.path(), now).unwrap();
        assert_eq!(r2, 1);
        assert!(b1.exists());
        assert!(!b2.exists());
    }
}

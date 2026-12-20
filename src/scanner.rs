use std::collections::HashSet;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use walkdir::WalkDir;

use crate::clock::VersionVector;
use crate::config::FolderConfig;
use crate::db::{DbError, EntryKind, FileEntry, StateDb};
use crate::hasher::{hash_file, MIN_BLOCK_SIZE};
use crate::ignore::IgnoreMatcher;
use crate::versioning::ensure_no_symlink_ancestors;
use crate::log_warn;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("folder marker missing: {0}")]
    MarkerMissing(String),
    #[error(
        "folder path changed from \"{old}\" to \"{new}\", sync stopped. Restore the old path, or stop \
         the daemon and run `syncthing-rs accept-path {id}`"
    )]
    PathChanged { id: String, old: String, new: String },
    #[error("ignore file error: {0}")]
    Ignore(String),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Default, Clone)]
pub struct ScanReport {
    pub scanned: u64,
    pub changed: u64,
    pub deleted: u64,
    pub forgotten_ignored: u64,
    pub ignore_changed: bool,
    pub unreadable_dirs: u64,
}

/// Verify the `.stfolder` marker exists before touching or scanning the folder.
pub fn check_marker(folder: &FolderConfig) -> Result<(), ScanError> {
    let root = crate::config::expand_tilde(&folder.path);
    if !root.is_dir() {
        return Err(ScanError::MarkerMissing(format!(
            "folder root does not exist: {}",
            root.display()
        )));
    }
    if !folder.marker_name.is_empty() {
        let marker = root.join(&folder.marker_name);
        if !marker.exists() {
            return Err(ScanError::MarkerMissing(format!(
                "missing marker {}",
                marker.display()
            )));
        }
    }
    Ok(())
}

fn canonical_root(folder: &FolderConfig) -> std::io::Result<PathBuf> {
    fs::canonicalize(crate::config::expand_tilde(&folder.path))
}

/// Check the marker, and that the folder still points at the directory its index was built from.
///
/// Against a different directory the old index would read every missing file as deleted, and
/// peers would then delete those files too.
pub fn check_root(db: &StateDb, folder: &FolderConfig) -> Result<(), ScanError> {
    check_marker(folder)?;
    let root = canonical_root(folder)?;
    match db.get_folder_root(&folder.id)? {
        None => Ok(db.set_folder_root(&folder.id, root.as_os_str().as_bytes())?),
        Some(old) if old == root.as_os_str().as_bytes() => Ok(()),
        Some(old) => Err(ScanError::PathChanged {
            id: folder.id.clone(),
            old: if old.is_empty() {
                "(unfinished accept-path)".into()
            } else {
                String::from_utf8_lossy(&old).into_owned()
            },
            new: root.display().to_string(),
        }),
    }
}

/// Normalize a folder-relative path into POSIX UTF-8 (NFC if `auto_normalize`).
pub fn normalize_rel_path(rel: &Path, auto_normalize: bool) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(os) = comp {
            let s = os.to_str()?;
            if auto_normalize {
                parts.push(s.nfc().collect::<String>());
            } else {
                parts.push(s.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Returns `Some(path_to_scan)` if safe, or `None` if an NFD->NFC normalization collision exists
/// on Linux ext4 (so we never silently overwrite the NFC sibling's DB entry).
fn maybe_auto_normalize_on_disk(
    root: &Path,
    full_path: &Path,
    rel_raw: &Path,
    rel_nfc: &str,
    auto_normalize: bool,
) -> Option<PathBuf> {
    if !auto_normalize {
        return Some(full_path.to_path_buf());
    }
    let raw_str = rel_raw.to_string_lossy();
    if raw_str == rel_nfc {
        return Some(full_path.to_path_buf());
    }
    let target = root.join(rel_nfc);
    #[cfg(not(target_os = "macos"))]
    {
        if ensure_no_symlink_ancestors(root, rel_nfc).is_err() {
            log_warn!(
                "refusing auto-normalize through symlink ancestor: {} -> {}",
                full_path.display(),
                target.display()
            );
            return None;
        }
        if fs::symlink_metadata(&target).is_ok() {
            log_warn!(
                "Unicode normalization collision: skipping {} because NFC sibling {} already exists",
                full_path.display(),
                target.display()
            );
            return None;
        }
        if fs::rename(full_path, &target).is_ok() {
            return Some(target);
        }
        log_warn!(
            "failed to auto-normalize {} -> {}, skipping to avoid index mismatch",
            full_path.display(),
            target.display()
        );
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = target;
        Some(full_path.to_path_buf())
    }
}

fn is_under_any_prefix(path: &str, prefixes: &[String]) -> bool {
    for pre in prefixes {
        if path == pre
            || (path.len() > pre.len()
                && path.starts_with(pre.as_str())
                && path.as_bytes()[pre.len()] == b'/')
        {
            return true;
        }
    }
    false
}

/// Full folder scan: walks non-ignored subtrees, hashes only files whose metadata changed,
/// preserves unreadable subtrees (never tombstones on EACCES!), records deletions for confirmed
/// vanished paths, forgets newly-ignored paths (live AND tombstones!), and cleans stale temp files.
pub fn scan_folder(
    db: &StateDb,
    folder: &FolderConfig,
    local_device_u64: u64,
    keep_temps_h: u64,
) -> Result<(ScanReport, IgnoreMatcher), ScanError> {
    check_root(db, folder)?;
    scan_checked_folder(db, folder, local_device_u64, keep_temps_h)
}

/// Accept a changed folder path: rebuild the index from the new directory.
///
/// The scan runs under a one-off device ID, so every file's clock is concurrent with what peers
/// hold. Identical files then merge, missing files are pulled, and differing files keep both
/// versions. Nothing is announced as deleted. The path is only recorded once the scan is done.
pub fn accept_folder_path(
    db: &StateDb,
    folder: &FolderConfig,
    keep_temps_h: u64,
) -> Result<ScanReport, ScanError> {
    check_marker(folder)?;
    let root = canonical_root(folder)?;
    db.reset_folder(&folder.id)?;
    let (report, _) = scan_checked_folder(db, folder, rand::random(), keep_temps_h)?;
    db.set_folder_root(&folder.id, root.as_os_str().as_bytes())?;
    Ok(report)
}

fn scan_checked_folder(
    db: &StateDb,
    folder: &FolderConfig,
    local_device_u64: u64,
    keep_temps_h: u64,
) -> Result<(ScanReport, IgnoreMatcher), ScanError> {
    let root = crate::config::expand_tilde(&folder.path);
    let ignore = IgnoreMatcher::load_for_folder(&root)
        .map_err(|e| ScanError::Ignore(e.to_string()))?;
    let meta = db.ensure_folder(&folder.id)?;
    let fp = ignore.fingerprint();
    let mut report = ScanReport {
        ignore_changed: meta.ignore_fp != [0u8; 32] && meta.ignore_fp != fp,
        ..Default::default()
    };

    let mut seen_hashes: Vec<u128> = Vec::new();
    let mut seen_set_for_dups: HashSet<u128> = HashSet::new();
    let mut unreadable_prefixes: Vec<String> = Vec::new();
    let mut root_unreadable = false;
    let mut scratch: Vec<u8> = Vec::with_capacity(MIN_BLOCK_SIZE as usize);
    let stale_cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(keep_temps_h * 3600))
        .unwrap_or(UNIX_EPOCH);

    db.begin()?;
    let res = (|| -> Result<(), ScanError> {
        if meta.ignore_fp != fp {
            db.update_ignore_fp(&folder.id, &fp)?;
        }

        let mut it = WalkDir::new(&root).min_depth(1).follow_links(false).into_iter();
        while let Some(entry_res) = it.next() {
            let entry = match entry_res {
                Ok(e) => e,
                Err(walk_err) => {
                    report.unreadable_dirs += 1;
                    if let Some(p) = walk_err.path()
                        && let Ok(rel_raw) = p.strip_prefix(&root)
                        && let Some(rel) = normalize_rel_path(rel_raw, folder.auto_normalize)
                    {
                        log_warn!("unreadable path during scan (preserving index): {rel}: {walk_err}");
                        unreadable_prefixes.push(rel);
                    } else {
                        log_warn!("unreadable root/subtree during scan (preserving all deletions): {walk_err}");
                        root_unreadable = true;
                    }
                    continue;
                }
            };
            let full_path = entry.path();
            let Ok(rel_raw) = full_path.strip_prefix(&root) else {
                continue;
            };
            let Some(rel) = normalize_rel_path(rel_raw, folder.auto_normalize) else {
                continue;
            };

            // Clean up stale temporary files created by previous interrupted pulls.
            if let Some(fname) = full_path.file_name().and_then(|s| s.to_str())
                && fname.starts_with(".syncthing-rs.")
                && fname.ends_with(".tmp")
            {
                if let Ok(m) = entry.metadata()
                    && let Ok(mod_t) = m.modified()
                    && mod_t < stale_cutoff
                {
                    let _ = fs::remove_file(full_path);
                }
                continue;
            }

            let is_dir = entry.file_type().is_dir();
            if is_dir && ignore.can_skip_dir(&rel) {
                it.skip_current_dir();
                continue;
            }
            if ignore.match_path(&rel).is_ignored() {
                continue;
            }

            let Some(norm_full) =
                maybe_auto_normalize_on_disk(&root, full_path, rel_raw, &rel, folder.auto_normalize)
            else {
                if is_dir {
                    it.skip_current_dir();
                }
                unreadable_prefixes.push(rel.clone());
                let h = path_hash128(&rel);
                if seen_set_for_dups.insert(h) {
                    seen_hashes.push(h);
                }
                continue;
            };

            let h = path_hash128(&rel);
            if !seen_set_for_dups.insert(h) {
                log_warn!("duplicate normalized path during scan (skipping): {rel}");
                continue;
            }
            seen_hashes.push(h);
            report.scanned += 1;
            match scan_single_present(
                db,
                folder,
                local_device_u64,
                &norm_full,
                &rel,
                &mut scratch,
            ) {
                Ok(true) => report.changed += 1,
                Ok(false) => {}
                Err(ScanError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    log_warn!("unreadable file during scan (preserving index): {rel}: {e}");
                    report.unreadable_dirs += 1;
                    unreadable_prefixes.push(rel);
                }
                Err(e) => return Err(e),
            }
        }

        // Drop dup hash set before sorting so peak RAM stays minimal.
        drop(seen_set_for_dups);

        // Forget any tracked entry (live OR tombstone!) that now matches `.stignore`
        // so ignored tombstones never leak out to peers.
        let now_ignored = db.filter_all_paths(&folder.id, |path| {
            ignore.match_path(path).is_ignored()
        })?;
        for path in now_ignored {
            db.forget_entry(&folder.id, &path)?;
            report.forgotten_ignored += 1;
        }

        // Sort 128-bit path hashes in place (16 bytes/path) and stream SQLite live paths
        // to collect ONLY confirmed vanished entries (never tombstoning unreadable prefixes!).
        if !root_unreadable {
            seen_hashes.sort_unstable();
            let missing = db.filter_live_paths(&folder.id, |path| {
                seen_hashes.binary_search(&path_hash128(path)).is_err()
                    && !is_under_any_prefix(path, &unreadable_prefixes)
            })?;
            drop(seen_hashes);

            for path in missing {
                if ignore.match_path(&path).is_ignored() {
                    db.forget_entry(&folder.id, &path)?;
                    report.forgotten_ignored += 1;
                } else {
                    mark_deleted(db, &folder.id, &path, local_device_u64)?;
                    report.deleted += 1;
                }
            }
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            db.commit()?;
            Ok((report, ignore))
        }
        Err(e) => {
            db.rollback();
            Err(e)
        }
    }
}

/// Targeted scan for a batch of relative paths reported by the OS filesystem watcher.
/// Much faster and lower CPU/RAM than a full scan!
pub fn scan_paths(
    db: &StateDb,
    folder: &FolderConfig,
    ignore: &mut IgnoreMatcher,
    local_device_u64: u64,
    rel_paths: &[String],
) -> Result<ScanReport, ScanError> {
    check_root(db, folder)?;
    let root = crate::config::expand_tilde(&folder.path);
    let mut report = ScanReport::default();

    // Check if `.stignore` or any `#include`d file changed.
    // On reload error, propagate error and keep last valid `ignore` intact!
    let fresh_ignore = IgnoreMatcher::load_for_folder(&root)
        .map_err(|e| ScanError::Ignore(e.to_string()))?;
    let fresh_fp = fresh_ignore.fingerprint();
    let meta = db.ensure_folder(&folder.id)?;
    if meta.ignore_fp != fresh_fp {
        *ignore = fresh_ignore;
        let (full_rep, _) = scan_folder(db, folder, local_device_u64, 24)?;
        let mut r = full_rep;
        r.ignore_changed = true;
        return Ok(r);
    }

    let mut scratch = Vec::with_capacity(MIN_BLOCK_SIZE as usize);
    let mut visited = HashSet::new();

    db.begin()?;
    let res = (|| -> Result<(), ScanError> {
        for raw_rel in rel_paths {
            let rel = if folder.auto_normalize {
                raw_rel.nfc().collect::<String>()
            } else {
                raw_rel.clone()
            };
            let rel = rel.trim_matches('/').to_string();
            if rel.is_empty()
                || rel.contains('\0')
                || rel.split('/').any(|s| s.is_empty() || s == "." || s == "..")
                || !visited.insert(rel.clone())
            {
                continue;
            }
            // Reject paths whose ancestor became a symlink during the watcher debounce window!
            if ensure_no_symlink_ancestors(&root, &rel).is_err() {
                continue;
            }
            let full = root.join(&rel);
            let is_ignored = ignore.match_path(&rel).is_ignored();
            if is_ignored {
                if db.get_entry(&folder.id, &rel)?.is_some() {
                    db.forget_entry(&folder.id, &rel)?;
                    report.forgotten_ignored += 1;
                }
                // Even if this directory itself is ignored, if a negation rule could match
                // inside it (e.g. `!.config/app.toml`), walk it to pick up un-ignored children!
                if !full.is_dir() || ignore.can_skip_dir(&rel) {
                    continue;
                }
            }

            match fs::symlink_metadata(&full) {
                Ok(m) => {
                    if !is_ignored {
                        report.scanned += 1;
                        match scan_single_present(db, folder, local_device_u64, &full, &rel, &mut scratch) {
                            Ok(true) => report.changed += 1,
                            Ok(false) => {}
                            Err(ScanError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                                log_warn!("unreadable file during watch scan (preserving index): {rel}: {e}");
                                report.unreadable_dirs += 1;
                            }
                            Err(e) => return Err(e),
                        }
                    }

                    if m.file_type().is_dir() && !ignore.can_skip_dir(&rel) {
                        let mut seen_sub = HashSet::new();
                        seen_sub.insert(rel.clone());
                        let mut sub_unreadable: Vec<String> = Vec::new();
                        let mut sub_root_err = false;

                        let mut it = WalkDir::new(&full)
                            .min_depth(1)
                            .follow_root_links(false)
                            .follow_links(false)
                            .into_iter();
                        while let Some(ent_res) = it.next() {
                            let ent = match ent_res {
                                Ok(e) => e,
                                Err(walk_err) => {
                                    report.unreadable_dirs += 1;
                                    if let Some(p) = walk_err.path()
                                        && let Ok(erel_raw) = p.strip_prefix(&root)
                                        && let Some(erel) =
                                            normalize_rel_path(erel_raw, folder.auto_normalize)
                                    {
                                        sub_unreadable.push(erel);
                                    } else {
                                        sub_root_err = true;
                                    }
                                    continue;
                                }
                            };
                            let ep = ent.path();
                            let Ok(erel_raw) = ep.strip_prefix(&root) else { continue };
                            let Some(erel) = normalize_rel_path(erel_raw, folder.auto_normalize) else {
                                continue;
                            };
                            if ent.file_type().is_dir() && ignore.can_skip_dir(&erel) {
                                it.skip_current_dir();
                                continue;
                            }
                            if ignore.match_path(&erel).is_ignored() {
                                continue;
                            }
                            let Some(norm_ep) = maybe_auto_normalize_on_disk(
                                &root,
                                ep,
                                erel_raw,
                                &erel,
                                folder.auto_normalize,
                            ) else {
                                if ent.file_type().is_dir() {
                                    it.skip_current_dir();
                                }
                                sub_unreadable.push(erel.clone());
                                seen_sub.insert(erel);
                                continue;
                            };
                            seen_sub.insert(erel.clone());
                            if visited.insert(erel.clone()) {
                                report.scanned += 1;
                                match scan_single_present(
                                    db,
                                    folder,
                                    local_device_u64,
                                    &norm_ep,
                                    &erel,
                                    &mut scratch,
                                ) {
                                    Ok(true) => report.changed += 1,
                                    Ok(false) => {}
                                    Err(ScanError::Io(e))
                                        if e.kind() == std::io::ErrorKind::PermissionDenied =>
                                    {
                                        log_warn!("unreadable file during watch scan: {erel}: {e}");
                                        report.unreadable_dirs += 1;
                                        sub_unreadable.push(erel);
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }

                        if !sub_root_err {
                            for old_child in db.list_live_under_prefix(&folder.id, &rel)? {
                                if !seen_sub.contains(&old_child)
                                    && !is_under_any_prefix(&old_child, &sub_unreadable)
                                {
                                    if ignore.match_path(&old_child).is_ignored() {
                                        db.forget_entry(&folder.id, &old_child)?;
                                        report.forgotten_ignored += 1;
                                    } else {
                                        mark_deleted(db, &folder.id, &old_child, local_device_u64)?;
                                        report.deleted += 1;
                                    }
                                }
                            }
                        }
                    } else if !m.is_dir() {
                        // Dir -> File or Dir -> Symlink replacement: reconcile any indexed child records!
                        for old_child in db.list_live_under_prefix(&folder.id, &rel)? {
                            if old_child != rel {
                                mark_deleted(db, &folder.id, &old_child, local_device_u64)?;
                                report.deleted += 1;
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Only tombstone after confirming parent directory is actually readable.
                    let parent_readable = full
                        .parent()
                        .map(|p| fs::read_dir(p).is_ok() || !p.exists())
                        .unwrap_or(true);
                    if !parent_readable {
                        report.unreadable_dirs += 1;
                        continue;
                    }
                    let vanished = db.list_live_under_prefix(&folder.id, &rel)?;
                    for p in vanished {
                        if ignore.match_path(&p).is_ignored() {
                            db.forget_entry(&folder.id, &p)?;
                            report.forgotten_ignored += 1;
                        } else {
                            mark_deleted(db, &folder.id, &p, local_device_u64)?;
                            report.deleted += 1;
                        }
                    }
                }
                Err(_) => {
                    report.unreadable_dirs += 1;
                }
            }
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            db.commit()?;
            Ok(report)
        }
        Err(e) => {
            db.rollback();
            Err(e)
        }
    }
}

fn scan_single_present(
    db: &StateDb,
    folder: &FolderConfig,
    local_device_u64: u64,
    full_path: &Path,
    rel: &str,
    scratch: &mut Vec<u8>,
) -> Result<bool, ScanError> {
    let meta = match fs::symlink_metadata(full_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(ScanError::Io(e)),
    };

    let ft = meta.file_type();
    let (kind, size, symlink_target) = if ft.is_symlink() {
        let target = fs::read_link(full_path)?
            .to_string_lossy()
            .into_owned();
        (EntryKind::Symlink, 0u64, Some(target))
    } else if ft.is_dir() {
        (EntryKind::Dir, 0u64, None)
    } else if ft.is_file() {
        (EntryKind::File, meta.len(), None)
    } else {
        return Ok(false);
    };

    let mtime_ns = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
    let mode = if folder.ignore_perms {
        if kind == EntryKind::Dir { 0o755 } else { 0o644 }
    } else {
        meta.mode() & 0o777
    };

    let existing = db.get_entry(&folder.id, rel)?;
    if let Some(prev) = &existing
        && !prev.deleted
        && prev.kind == kind
        && prev.size == size
        && prev.symlink_target == symlink_target
        && (kind == EntryKind::Dir || prev.mtime_ns == mtime_ns)
        && (folder.ignore_perms || prev.mode == mode)
    {
        return Ok(false);
    }

    let (hash, block_size, blocks) = match kind {
        EntryKind::File => match hash_file(full_path, size, scratch) {
            Ok(h) => (h.file_hash, h.block_size, h.blocks),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(ScanError::Io(e)),
        },
        EntryKind::Dir => ([0u8; 32], 0, Vec::new()),
        EntryKind::Symlink => {
            let t = symlink_target.as_deref().unwrap_or("");
            (*blake3::hash(t.as_bytes()).as_bytes(), 0, Vec::new())
        }
    };

    let mut clock = existing
        .as_ref()
        .map(|e| e.clock.clone())
        .unwrap_or_else(VersionVector::new);
    let (local_seq, vc) = db.next_seq_and_version(&folder.id)?;
    clock.update(local_device_u64, vc);

    let entry = FileEntry {
        path: rel.to_string(),
        kind,
        size,
        mtime_ns,
        mode,
        hash,
        block_size,
        blocks,
        symlink_target,
        deleted: false,
        clock,
        modified_by: local_device_u64,
        local_seq,
    };
    db.upsert_entry(&folder.id, &entry)?;
    Ok(true)
}

#[inline]
fn path_hash128(path: &str) -> u128 {
    let h = blake3::hash(path.as_bytes());
    u128::from_le_bytes(h.as_bytes()[0..16].try_into().unwrap())
}

fn mark_deleted(
    db: &StateDb,
    folder_id: &str,
    rel: &str,
    local_device_u64: u64,
) -> Result<(), ScanError> {
    let Some(mut prev) = db.get_entry(folder_id, rel)? else {
        return Ok(());
    };
    if prev.deleted {
        return Ok(());
    }
    let (local_seq, vc) = db.next_seq_and_version(folder_id)?;
    prev.deleted = true;
    prev.size = 0;
    prev.hash = [0u8; 32];
    prev.blocks.clear();
    prev.symlink_target = None;
    prev.mtime_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64;
    prev.clock.update(local_device_u64, vc);
    prev.modified_by = local_device_u64;
    prev.local_seq = local_seq;
    db.upsert_entry(folder_id, &prev)?;
    Ok(())
}

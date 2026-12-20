use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;
#[cfg(not(target_os = "macos"))]
use walkdir::WalkDir;

use crate::ignore::IgnoreMatcher;
use crate::scanner::normalize_rel_path;
use crate::versioning::ensure_no_symlink_ancestors;

#[derive(Debug, Clone)]
pub struct WatchBatch {
    pub folder_id: String,
    pub paths: Vec<String>,
    pub ignore_touched: bool,
    pub full_rescan: bool,
}

/// Starts an OS-native filesystem watcher for `folder_id`:
/// - macOS: single FSEvents stream (1 kernel handle, zero per-dir FD overhead).
/// - Linux: selective non-recursive inotify watches ONLY on non-ignored directories
///   (and ignored directories that could contain negated exceptions like `!.config/app.toml`).
pub struct FolderWatcher {
    watcher: Arc<Mutex<RecommendedWatcher>>,
    root: PathBuf,
    auto_normalize: bool,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FolderWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FolderWatcher {
    pub fn start(
        folder_id: String,
        root: PathBuf,
        auto_normalize: bool,
        delay_s: u64,
        ignore: Arc<Mutex<IgnoreMatcher>>,
        out_tx: mpsc::Sender<WatchBatch>,
    ) -> Result<Self, notify::Error> {
        let root = std::fs::canonicalize(&root).unwrap_or(root);
        let (raw_tx, mut raw_rx) = mpsc::channel::<Vec<PathBuf>>(256);
        let rescan_flag = Arc::new(AtomicBool::new(false));

        let watcher_tx = raw_tx.clone();
        let watcher_rescan = rescan_flag.clone();
        let mut raw_watcher =
            notify::recommended_watcher(move |res: Result<Event, notify::Error>| match res {
                Ok(event) => {
                    if event.need_rescan() {
                        watcher_rescan.store(true, Ordering::Relaxed);
                        let _ = watcher_tx.try_send(Vec::new());
                        return;
                    }
                    if matches!(event.kind, EventKind::Access(_)) {
                        return;
                    }
                    if !event.paths.is_empty() && watcher_tx.try_send(event.paths).is_err() {
                        // Channel overflowed under heavy FS burst -> coalesce into a full rescan.
                        watcher_rescan.store(true, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    watcher_rescan.store(true, Ordering::Relaxed);
                    let _ = watcher_tx.try_send(Vec::new());
                }
            })?;

        #[cfg(target_os = "macos")]
        {
            raw_watcher.watch(&root, RecursiveMode::Recursive)?;
        }

        #[cfg(not(target_os = "macos"))]
        {
            let ig = ignore.lock().unwrap().clone();
            watch_non_ignored_dirs(&mut raw_watcher, &root, &root, auto_normalize, &ig);
        }

        let watcher = Arc::new(Mutex::new(raw_watcher));
        #[cfg(not(target_os = "macos"))]
        let watcher_for_task = watcher.clone();

        let task_root = root.clone();
        let delay = Duration::from_millis((delay_s.max(1)) * 1000);
        let task = tokio::spawn(async move {
            let mut pending: HashSet<String> = HashSet::new();
            let mut ignore_touched = false;
            let mut full_rescan = false;
            let sleep = tokio::time::sleep(Duration::from_secs(86400));
            tokio::pin!(sleep);
            let mut timer_armed = false;

            loop {
                tokio::select! {
                    maybe_paths = raw_rx.recv() => {
                        let Some(paths) = maybe_paths else { break };
                        if rescan_flag.swap(false, Ordering::Relaxed) {
                            full_rescan = true;
                        }
                        let ig = ignore.lock().unwrap().clone();
                        for abs in paths {
                            let Ok(rel_raw) = abs.strip_prefix(&task_root) else { continue };
                            let Some(rel) = normalize_rel_path(rel_raw, auto_normalize) else {
                                continue;
                            };
                            if is_ignore_config_file(&rel, &task_root, &ig) {
                                ignore_touched = true;
                                pending.insert(rel);
                                continue;
                            }
                            // Never follow directory symlinks when deciding whether to descend/watch!
                            if ensure_no_symlink_ancestors(&task_root, &rel).is_err() {
                                continue;
                            }
                            let is_dir = std::fs::symlink_metadata(&abs)
                                .is_ok_and(|m| m.file_type().is_dir());
                            let ignored = ig.match_path(&rel).is_ignored();
                            let needs_descend = is_dir && !ig.can_skip_dir(&rel);

                            if ignored && !needs_descend {
                                continue;
                            }
                            #[cfg(not(target_os = "macos"))]
                            {
                                if needs_descend {
                                    if let Ok(mut w) = watcher_for_task.lock() {
                                        watch_non_ignored_dirs(&mut w, &task_root, &abs, auto_normalize, &ig);
                                    }
                                }
                            }
                            pending.insert(rel);
                        }
                        if (!pending.is_empty() || ignore_touched || full_rescan) && !timer_armed {
                            sleep.as_mut().reset(tokio::time::Instant::now() + delay);
                            timer_armed = true;
                        }
                    }
                    _ = &mut sleep, if timer_armed => {
                        timer_armed = false;
                        if rescan_flag.swap(false, Ordering::Relaxed) {
                            full_rescan = true;
                        }
                        if !pending.is_empty() || ignore_touched || full_rescan {
                            let batch = WatchBatch {
                                folder_id: folder_id.clone(),
                                paths: pending.drain().collect(),
                                ignore_touched,
                                full_rescan,
                            };
                            ignore_touched = false;
                            full_rescan = false;
                            if out_tx.send(batch).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            watcher,
            root,
            auto_normalize,
            task,
        })
    }

    /// Re-apply selective Linux watches after `.stignore` changes or new subtrees are pulled.
    pub fn refresh_watches(&self, ignore: &IgnoreMatcher) {
        #[cfg(not(target_os = "macos"))]
        {
            if let Ok(mut w) = self.watcher.lock() {
                watch_non_ignored_dirs(&mut w, &self.root, &self.root, self.auto_normalize, ignore);
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = (&self.watcher, &self.root, self.auto_normalize, ignore);
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn watch_non_ignored_dirs(
    watcher: &mut RecommendedWatcher,
    folder_root: &Path,
    start: &Path,
    auto_normalize: bool,
    ignore: &IgnoreMatcher,
) {
    // Reject symlink `start` so peer-synced directory symlinks NEVER watch external host trees!
    if !std::fs::symlink_metadata(start).is_ok_and(|m| m.file_type().is_dir()) {
        return;
    }
    let _ = watcher.watch(start, RecursiveMode::NonRecursive);
    let mut it = WalkDir::new(start)
        .min_depth(1)
        .follow_root_links(false)
        .follow_links(false)
        .into_iter();
    while let Some(Ok(ent)) = it.next() {
        if !ent.file_type().is_dir() {
            continue;
        }
        let p = ent.path();
        let Ok(rel_raw) = p.strip_prefix(folder_root) else {
            continue;
        };
        let Some(rel) = normalize_rel_path(rel_raw, auto_normalize) else {
            continue;
        };
        if ignore.can_skip_dir(&rel) {
            it.skip_current_dir();
            continue;
        }
        let _ = watcher.watch(p, RecursiveMode::NonRecursive);
    }
}

fn is_ignore_config_file(rel: &str, root: &Path, ignore: &IgnoreMatcher) -> bool {
    let rel_lc = rel.to_ascii_lowercase();
    if rel_lc == ".stignore" || rel_lc.starts_with(".stignore.") {
        return true;
    }
    let abs = root.join(rel);
    let canon = std::fs::canonicalize(&abs).unwrap_or(abs);
    ignore.source_files().iter().any(|p| p == &canon)
}

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use syncthing_rs::config::{
    import_syncthing_xml, Config, DeviceConfig, FolderConfig, OptionsConfig, PeerConfig,
    VersioningConfig,
};
use syncthing_rs::control::{send_control_request, ControlRequest, ControlResponse};
use syncthing_rs::identity::Identity;
use syncthing_rs::sync_engine::SyncEngine;
use tempfile::TempDir;
use tokio::sync::watch;

struct TestNode {
    _dir: TempDir,
    state_dir: PathBuf,
    folder_dir: PathBuf,
    engine: Arc<SyncEngine>,
    shutdown_tx: watch::Sender<bool>,
    addr: std::net::SocketAddr,
}

impl TestNode {
    fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn make_folder_cfg(id: &str, path: PathBuf, ignore_perms: bool, versioning: bool) -> FolderConfig {
    FolderConfig {
        id: id.to_string(),
        label: id.to_string(),
        path,
        ignore_perms,
        auto_normalize: true,
        rescan_interval_s: 3600,
        fs_watcher_enabled: true,
        fs_watcher_delay_s: 1,
        max_conflicts: 10,
        marker_name: ".stfolder".to_string(),
        min_disk_free_pct: 0.0,
        paused: false,
        disable_fsync: true,
        versioning: if versioning {
            VersioningConfig {
                kind: "staggered".to_string(),
                fs_path: None,
                max_age_s: 86_400 * 90,
                cleanup_interval_s: 3600,
            }
        } else {
            VersioningConfig::default()
        },
    }
}

async fn start_pair(
    ignore_perms: bool,
    versioning: bool,
    prep_a: impl FnOnce(&Path),
    prep_b: impl FnOnce(&Path),
) -> (TestNode, TestNode) {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let state_a = dir_a.path().join("state");
    let state_b = dir_b.path().join("state");
    let folder_a = dir_a.path().join("folder");
    let folder_b = dir_b.path().join("folder");
    fs::create_dir_all(folder_a.join(".stfolder")).unwrap();
    fs::create_dir_all(folder_b.join(".stfolder")).unwrap();

    prep_a(&folder_a);
    prep_b(&folder_b);

    let id_a = Identity::load_or_generate(&state_a).unwrap();
    let id_b = Identity::load_or_generate(&state_b).unwrap();

    // Start B first on ephemeral port so A knows B's exact port.
    let cfg_b = Config {
        device: DeviceConfig {
            name: "node-b".into(),
            short_id: Some("NODEB00".into()),
            listen: "127.0.0.1:0".into(),
            state_dir: Some(state_b.clone()),
        },
        peers: vec![PeerConfig {
            name: "node-a".into(),
            device_id: id_a.device_id.to_formatted_string(),
            address: None,
            paused: false,
        }],
        folders: vec![make_folder_cfg("test", folder_b.clone(), ignore_perms, versioning)],
        options: OptionsConfig {
            reconnect_interval_s: 2,
            ..OptionsConfig::default()
        },
    };
    let eng_b = SyncEngine::new(cfg_b, state_b.clone()).unwrap();
    let (sd_b_tx, sd_b_rx) = watch::channel(false);
    let addr_b = eng_b.clone().run(sd_b_rx).await.unwrap();

    let cfg_a = Config {
        device: DeviceConfig {
            name: "node-a".into(),
            short_id: Some("NODEA00".into()),
            listen: "127.0.0.1:0".into(),
            state_dir: Some(state_a.clone()),
        },
        peers: vec![PeerConfig {
            name: "node-b".into(),
            device_id: id_b.device_id.to_formatted_string(),
            address: Some(addr_b.to_string()),
            paused: false,
        }],
        folders: vec![make_folder_cfg("test", folder_a.clone(), ignore_perms, versioning)],
        options: OptionsConfig {
            reconnect_interval_s: 2,
            ..OptionsConfig::default()
        },
    };
    let eng_a = SyncEngine::new(cfg_a, state_a.clone()).unwrap();
    let (sd_a_tx, sd_a_rx) = watch::channel(false);
    let addr_a = eng_a.clone().run(sd_a_rx).await.unwrap();

    let node_a = TestNode {
        _dir: dir_a,
        state_dir: state_a,
        folder_dir: folder_a,
        engine: eng_a,
        shutdown_tx: sd_a_tx,
        addr: addr_a,
    };
    let node_b = TestNode {
        _dir: dir_b,
        state_dir: state_b,
        folder_dir: folder_b,
        engine: eng_b,
        shutdown_tx: sd_b_tx,
        addr: addr_b,
    };
    (node_a, node_b)
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, cond: F) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cond(), "condition timed out after {timeout:?}");
}

fn set_mtime_secs(path: &Path, secs: u64) {
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(t).unwrap();
}

#[tokio::test]
async fn bidirectional_create_edit_delete_and_staggered_versioning() {
    let (a, b) = start_pair(true, true, |_| {}, |_| {}).await;

    // Wait for connection.
    wait_until(Duration::from_secs(5), || {
        a.engine.status().peers.iter().any(|p| p.connected)
    })
    .await;

    // Create nested file on A -> syncs to B.
    fs::create_dir_all(a.folder_dir.join("notes/2026")).unwrap();
    fs::write(a.folder_dir.join("notes/2026/hello.md"), "version 1").unwrap();
    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(b.folder_dir.join("notes/2026/hello.md")).ok().as_deref() == Some("version 1")
    })
    .await;

    // Edit on B -> syncs back to A, and A archives "version 1" into .stversions!
    tokio::time::sleep(Duration::from_millis(20)).await;
    fs::write(b.folder_dir.join("notes/2026/hello.md"), "version 2 from B").unwrap();
    b.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(a.folder_dir.join("notes/2026/hello.md")).ok().as_deref()
            == Some("version 2 from B")
    })
    .await;

    // Check staggered version archive on A.
    let vdir = a.folder_dir.join(".stversions/notes/2026");
    let archived: Vec<_> = fs::read_dir(&vdir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(archived.len(), 1, "expected 1 archived version on A");
    assert_eq!(fs::read_to_string(archived[0].path()).unwrap(), "version 1");

    // Delete on A -> syncs deletion to B, and B archives "version 2 from B".
    fs::remove_file(a.folder_dir.join("notes/2026/hello.md")).unwrap();
    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        !b.folder_dir.join("notes/2026/hello.md").exists()
    })
    .await;

    let vdir_b = b.folder_dir.join(".stversions/notes/2026");
    let archived_b: Vec<_> = fs::read_dir(&vdir_b)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(archived_b.len(), 1, "expected B to archive deleted file");
    assert_eq!(fs::read_to_string(archived_b[0].path()).unwrap(), "version 2 from B");

    // Control socket check.
    let sock = a.state_dir.join("control.sock");
    let resp = send_control_request(&sock, &ControlRequest::Status).await.unwrap();
    match resp {
        ControlResponse::Status { status } => {
            assert_eq!(status.device_name, "node-a");
            assert!(status.peers[0].connected);
            let _ = a.addr;
        }
        other => panic!("unexpected control response: {other:?}"),
    }

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn conflict_resolution_offline_concurrent_edits() {
    // Both nodes start offline with divergent versions of `doc.md` (B is newer).
    let (a, b) = start_pair(
        true,
        false,
        |fa| {
            fs::write(fa.join("doc.md"), "older edit on A").unwrap();
            set_mtime_secs(&fa.join("doc.md"), 1_760_000_100);
        },
        |fb| {
            fs::write(fb.join("doc.md"), "newer edit on B").unwrap();
            set_mtime_secs(&fb.join("doc.md"), 1_760_000_200);
        },
    )
    .await;

    // Both converge to B's content at `doc.md` AND exactly one conflict copy containing A's edit
    // appears on BOTH A and B!
    wait_until(Duration::from_secs(6), || {
        fs::read_to_string(a.folder_dir.join("doc.md")).ok().as_deref() == Some("newer edit on B")
            && fs::read_to_string(b.folder_dir.join("doc.md")).ok().as_deref() == Some("newer edit on B")
            && a.engine.list_conflicts(None).len() == 1
            && b.engine.list_conflicts(None).len() == 1
    })
    .await;

    let conflicts_a = a.engine.list_conflicts(None);
    let conflicts_b = b.engine.list_conflicts(None);
    assert_eq!(conflicts_a, conflicts_b);
    let conflict_rel = &conflicts_a[0].1;
    assert!(conflict_rel.contains(".sync-conflict-"));
    assert!(conflict_rel.ends_with("-NODEA00.md"));
    assert_eq!(fs::read_to_string(a.folder_dir.join(conflict_rel)).unwrap(), "older edit on A");
    assert_eq!(fs::read_to_string(b.folder_dir.join(conflict_rel)).unwrap(), "older edit on A");

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn identical_files_on_initial_migration_produce_zero_conflicts() {
    let (a, b) = start_pair(
        true,
        true,
        |fa| {
            fs::create_dir_all(fa.join("docs")).unwrap();
            fs::write(fa.join("docs/same.md"), "exact same content").unwrap();
            set_mtime_secs(&fa.join("docs/same.md"), 1_760_000_100);
            fs::write(fa.join("docs/same2.md"), "identical content two\n").unwrap();
            set_mtime_secs(&fa.join("docs/same2.md"), 1_760_000_100);
        },
        |fb| {
            fs::create_dir_all(fb.join("docs")).unwrap();
            fs::write(fb.join("docs/same.md"), "exact same content").unwrap();
            set_mtime_secs(&fb.join("docs/same.md"), 1_760_000_100);
            fs::write(fb.join("docs/same2.md"), "identical content two\n").unwrap();
            set_mtime_secs(&fb.join("docs/same2.md"), 1_760_000_100);
        },
    )
    .await;

    wait_until(Duration::from_secs(5), || {
        a.engine.status().peers.iter().any(|p| p.connected)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert!(a.engine.list_conflicts(None).is_empty());
    assert!(b.engine.list_conflicts(None).is_empty());
    assert!(!a.folder_dir.join(".stversions").exists());
    assert!(!b.folder_dir.join(".stversions").exists());

    // Regression: after initial migration merges clocks on identical files, a subsequent edit
    // by B on `docs/same.md` MUST NOT create a spurious conflict on A (and vice versa).
    tokio::time::sleep(Duration::from_millis(50)).await;
    fs::write(b.folder_dir.join("docs/same.md"), "edited on B after migration\n").unwrap();
    b.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(a.folder_dir.join("docs/same.md")).ok().as_deref()
            == Some("edited on B after migration\n")
    })
    .await;
    assert!(
        a.engine.list_conflicts(None).is_empty(),
        "spurious conflict on A after B edited migrated file: {:?}",
        a.engine.list_conflicts(None)
    );
    assert!(
        b.engine.list_conflicts(None).is_empty(),
        "spurious conflict on B after B edited migrated file: {:?}",
        b.engine.list_conflicts(None)
    );

    // Reverse direction: A edits `docs/same2.md` -> B must receive it cleanly with zero conflicts.
    tokio::time::sleep(Duration::from_millis(50)).await;
    fs::write(a.folder_dir.join("docs/same2.md"), "edited on A after migration\n").unwrap();
    a.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(b.folder_dir.join("docs/same2.md")).ok().as_deref()
            == Some("edited on A after migration\n")
    })
    .await;
    assert!(a.engine.list_conflicts(None).is_empty());
    assert!(b.engine.list_conflicts(None).is_empty());

    // Regression: NFD/NFC accented filename (like macOS APFS decomposed UTF-8) must NOT trigger
    // a false "case-only filename collision" when updated from peer B.
    let nfd_name = "cafe\u{0301}_n\u{0303}.txt";
    let nfc_name = "caf\u{00E9}_\u{00F1}.txt";
    fs::write(a.folder_dir.join(nfd_name), "v1 accented").unwrap();
    a.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(b.folder_dir.join(nfc_name)).ok().as_deref() == Some("v1 accented")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    fs::write(b.folder_dir.join(nfc_name), "v2 accented").unwrap();
    b.engine.clone().scan_full_folder("test").await;
    // Linux renames the file to NFC on disk; APFS finds it under either form.
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(a.folder_dir.join(nfc_name)).ok().as_deref() == Some("v2 accented")
    })
    .await;
    assert!(a.engine.status().folders[0].last_error.is_none());

    // Regression: touching an identical file with a newer mtime on B (e.g. static site rebuild)
    // must update A's on-disk mtime in the ClockOrder::Less fast-path so neither host re-scans
    // it in a loop and a subsequent delete from B succeeds immediately without drift errors.
    let rebuilt = "rebuilt identical artifact\n";
    fs::write(b.folder_dir.join("docs/rebuilt.html"), rebuilt).unwrap();
    set_mtime_secs(&b.folder_dir.join("docs/rebuilt.html"), 1_760_000_200);
    b.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(a.folder_dir.join("docs/rebuilt.html")).ok().as_deref() == Some(rebuilt)
    })
    .await;
    // B rewrites identical bytes with +200s mtime.
    fs::write(b.folder_dir.join("docs/rebuilt.html"), rebuilt).unwrap();
    set_mtime_secs(&b.folder_dir.join("docs/rebuilt.html"), 1_760_000_400);
    b.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(a.folder_dir.join("docs/rebuilt.html"))
            .map(|m| m.mtime() == 1_760_000_400)
            .unwrap_or(false)
    })
    .await;
    // Full scan on A and B must now find ZERO changes (no ping-pong!).
    let seq_a_before = a.engine.status().folders[0].local_seq;
    let seq_b_before = b.engine.status().folders[0].local_seq;
    a.engine.clone().scan_full_folder("test").await;
    b.engine.clone().scan_full_folder("test").await;
    assert_eq!(a.engine.status().folders[0].local_seq, seq_a_before, "A re-indexed unchanged file!");
    assert_eq!(b.engine.status().folders[0].local_seq, seq_b_before, "B re-indexed unchanged file!");
    // Deleting the rebuilt file on B must propagate cleanly to A with zero drift errors!
    fs::remove_file(b.folder_dir.join("docs/rebuilt.html")).unwrap();
    b.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        !a.folder_dir.join("docs/rebuilt.html").exists()
    })
    .await;
    assert!(a.engine.status().folders[0].last_error.is_none());

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn asymmetric_stignore_lightweight_laptop_and_deletable_dirs() {
    let (a, b) = start_pair(
        true,
        false,
        |fa| {
            // A = laptop lightweight mode: ignores /outputs, /archive, (?d).git, .config except settings.toml
            fs::write(
                fa.join(".stignore"),
                "#include .stignore.local\n#include .stignore.shared\n",
            )
            .unwrap();
            fs::write(fa.join(".stignore.local"), "(?d)/outputs\n(?d)/archive\n").unwrap();
            fs::write(
                fa.join(".stignore.shared"),
                "(?d).git\n*.log\n.stignore\n.stignore.local\n!.config/settings.toml\n(?d).config\n",
            )
            .unwrap();
        },
        |fb| {
            // B = always-on server: keeps /outputs and /archive LIVE!
            fs::write(fb.join(".stignore"), "#include .stignore.shared\n").unwrap();
            fs::write(
                fb.join(".stignore.shared"),
                "(?d).git\n*.log\n.stignore\n.stignore.local\n!.config/settings.toml\n(?d).config\n",
            )
            .unwrap();
            fs::create_dir_all(fb.join("outputs")).unwrap();
            fs::write(fb.join("outputs/heavy.bin"), vec![1u8; 4096]).unwrap();
            fs::create_dir_all(fb.join("archive")).unwrap();
            fs::write(fb.join("archive/points.json"), "[1,2,3]").unwrap();
            fs::create_dir_all(fb.join(".config")).unwrap();
            fs::write(fb.join(".config/settings.toml"), "model = \"x\"").unwrap();
            fs::write(fb.join(".config/auth.json"), "secret").unwrap();
            fs::create_dir_all(fb.join(".git")).unwrap();
            fs::write(fb.join(".git/HEAD"), "ref: refs/heads/main").unwrap();
            fs::create_dir_all(fb.join("tempdir")).unwrap();
            fs::write(fb.join("tempdir/file.txt"), "hi").unwrap();
            fs::create_dir_all(fb.join("keepdir")).unwrap();
            fs::write(fb.join("keepdir/file.txt"), "hi").unwrap();
        },
    )
    .await;

    // A should pull `.config/settings.toml`, `tempdir/file.txt`, `keepdir/file.txt`
    wait_until(Duration::from_secs(6), || {
        fs::read_to_string(a.folder_dir.join(".config/settings.toml")).ok().as_deref()
            == Some("model = \"x\"")
            && a.folder_dir.join("tempdir/file.txt").exists()
            && a.folder_dir.join("keepdir/file.txt").exists()
    })
    .await;

    // A MUST NOT pull ignored paths; B MUST STILL KEEP /outputs & /archive!
    assert!(!a.folder_dir.join("outputs").exists());
    assert!(!a.folder_dir.join("archive").exists());
    assert!(!a.folder_dir.join(".config/auth.json").exists());
    assert!(!a.folder_dir.join(".git").exists());
    assert!(b.folder_dir.join("outputs/heavy.bin").exists());
    assert!(b.folder_dir.join("archive/points.json").exists());

    // Put a (?d)-ignored `.git/x` inside A's `tempdir`, and a non-(?d)-ignored `x.log` inside A's `keepdir`.
    fs::create_dir_all(a.folder_dir.join("tempdir/.git")).unwrap();
    fs::write(a.folder_dir.join("tempdir/.git/x"), "junk").unwrap();
    fs::write(a.folder_dir.join("keepdir/x.log"), "keep me").unwrap();

    // Delete both dirs on B -> `tempdir` should be deleted on A (including (?d).git), while `keepdir/x.log` stays!
    fs::remove_dir_all(b.folder_dir.join("tempdir")).unwrap();
    fs::remove_dir_all(b.folder_dir.join("keepdir")).unwrap();
    b.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        !a.folder_dir.join("tempdir").exists() && !a.folder_dir.join("keepdir/file.txt").exists()
    })
    .await;
    assert!(a.folder_dir.join("keepdir/x.log").exists());

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn multiblock_delta_transfer_and_whole_file_rename_reuse() {
    // 2 MiB pseudo-random incompressible payload (16 x 128 KiB blocks)
    let mut payload = vec![0u8; 2 * 1024 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(2654435761) >> 16) ^ i) as u8;
    }

    let (a, b) = start_pair(true, false, |_| {}, |_| {}).await;
    wait_until(Duration::from_secs(5), || {
        a.engine.status().peers.iter().any(|p| p.connected)
    })
    .await;

    fs::write(a.folder_dir.join("big.bin"), &payload).unwrap();
    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(10), || {
        fs::metadata(b.folder_dir.join("big.bin")).map(|m| m.len()).ok() == Some(payload.len() as u64)
    })
    .await;
    assert_eq!(fs::read(b.folder_dir.join("big.bin")).unwrap(), payload);

    // Measure bytes received on B before editing 64 bytes inside block #5.
    let rx_before_delta = b.engine.status().peers[0].bytes_recv;
    let mut edited = payload.clone();
    let offset = 5 * 128 * 1024 + 100;
    for byte in &mut edited[offset..offset + 64] {
        *byte ^= 0xFF;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    fs::write(a.folder_dir.join("big.bin"), &edited).unwrap();
    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(10), || {
        fs::read(b.folder_dir.join("big.bin")).ok().as_deref() == Some(edited.as_slice())
    })
    .await;
    let rx_after_delta = b.engine.status().peers[0].bytes_recv;
    let delta_bytes = rx_after_delta.saturating_sub(rx_before_delta);
    assert!(
        delta_bytes < 300_000,
        "expected 1-block delta (~131 KiB), transferred {delta_bytes} bytes!"
    );

    // True mv rename of the 2 MiB file on A -> B should reuse whole file locally with almost 0 bytes on wire!
    let rx_before_rename = b.engine.status().peers[0].bytes_recv;
    fs::rename(a.folder_dir.join("big.bin"), a.folder_dir.join("big_moved.bin")).unwrap();
    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        fs::metadata(b.folder_dir.join("big_moved.bin")).map(|m| m.len()).ok() == Some(edited.len() as u64)
            && !b.folder_dir.join("big.bin").exists()
    })
    .await;
    assert_eq!(fs::read(b.folder_dir.join("big_moved.bin")).unwrap(), edited);
    let rename_wire_bytes = b.engine.status().peers[0]
        .bytes_recv
        .saturating_sub(rx_before_rename);
    assert!(
        rename_wire_bytes < 10_000,
        "expected whole-file local hash reuse on true rename (<10 KiB metadata), got {rename_wire_bytes} bytes!"
    );

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn symlinks_unicode_nfc_permissions_and_marker_guard() {
    let (a, b) = start_pair(false, false, |_| {}, |_| {}).await;
    wait_until(Duration::from_secs(5), || {
        a.engine.status().peers.iter().any(|p| p.connected)
    })
    .await;

    // Executable script + symlink + NFD unicode filename.
    let script = a.folder_dir.join("run.sh");
    fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    symlink("run.sh", a.folder_dir.join("run-link")).unwrap();
    // NFD "cafe\u{0301}.txt" -> normalized to NFC "caf\u{00e9}.txt"
    fs::write(a.folder_dir.join("cafe\u{0301}.txt"), "coffee").unwrap();

    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        b.folder_dir.join("run.sh").exists()
            && fs::symlink_metadata(b.folder_dir.join("run-link")).is_ok()
            && fs::read_to_string(b.folder_dir.join("caf\u{00e9}.txt")).ok().as_deref() == Some("coffee")
    })
    .await;

    let mode_b = fs::metadata(b.folder_dir.join("run.sh")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_b, 0o755, "executable bit should be preserved when ignore_perms=false");
    assert_eq!(
        fs::read_link(b.folder_dir.join("run-link")).unwrap().to_str().unwrap(),
        "run.sh"
    );

    // Marker guard: remove `.stfolder` on A and remove `run.sh` on A -> A must refuse to scan
    // and B's `run.sh` must remain untouched!
    fs::remove_dir_all(a.folder_dir.join(".stfolder")).unwrap();
    fs::remove_file(a.folder_dir.join("run.sh")).unwrap();
    a.engine.clone().scan_full_folder("test").await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(b.folder_dir.join("run.sh").exists(), "missing marker must never cause remote deletion");
    assert_eq!(a.engine.status().folders[0].state, "error");

    a.shutdown();
    b.shutdown();
}

#[test]
fn import_syncthing_xml_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let xml_path = dir.path().join("config.xml");
    fs::write(
        &xml_path,
        r#"<configuration version="52">
    <folder id="notes" label="Notes" path="/tmp/notes" type="sendreceive" rescanIntervalS="21600" fsWatcherEnabled="true" fsWatcherDelayS="10" ignorePerms="false" autoNormalize="true">
        <minDiskFree unit="%">1</minDiskFree>
        <versioning type="staggered">
            <param key="maxAge" val="31536000"></param>
            <cleanupIntervalS>3600</cleanupIntervalS>
            <fsPath></fsPath>
        </versioning>
        <maxConflicts>10</maxConflicts>
        <markerName>.stfolder</markerName>
    </folder>
    <folder id="work" label="Work" path="/tmp/work" type="sendreceive" rescanIntervalS="21600" fsWatcherEnabled="true" fsWatcherDelayS="10" ignorePerms="true" autoNormalize="true">
        <minDiskFree unit="">0</minDiskFree>
        <versioning type="staggered">
            <param key="maxAge" val="7776000" />
            <cleanupIntervalS>3600</cleanupIntervalS>
            <fsPath>/tmp/versions/work</fsPath>
        </versioning>
        <maxConflicts>10</maxConflicts>
        <markerName>.stfolder</markerName>
    </folder>
    <device id="AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA" name="peer-server">
        <address>tcp://198.51.100.10:22000</address>
        <paused>false</paused>
    </device>
</configuration>"#,
    )
    .unwrap();

    let cfg = import_syncthing_xml(&xml_path, Some("laptop".into())).unwrap();
    assert_eq!(cfg.folders.len(), 2);
    let notes = cfg.folders.iter().find(|f| f.id == "notes").unwrap();
    let work = cfg.folders.iter().find(|f| f.id == "work").unwrap();

    assert!(!notes.ignore_perms);
    assert_eq!(notes.versioning.kind, "staggered");
    assert_eq!(notes.versioning.max_age_s, 31_536_000);
    assert_eq!(notes.max_conflicts, 10);

    assert!(work.ignore_perms);
    assert_eq!(work.versioning.kind, "staggered");
    assert_eq!(work.versioning.max_age_s, 7_776_000);
    assert_eq!(
        work.versioning.fs_path.as_deref(),
        Some(Path::new("/tmp/versions/work"))
    );
    assert!(cfg.peers.iter().any(|p| p.address.as_deref() == Some("198.51.100.10:22000")));
    let _ = SystemTime::now();
}

#[test]
fn import_syncthing_xml_decodes_escaped_characters() {
    let dir = tempfile::tempdir().unwrap();
    let xml_path = dir.path().join("config.xml");
    fs::write(
        &xml_path,
        r#"<configuration version="52">
    <folder id="rd" label="R&amp;D &#34;docs&#34;" path="/tmp/R&amp;D">
        <versioning type="staggered">
            <fsPath>/tmp/old &amp; Robin&#39;s versions</fsPath>
        </versioning>
    </folder>
</configuration>"#,
    )
    .unwrap();

    let cfg = import_syncthing_xml(&xml_path, Some("laptop".into())).unwrap();
    let f = &cfg.folders[0];
    assert_eq!(f.label, "R&D \"docs\"");
    assert_eq!(f.path, Path::new("/tmp/R&D"));
    assert_eq!(
        f.versioning.fs_path.as_deref(),
        Some(Path::new("/tmp/old & Robin's versions"))
    );
}

#[test]
fn import_syncthing_xml_keeps_tabs_and_cdata_and_rejects_unknown_entities() {
    let dir = tempfile::tempdir().unwrap();
    let xml_path = dir.path().join("config.xml");
    let import = |xml: &str| {
        fs::write(&xml_path, xml).unwrap();
        import_syncthing_xml(&xml_path, Some("laptop".into()))
    };

    let cfg = import(
        "<configuration><folder id=\"t\" path=\"/srv/Team\tDocs\"></folder>\
         <device id=\"AAAAAAA\"><address>tcp:<![CDATA[//]]>192.0.2.10:22000</address></device>\
         </configuration>",
    )
    .unwrap();
    assert_eq!(cfg.folders[0].path, Path::new("/srv/Team\tDocs"));
    assert_eq!(cfg.peers[0].address.as_deref(), Some("192.0.2.10:22000"));

    assert!(import("<configuration><folder id=\"t\" path=\"/a&nope;b\"></folder></configuration>").is_err());
    assert!(
        import("<configuration><folder id=\"t\"><markerName>a&nope;b</markerName></folder></configuration>")
            .is_err()
    );
}

#[tokio::test]
async fn conflict_delete_vs_modify_preserves_live_file() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let state_a = dir_a.path().join("state");
    let state_b = dir_b.path().join("state");
    let folder_a = dir_a.path().join("folder");
    let folder_b = dir_b.path().join("folder");
    fs::create_dir_all(folder_a.join(".stfolder")).unwrap();
    fs::create_dir_all(folder_b.join(".stfolder")).unwrap();
    fs::write(folder_a.join("vital.txt"), "v1").unwrap();

    let id_a = Identity::load_or_generate(&state_a).unwrap();
    let id_b = Identity::load_or_generate(&state_b).unwrap();

    let make_cfg = |name: &str, state: &Path, folder: &Path, peer_name: &str, peer_id: &str, peer_addr: Option<String>| Config {
        device: DeviceConfig {
            name: name.into(),
            short_id: None,
            listen: "127.0.0.1:0".into(),
            state_dir: Some(state.to_path_buf()),
        },
        peers: vec![PeerConfig {
            name: peer_name.into(),
            device_id: peer_id.into(),
            address: peer_addr,
            paused: false,
        }],
        folders: vec![make_folder_cfg("test", folder.to_path_buf(), true, false)],
        options: OptionsConfig {
            reconnect_interval_s: 1,
            ..OptionsConfig::default()
        },
    };

    // Phase 1: sync v1 from A -> B.
    let eng_b = SyncEngine::new(
        make_cfg("b", &state_b, &folder_b, "a", &id_a.device_id.to_formatted_string(), None),
        state_b.clone(),
    ).unwrap();
    let (sd_b1, rx_b1) = watch::channel(false);
    let addr_b1 = eng_b.clone().run(rx_b1).await.unwrap();

    let eng_a = SyncEngine::new(
        make_cfg("a", &state_a, &folder_a, "b", &id_b.device_id.to_formatted_string(), Some(addr_b1.to_string())),
        state_a.clone(),
    ).unwrap();
    let (sd_a1, rx_a1) = watch::channel(false);
    let _ = eng_a.clone().run(rx_a1).await.unwrap();

    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(folder_b.join("vital.txt")).ok().as_deref() == Some("v1")
    })
    .await;

    // Shut both down to simulate offline divergence.
    let _ = sd_a1.send(true);
    let _ = sd_b1.send(true);
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(eng_a);
    drop(eng_b);

    // Offline: A deletes vital.txt, B modifies vital.txt!
    fs::remove_file(folder_a.join("vital.txt")).unwrap();
    fs::write(folder_b.join("vital.txt"), "v2 edited while A deleted").unwrap();
    set_mtime_secs(&folder_b.join("vital.txt"), 1_760_000_500);

    // Phase 2: reconnect -> live edit MUST win on BOTH nodes!
    let eng_b2 = SyncEngine::new(
        make_cfg("b", &state_b, &folder_b, "a", &id_a.device_id.to_formatted_string(), None),
        state_b.clone(),
    ).unwrap();
    let (sd_b2, rx_b2) = watch::channel(false);
    let addr_b2 = eng_b2.clone().run(rx_b2).await.unwrap();

    let eng_a2 = SyncEngine::new(
        make_cfg("a", &state_a, &folder_a, "b", &id_b.device_id.to_formatted_string(), Some(addr_b2.to_string())),
        state_a.clone(),
    ).unwrap();
    let (sd_a2, rx_a2) = watch::channel(false);
    let _ = eng_a2.clone().run(rx_a2).await.unwrap();

    wait_until(Duration::from_secs(6), || {
        fs::read_to_string(folder_a.join("vital.txt")).ok().as_deref()
            == Some("v2 edited while A deleted")
            && fs::read_to_string(folder_b.join("vital.txt")).ok().as_deref()
                == Some("v2 edited while A deleted")
    })
    .await;

    let _ = sd_a2.send(true);
    let _ = sd_b2.send(true);
}

#[tokio::test]
async fn live_fs_watcher_sync_and_stignore_hot_reload() {
    let (a, b) = start_pair(
        true,
        false,
        |fa| {
            fs::write(fa.join(".stignore"), "(?d)/deferred\n").unwrap();
        },
        |fb| {
            fs::create_dir_all(fb.join("deferred")).unwrap();
            fs::write(fb.join("deferred/secret.txt"), "initially ignored on A").unwrap();
        },
    )
    .await;

    wait_until(Duration::from_secs(5), || {
        a.engine.status().peers.iter().any(|p| p.connected)
    })
    .await;

    // 1. Write file on A WITHOUT calling scan_full_folder -> FSEvents/inotify watcher must sync it!
    fs::write(a.folder_dir.join("live_watch.txt"), "synced via OS watcher").unwrap();
    wait_until(Duration::from_secs(6), || {
        fs::read_to_string(b.folder_dir.join("live_watch.txt")).ok().as_deref()
            == Some("synced via OS watcher")
    })
    .await;

    // 2. Verify `/deferred` was NOT pulled on A while ignored, and still exists on B.
    assert!(!a.folder_dir.join("deferred/secret.txt").exists());
    assert!(b.folder_dir.join("deferred/secret.txt").exists());

    // 3. Hot-edit `.stignore` on A to un-ignore `/deferred` -> watcher reloads ignore + pulls from B!
    fs::write(a.folder_dir.join(".stignore"), "// nothing ignored\n").unwrap();
    wait_until(Duration::from_secs(6), || {
        fs::read_to_string(a.folder_dir.join("deferred/secret.txt")).ok().as_deref()
            == Some("initially ignored on A")
    })
    .await;

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn case_only_rename_does_not_clobber_file() {
    let (a, b) = start_pair(true, false, |_| {}, |_| {}).await;
    wait_until(Duration::from_secs(5), || {
        a.engine.status().peers.iter().any(|p| p.connected)
    })
    .await;

    fs::write(a.folder_dir.join("Readme.md"), "hello case").unwrap();
    a.engine.clone().scan_full_folder("test").await;
    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(b.folder_dir.join("Readme.md")).ok().as_deref() == Some("hello case")
    })
    .await;

    // Rename Readme.md -> README.md on A and scan.
    fs::rename(a.folder_dir.join("Readme.md"), a.folder_dir.join("README.md")).unwrap();
    a.engine.clone().scan_full_folder("test").await;

    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(b.folder_dir.join("README.md")).ok().as_deref() == Some("hello case")
    })
    .await;
    // Wait briefly and make sure README.md was NOT subsequently deleted!
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fs::read_to_string(b.folder_dir.join("README.md")).unwrap(),
        "hello case"
    );

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn unreadable_subtree_and_missing_include_and_symlink_escape_guards() {
    // 1. Unreadable subtree on A must NOT tombstone B's intact copy.
    let (a, b) = start_pair(
        true,
        false,
        |fa| {
            fs::create_dir_all(fa.join("locked")).unwrap();
            fs::write(fa.join("locked/data.txt"), "precious").unwrap();
        },
        |_| {},
    )
    .await;

    wait_until(Duration::from_secs(5), || {
        fs::read_to_string(b.folder_dir.join("locked/data.txt")).ok().as_deref() == Some("precious")
    })
    .await;

    // Make `locked` unreadable on A and run a full scan.
    fs::set_permissions(a.folder_dir.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
    a.engine.clone().scan_full_folder("test").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Restore perms so TempDir cleanup succeeds.
    fs::set_permissions(a.folder_dir.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        fs::read_to_string(b.folder_dir.join("locked/data.txt")).unwrap(),
        "precious",
        "unreadable subtree must NEVER delete remote replica!"
    );

    // 2. Missing `#include` in `.stignore` must fail scan (never silently expose excluded files).
    fs::write(a.folder_dir.join(".stignore"), "#include missing.local\n").unwrap();
    a.engine.clone().scan_full_folder("test").await;
    assert_eq!(a.engine.status().folders[0].state, "error");

    // 3. Symlink ancestor path containment check.
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), a.folder_dir.join("escape_dir")).unwrap();
    assert!(
        syncthing_rs::versioning::ensure_no_symlink_ancestors(&a.folder_dir, "escape_dir/pwned.txt")
            .is_err()
    );

    // 4. Case-sensitive binary prefix query in StateDb (`Docs` must NOT match `docs`).
    let db_dir = tempfile::tempdir().unwrap();
    let db = syncthing_rs::db::StateDb::open(&db_dir.path().join("t.db"), 256).unwrap();
    db.ensure_folder("f").unwrap();
    for p in ["Docs/a.txt", "docs/b.txt"] {
        db.upsert_entry(
            "f",
            &syncthing_rs::db::FileEntry {
                path: p.into(),
                kind: syncthing_rs::db::EntryKind::File,
                size: 1,
                mtime_ns: 1,
                mode: 0o644,
                hash: [1u8; 32],
                block_size: 131072,
                blocks: vec![],
                symlink_target: None,
                deleted: false,
                clock: syncthing_rs::clock::VersionVector::new(),
                modified_by: 1,
                local_seq: 1,
            },
        )
        .unwrap();
    }
    let only_upper = db.list_live_under_prefix("f", "Docs").unwrap();
    assert_eq!(only_upper, vec!["Docs/a.txt".to_string()]);

    a.shutdown();
    b.shutdown();
}

#[test]
fn security_hardening_regressions() {
    use syncthing_rs::clock::VersionVector;
    use syncthing_rs::db::{EntryKind, FileEntry, StateDb};
    use syncthing_rs::hasher::open_regular_file_nofollow;
    use syncthing_rs::versioning::{archive_file, cleanup_versions, StaggeredConfig};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("folder");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "topsecret").unwrap();

    // 1. open_regular_file_nofollow rejects leaf symlink pointing outside root.
    symlink(outside.join("secret.txt"), root.join("leaf_link")).unwrap();
    assert!(open_regular_file_nofollow(&root.join("leaf_link")).is_err());

    // 2. versioning::archive_file & cleanup_versions reject symlink versions_root AND symlink subdirs.
    symlink(&outside, root.join(".stversions")).unwrap();
    fs::write(root.join("a.txt"), "hello").unwrap();
    let stag = StaggeredConfig {
        enabled: true,
        fs_path: None,
        max_age_s: 86_400,
        cleanup_interval_s: 3600,
    };
    assert!(archive_file(&stag, &root, "a.txt").is_err());
    assert!(cleanup_versions(&stag, &root).is_err());

    // Replace symlink .stversions with real dir, plant symlink inside .stversions/sub -> outside.
    fs::remove_file(root.join(".stversions")).unwrap();
    fs::create_dir_all(root.join(".stversions")).unwrap();
    symlink(&outside, root.join(".stversions/sub")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/p.plist"), "payload").unwrap();
    assert!(archive_file(&stag, &root, "sub/p.plist").is_err());

    // 3. VersionVector saturates on u64::MAX and normalizes unsorted/duplicate pairs.
    let mut vv = VersionVector::from_normalized(vec![(2, 5), (1, u64::MAX), (2, 9)]);
    assert_eq!(vv.counters, vec![(1, u64::MAX), (2, 9)]);
    vv.update(1, 1);
    assert_eq!(vv.get(1), u64::MAX);

    // 4. StateDb tightens state_dir (0700) & state.db (0600) and never overflows folder_stats on Dir size=i64::MAX.
    let state_dir = tmp.path().join("state");
    let db_path = state_dir.join("state.db");
    let db = StateDb::open(&db_path, 256).unwrap();
    assert_eq!(fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
    db.ensure_folder("f").unwrap();
    for p in ["d1", "d2"] {
        db.upsert_entry(
            "f",
            &FileEntry {
                path: p.into(),
                kind: EntryKind::Dir,
                size: i64::MAX as u64,
                mtime_ns: 1,
                mode: 0o755,
                hash: [0u8; 32],
                block_size: 0,
                blocks: vec![],
                symlink_target: None,
                deleted: false,
                clock: VersionVector::new(),
                modified_by: 1,
                local_seq: 1,
            },
        )
        .unwrap();
    }
    let stats = db.folder_stats("f").unwrap();
    assert_eq!(stats.dirs, 2);
    assert_eq!(stats.bytes, 0);
}

#[tokio::test]
async fn changed_folder_path_stops_sync_and_new_id_merges() {
    async fn start(cfg: Config, state: &Path) -> (Arc<SyncEngine>, watch::Sender<bool>, std::net::SocketAddr) {
        let eng = SyncEngine::new(cfg, state.to_path_buf()).unwrap();
        let (tx, rx) = watch::channel(false);
        let addr = eng.clone().run(rx).await.unwrap();
        (eng, tx, addr)
    }
    let settle = || tokio::time::sleep(Duration::from_millis(500));

    let (a, b) = start_pair(
        true,
        false,
        |f| {
            fs::write(f.join("same.txt"), "same").unwrap();
            fs::write(f.join("from_a.txt"), "synced from A").unwrap();
            fs::write(f.join("deleted_before_restart.txt"), "x").unwrap();
        },
        |f| fs::write(f.join("same.txt"), "same").unwrap(),
    )
    .await;
    wait_until(Duration::from_secs(5), || {
        b.folder_dir.join("from_a.txt").exists() && b.folder_dir.join("deleted_before_restart.txt").exists()
    })
    .await;
    settle().await;

    // Restart A with the folder pointing at another directory that also has a marker.
    let _ = a.shutdown_tx.send(true);
    settle().await;
    let new_root = a._dir.path().join("elsewhere");
    fs::create_dir_all(&new_root).unwrap();
    fs::write(new_root.join("same.txt"), "same").unwrap();
    fs::write(new_root.join("from_a.txt"), "older copy").unwrap();
    set_mtime_secs(&new_root.join("from_a.txt"), 1_700_000_000);
    let mut cfg_a = a.engine.config.clone();
    cfg_a.folders[0].path = new_root.clone();

    // The path change is caught with or without a marker in the new directory.
    let (eng, stop, _) = start(cfg_a.clone(), &a.state_dir).await;
    let st = eng.status();
    assert!(st.folders[0].paused);
    assert!(st.folders[0].last_error.as_deref().unwrap().contains("folder path changed"));
    let _ = stop.send(true);
    settle().await;
    fs::create_dir(new_root.join(".stfolder")).unwrap();

    let (eng, stop, _) = start(cfg_a.clone(), &a.state_dir).await;
    wait_until(Duration::from_secs(5), || eng.status().peers.iter().any(|p| p.connected)).await;
    fs::write(b.folder_dir.join("new_on_b.txt"), "new").unwrap();
    b.engine.clone().scan_full_folder("test").await;
    fs::write(new_root.join("new_on_a.txt"), "new").unwrap();
    eng.clone().scan_full_folder("test").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let st = eng.status();
    assert_eq!(st.folders[0].state, "error");
    assert!(st.folders[0].last_error.as_deref().unwrap().contains("folder path changed"));
    assert!(b.folder_dir.join("deleted_before_restart.txt").exists(), "peer lost a file");
    assert_eq!(fs::read_to_string(b.folder_dir.join("from_a.txt")).unwrap(), "synced from A");
    assert!(!b.folder_dir.join("new_on_a.txt").exists());
    assert!(!new_root.join("deleted_before_restart.txt").exists());
    assert!(!new_root.join("new_on_b.txt").exists());
    let _ = stop.send(true);

    // With a new folder ID on both devices the directories merge and nothing is lost.
    let _ = b.shutdown_tx.send(true);
    settle().await;
    let mut cfg_b = b.engine.config.clone();
    cfg_b.folders[0].id = "moved".into();
    let (eng_b, stop_b, addr_b) = start(cfg_b, &b.state_dir).await;
    cfg_a.folders[0].id = "moved".into();
    cfg_a.peers[0].address = Some(addr_b.to_string());
    let (eng_a, stop_a, _) = start(cfg_a, &a.state_dir).await;
    wait_until(Duration::from_secs(8), || {
        new_root.join("deleted_before_restart.txt").exists()
            && new_root.join("new_on_b.txt").exists()
            && b.folder_dir.join("new_on_a.txt").exists()
            && fs::read_to_string(new_root.join("from_a.txt")).ok().as_deref() == Some("synced from A")
    })
    .await;
    settle().await;
    assert_eq!(fs::read_to_string(b.folder_dir.join("from_a.txt")).unwrap(), "synced from A");
    let conflicts = eng_a.list_conflicts(None);
    assert_eq!(conflicts.len(), 1, "{conflicts:?}");
    assert_eq!(fs::read_to_string(new_root.join(&conflicts[0].1)).unwrap(), "older copy");
    assert!(eng_b.status().folders[0].last_error.is_none());

    let _ = stop_a.send(true);
    let _ = stop_b.send(true);
}

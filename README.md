# syncthing-rs

Ultra-lean Rust background file sync daemon inspired by Syncthing, built for fast peer-to-peer syncing between macOS and Linux with minimal memory, CPU, and disk footprint.

## What it keeps from Syncthing

- **Bidirectional continuous sync** with vector-clock causality (`VersionVector`).
- **Deterministic conflict resolution** with Syncthing conflict naming (`<stem>.sync-conflict-YYYYMMDD-HHMMSS-<SHORTID>.<ext>`), delete-vs-modify safety (live always wins), content-identical fast-path (zero spurious conflicts on initial migration), and `max_conflicts` limit.
- **Full `.stignore` compatibility**: `#include`, `//` comments, `(?d)` deletable ignores, `(?i)` case-insensitive, `!` negation (e.g. `!.config/settings.toml` before `(?d).config`), rooted `/path`, unrooted globs, asymmetric per-host ignores (e.g. lightweight laptop exclusions never delete files on the peer), and hot-reload on `.stignore` edits.
- **Staggered file versioning**: exact Syncthing intervals (30s / 1h / 1d / 7d / `maxAge`) and `<stem>~YYYYMMDD-HHMMSS.<ext>` format in `.stversions` or custom `fs_path`.
- **Block-level delta sync + rename reuse**: SIMD BLAKE3 hashing, dynamic 128 KiB–1 MiB blocks, local existing-file block reuse, whole-file hash lookup for moves/renames, atomic temp-file writes + `fsync` + `rename`.
- **OS-native watching**: single macOS FSEvents handle; selective ignore-pruned Linux `inotify` watches (zero watches spent on `.git`/`node_modules`/`.venv`).
- **Safety & fidelity**: `.stfolder` marker guard, `min_disk_free_pct` check, Unicode NFC normalization (`auto_normalize`), symlinks, per-folder `ignore_perms`, macOS case-only rename protection, mutual TLS 1.3 pinned peer certs.

## What it drops

No menu bar wrapper, no embedded web GUI, no Go GC, no global/local discovery, no STUN/NAT-PMP/UPnP, no relays, no telemetry/crash reporting, and automatic tombstone GC once peers acknowledge deletions.

## CLI

```sh
syncthing-rs init
syncthing-rs device-id
syncthing-rs import-syncthing --xml /path/to/syncthing/config.xml
syncthing-rs serve [--config PATH]
syncthing-rs status [--json]
syncthing-rs scan [FOLDER_ID]
syncthing-rs conflicts [FOLDER_ID]
```

## Moving a folder

If a folder's `path` points to a different directory than before, that folder stops syncing and `status` shows an error. Otherwise files missing from the new directory would count as deleted on the other devices too.

Either restore the old path, or give the folder a new `id` on every device and restart them. It then syncs like a newly added folder: identical files match up, missing files are copied over, and files that differ follow the normal conflict rules.

When updating from a version without this check, start the new version once with the old path before changing it. That first start records the current directory.

This check compares paths. If you replace the directory itself and keep the same path, leave out `.stfolder` until the contents are complete.

## Service templates

- macOS `launchd`: [deploy/syncthing-rs.plist](deploy/syncthing-rs.plist) (replace `/path/to/...` placeholders with your install/log paths)
- Linux `systemd --user`: [deploy/syncthing-rs.service](deploy/syncthing-rs.service)

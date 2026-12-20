use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::clock::VersionVector;
use crate::hasher::{decode_blocks, encode_blocks};

pub const MAX_BLOCKS_PER_FILE: usize = 65_536;

fn de_bounded_blocks<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<[u8; 32]>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_BLOCKS_PER_FILE} block hashes")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if let Some(hint) = seq.size_hint()
                && hint > MAX_BLOCKS_PER_FILE
            {
                return Err(serde::de::Error::custom("block list exceeds limit"));
            }
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(256));
            while let Some(elem) = seq.next_element()? {
                if out.len() >= MAX_BLOCKS_PER_FILE {
                    return Err(serde::de::Error::custom("block list exceeds limit"));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Visitor)
}

#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EntryKind {
    File = 0,
    Dir = 1,
    Symlink = 2,
}

impl EntryKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Dir,
            2 => Self::Symlink,
            _ => Self::File,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ns: i64,
    pub mode: u32,
    pub hash: [u8; 32],
    pub block_size: u32,
    /// Non-empty only for multi-block regular files.
    #[serde(deserialize_with = "de_bounded_blocks")]
    pub blocks: Vec<[u8; 32]>,
    pub symlink_target: Option<String>,
    pub deleted: bool,
    pub clock: VersionVector,
    pub modified_by: u64,
    pub local_seq: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FolderStats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub deleted: u64,
    pub bytes: u64,
    pub local_seq: u64,
}

#[derive(Debug, Clone)]
pub struct FolderMeta {
    pub epoch: u64,
    pub local_seq: u64,
    pub version_counter: u64,
    pub ignore_fp: [u8; 32],
}

pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn open(path: &Path, cache_kib: u32) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        // Ultra-low memory & bounded disk footprint pragmas.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "cache_size", -(cache_kib as i64))?;
        conn.pragma_update(None, "journal_size_limit", 2 * 1024 * 1024i64)?;
        conn.pragma_update(None, "temp_store", "FILE")?;
        conn.pragma_update(None, "busy_timeout", 5000i64)?;

        let auto_vac: i64 = conn.pragma_query_value(None, "auto_vacuum", |r| r.get(0))?;
        if auto_vac == 0 {
            // Only effective on fresh DB; harmless no-op on existing DB unless vacuumed.
            let _ = conn.pragma_update(None, "auto_vacuum", "INCREMENTAL");
        }

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS folder_meta (
                folder_id TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL,
                local_seq INTEGER NOT NULL DEFAULT 0,
                version_counter INTEGER NOT NULL DEFAULT 0,
                ignore_fp BLOB NOT NULL
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS folder_root (
                folder_id TEXT PRIMARY KEY,
                root BLOB NOT NULL
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS peer_progress (
                folder_id TEXT NOT NULL,
                peer_id INTEGER NOT NULL,
                sent_ack_seq INTEGER NOT NULL DEFAULT 0,
                recv_max_seq INTEGER NOT NULL DEFAULT 0,
                remote_epoch INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (folder_id, peer_id)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS entries (
                folder_id TEXT NOT NULL,
                path TEXT NOT NULL,
                kind INTEGER NOT NULL,
                size INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                hash BLOB NOT NULL,
                block_size INTEGER NOT NULL,
                blocks BLOB NOT NULL,
                symlink_target TEXT,
                deleted INTEGER NOT NULL,
                deleted_at INTEGER NOT NULL DEFAULT 0,
                clock BLOB NOT NULL,
                modified_by INTEGER NOT NULL,
                origin_peer INTEGER NOT NULL DEFAULT 0,
                local_seq INTEGER NOT NULL,
                UNIQUE (folder_id, path)
            );

            CREATE INDEX IF NOT EXISTS idx_entries_seq
                ON entries (folder_id, local_seq);

            CREATE INDEX IF NOT EXISTS idx_entries_hash
                ON entries (folder_id, hash)
                WHERE deleted = 0 AND kind = 0 AND size > 0;
            ",
        )?;

        let _ = conn.execute_batch("");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for ext in ["db-wal", "db-shm"] {
                let aux = path.with_extension(ext);
                if aux.exists() {
                    let _ = std::fs::set_permissions(&aux, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        Ok(Self { conn })
    }

    pub fn ensure_folder(&self, folder_id: &str) -> Result<FolderMeta, DbError> {
        if let Some(m) = self.get_folder_meta(folder_id)? {
            return Ok(m);
        }
        let epoch = now_unix_ns();
        let zero_fp = [0u8; 32];
        self.conn.execute(
            "INSERT INTO folder_meta (folder_id, epoch, local_seq, version_counter, ignore_fp)
             VALUES (?1, ?2, 0, 0, ?3)",
            params![folder_id, epoch as i64, &zero_fp[..]],
        )?;
        Ok(FolderMeta {
            epoch,
            local_seq: 0,
            version_counter: 0,
            ignore_fp: zero_fp,
        })
    }

    pub fn get_folder_meta(&self, folder_id: &str) -> Result<Option<FolderMeta>, DbError> {
        self.conn
            .query_row(
                "SELECT epoch, local_seq, version_counter, ignore_fp FROM folder_meta WHERE folder_id = ?1",
                params![folder_id],
                |row| {
                    let epoch = row.get::<_, i64>(0)? as u64;
                    let local_seq = row.get::<_, i64>(1)? as u64;
                    let version_counter = row.get::<_, i64>(2)? as u64;
                    let fp_blob: Vec<u8> = row.get(3)?;
                    let mut ignore_fp = [0u8; 32];
                    if fp_blob.len() == 32 {
                        ignore_fp.copy_from_slice(&fp_blob);
                    }
                    Ok(FolderMeta {
                        epoch,
                        local_seq,
                        version_counter,
                        ignore_fp,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Directory the folder's index was built from. Empty means a path change was not finished.
    pub fn get_folder_root(&self, folder_id: &str) -> Result<Option<Vec<u8>>, DbError> {
        self.conn
            .query_row(
                "SELECT root FROM folder_root WHERE folder_id = ?1",
                params![folder_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn set_folder_root(&self, folder_id: &str, root: &[u8]) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO folder_root (folder_id, root) VALUES (?1, ?2)
             ON CONFLICT(folder_id) DO UPDATE SET root = excluded.root",
            params![folder_id, root],
        )?;
        Ok(())
    }

    /// Drop the folder's index and peer progress so it syncs like a newly added folder.
    /// `version_counter` is kept: peers have already seen clocks up to that value.
    pub fn reset_folder(&self, folder_id: &str) -> Result<(), DbError> {
        self.ensure_folder(folder_id)?;
        self.begin()?;
        let res = (|| -> Result<(), DbError> {
            self.set_folder_root(folder_id, b"")?;
            self.conn
                .execute("DELETE FROM entries WHERE folder_id = ?1", params![folder_id])?;
            self.conn
                .execute("DELETE FROM peer_progress WHERE folder_id = ?1", params![folder_id])?;
            self.conn.execute(
                "UPDATE folder_meta SET epoch = ?2, local_seq = 0, ignore_fp = ?3 WHERE folder_id = ?1",
                params![folder_id, now_unix_ns() as i64, &[0u8; 32][..]],
            )?;
            self.commit()
        })();
        if res.is_err() {
            self.rollback();
        }
        res
    }

    pub fn update_ignore_fp(&self, folder_id: &str, fp: &[u8; 32]) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE folder_meta SET ignore_fp = ?2 WHERE folder_id = ?1",
            params![folder_id, &fp[..]],
        )?;
        Ok(())
    }

    pub fn next_seq_and_version(&self, folder_id: &str) -> Result<(u64, u64), DbError> {
        let mut meta = self.ensure_folder(folder_id)?;
        meta.local_seq += 1;
        meta.version_counter += 1;
        self.conn.execute(
            "UPDATE folder_meta SET local_seq = ?2, version_counter = ?3 WHERE folder_id = ?1",
            params![folder_id, meta.local_seq as i64, meta.version_counter as i64],
        )?;
        Ok((meta.local_seq, meta.version_counter))
    }

    pub fn next_seq_only(&self, folder_id: &str) -> Result<u64, DbError> {
        let mut meta = self.ensure_folder(folder_id)?;
        meta.local_seq += 1;
        self.conn.execute(
            "UPDATE folder_meta SET local_seq = ?2 WHERE folder_id = ?1",
            params![folder_id, meta.local_seq as i64],
        )?;
        Ok(meta.local_seq)
    }

    pub fn get_entry(&self, folder_id: &str, path: &str) -> Result<Option<FileEntry>, DbError> {
        self.conn
            .query_row(
                "SELECT path, kind, size, mtime_ns, mode, hash, block_size, blocks,
                        symlink_target, deleted, clock, modified_by, local_seq
                 FROM entries WHERE folder_id = ?1 AND path = ?2",
                params![folder_id, path],
                row_to_entry,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn upsert_entry(&self, folder_id: &str, entry: &FileEntry) -> Result<(), DbError> {
        self.upsert_entry_with_origin(folder_id, entry, 0)
    }

    pub fn upsert_entry_with_origin(
        &self,
        folder_id: &str,
        entry: &FileEntry,
        origin_peer: u64,
    ) -> Result<(), DbError> {
        let blocks_blob = encode_blocks(&entry.blocks);
        let clock_blob = entry.clock.to_bytes();
        let deleted_at = if entry.deleted { now_unix_s() } else { 0 };
        let stored_size: i64 = if entry.deleted || entry.kind != EntryKind::File {
            0
        } else {
            entry.size.min(i64::MAX as u64) as i64
        };
        self.conn.execute(
            "INSERT INTO entries (
                folder_id, path, kind, size, mtime_ns, mode, hash, block_size,
                blocks, symlink_target, deleted, deleted_at, clock, modified_by, origin_peer, local_seq
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
             ON CONFLICT(folder_id, path) DO UPDATE SET
                kind=excluded.kind,
                size=excluded.size,
                mtime_ns=excluded.mtime_ns,
                mode=excluded.mode,
                hash=excluded.hash,
                block_size=excluded.block_size,
                blocks=excluded.blocks,
                symlink_target=excluded.symlink_target,
                deleted=excluded.deleted,
                deleted_at=excluded.deleted_at,
                clock=excluded.clock,
                modified_by=excluded.modified_by,
                origin_peer=excluded.origin_peer,
                local_seq=excluded.local_seq",
            params![
                folder_id,
                entry.path,
                entry.kind as u8 as i64,
                stored_size,
                entry.mtime_ns,
                entry.mode as i64,
                &entry.hash[..],
                entry.block_size as i64,
                &blocks_blob[..],
                entry.symlink_target,
                if entry.deleted { 1i64 } else { 0i64 },
                deleted_at,
                &clock_blob[..],
                entry.modified_by as i64,
                origin_peer as i64,
                entry.local_seq as i64,
            ],
        )?;
        Ok(())
    }

    /// Remove a locally-ignored entry from DB WITHOUT creating a tombstone.
    pub fn forget_entry(&self, folder_id: &str, path: &str) -> Result<(), DbError> {
        self.conn.execute(
            "DELETE FROM entries WHERE folder_id = ?1 AND path = ?2",
            params![folder_id, path],
        )?;
        Ok(())
    }

    pub fn list_live_paths(&self, folder_id: &str) -> Result<Vec<String>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT path FROM entries WHERE folder_id = ?1 AND deleted = 0",
        )?;
        let rows = stmt.query_map(params![folder_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Stream live paths and return ONLY those for which `predicate` returns true
    /// (avoids allocating a Vec<String> for tens of thousands of unchanged paths).
    pub fn filter_live_paths<F>(&self, folder_id: &str, mut predicate: F) -> Result<Vec<String>, DbError>
    where
        F: FnMut(&str) -> bool,
    {
        let mut stmt = self.conn.prepare(
            "SELECT path FROM entries WHERE folder_id = ?1 AND deleted = 0",
        )?;
        let mut rows = stmt.query(params![folder_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let p = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            if predicate(p) {
                out.push(p.to_string());
            }
        }
        Ok(out)
    }

    /// Stream ALL paths (live and tombstones) and return ONLY those matching `predicate`.
    pub fn filter_all_paths<F>(&self, folder_id: &str, mut predicate: F) -> Result<Vec<String>, DbError>
    where
        F: FnMut(&str) -> bool,
    {
        let mut stmt = self.conn.prepare(
            "SELECT path FROM entries WHERE folder_id = ?1",
        )?;
        let mut rows = stmt.query(params![folder_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let p = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            if predicate(p) {
                out.push(p.to_string());
            }
        }
        Ok(out)
    }

    /// Case-sensitive binary prefix query (`prefix` or `prefix/...`) — avoids SQLite's
    /// ASCII case-folding `LIKE` bug on Linux ext4 where `Docs/` and `docs/` are distinct!
    pub fn list_live_under_prefix(&self, folder_id: &str, prefix: &str) -> Result<Vec<String>, DbError> {
        // '/' is ASCII 0x2F and '0' is ASCII 0x30, so `[prefix/, prefix0)` matches exact
        // separator-delimited descendants with binary collation and uses the index!
        let lo = format!("{prefix}/");
        let hi = format!("{prefix}0");
        let mut stmt = self.conn.prepare(
            "SELECT path FROM entries
             WHERE folder_id = ?1 AND deleted = 0
               AND (path = ?2 OR (path >= ?3 AND path < ?4))",
        )?;
        let rows = stmt.query_map(params![folder_id, prefix, lo, hi], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Stream entries with `local_seq > after_seq`, skipping entries whose `origin_peer`
    /// equals `exclude_peer` (prevents echo back to the sender while still propagating to other peers).
    pub fn list_entries_since_for_peer(
        &self,
        folder_id: &str,
        after_seq: u64,
        exclude_peer: u64,
        limit: usize,
    ) -> Result<Vec<FileEntry>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT path, kind, size, mtime_ns, mode, hash, block_size, blocks,
                    symlink_target, deleted, clock, modified_by, local_seq
             FROM entries
             WHERE folder_id = ?1 AND local_seq > ?2 AND origin_peer != ?3
             ORDER BY local_seq ASC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![folder_id, after_seq as i64, exclude_peer as i64, limit as i64],
            row_to_entry,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_entries_since(
        &self,
        folder_id: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<FileEntry>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT path, kind, size, mtime_ns, mode, hash, block_size, blocks,
                    symlink_target, deleted, clock, modified_by, local_seq
             FROM entries
             WHERE folder_id = ?1 AND local_seq > ?2
             ORDER BY local_seq ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![folder_id, after_seq as i64, limit as i64], row_to_entry)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Find an existing live file in this folder with the exact same whole-file BLAKE3 hash
    /// (enables instant zero-network local copy for renamed/moved/duplicated files of any size!).
    pub fn find_live_by_hash(&self, folder_id: &str, hash: &[u8; 32]) -> Result<Option<String>, DbError> {
        self.conn
            .query_row(
                "SELECT path FROM entries
                 WHERE folder_id = ?1 AND hash = ?2 AND deleted = 0 AND kind = 0 AND size > 0
                 LIMIT 1",
                params![folder_id, &hash[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn get_peer_progress(&self, folder_id: &str, peer_id: u64) -> Result<(u64, u64, u64), DbError> {
        let row = self
            .conn
            .query_row(
                "SELECT sent_ack_seq, recv_max_seq, remote_epoch FROM peer_progress
                 WHERE folder_id = ?1 AND peer_id = ?2",
                params![folder_id, peer_id as i64],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                    ))
                },
            )
            .optional()?;
        Ok(row.unwrap_or((0, 0, 0)))
    }

    pub fn set_peer_sent_ack(&self, folder_id: &str, peer_id: u64, ack_seq: u64) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO peer_progress (folder_id, peer_id, sent_ack_seq, recv_max_seq, remote_epoch)
             VALUES (?1, ?2, ?3, 0, 0)
             ON CONFLICT(folder_id, peer_id) DO UPDATE SET
                sent_ack_seq = MAX(sent_ack_seq, excluded.sent_ack_seq)",
            params![folder_id, peer_id as i64, ack_seq as i64],
        )?;
        Ok(())
    }

    pub fn set_peer_recv_progress(
        &self,
        folder_id: &str,
        peer_id: u64,
        recv_seq: u64,
        remote_epoch: u64,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO peer_progress (folder_id, peer_id, sent_ack_seq, recv_max_seq, remote_epoch)
             VALUES (?1, ?2, 0, ?3, ?4)
             ON CONFLICT(folder_id, peer_id) DO UPDATE SET
                recv_max_seq = CASE WHEN remote_epoch = excluded.remote_epoch
                                    THEN MAX(recv_max_seq, excluded.recv_max_seq)
                                    ELSE excluded.recv_max_seq END,
                remote_epoch = excluded.remote_epoch",
            params![folder_id, peer_id as i64, recv_seq as i64, remote_epoch as i64],
        )?;
        Ok(())
    }

    pub fn reset_peer_recv_progress(&self, folder_id: &str, peer_id: u64) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE peer_progress SET recv_max_seq = 0 WHERE folder_id = ?1 AND peer_id = ?2",
            params![folder_id, peer_id as i64],
        )?;
        Ok(())
    }

    /// Garbage-collect deleted tombstones that ALL configured peers have acknowledged
    /// and that are older than `min_age_s` seconds, then reclaim SQLite pages incrementally.
    pub fn gc_tombstones(
        &self,
        folder_id: &str,
        peer_ids: &[u64],
        min_age_s: u64,
    ) -> Result<usize, DbError> {
        if peer_ids.is_empty() {
            return Ok(0);
        }
        let mut min_ack = u64::MAX;
        for &pid in peer_ids {
            let (ack, _, _) = self.get_peer_progress(folder_id, pid)?;
            min_ack = min_ack.min(ack);
        }
        if min_ack == 0 || min_ack == u64::MAX {
            return Ok(0);
        }
        let cutoff = now_unix_s().saturating_sub(min_age_s as i64);
        let removed = self.conn.execute(
            "DELETE FROM entries
             WHERE folder_id = ?1 AND deleted = 1 AND local_seq <= ?2 AND deleted_at <= ?3",
            params![folder_id, min_ack as i64, cutoff],
        )?;
        if removed > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(128);");
        }
        Ok(removed)
    }

    pub fn folder_stats(&self, folder_id: &str) -> Result<FolderStats, DbError> {
        let mut stats = FolderStats::default();
        if let Some(m) = self.get_folder_meta(folder_id)? {
            stats.local_seq = m.local_seq;
        }
        let mut stmt = self.conn.prepare(
            "SELECT kind, deleted, COUNT(*), TOTAL(CASE WHEN deleted = 0 AND kind = 0 THEN size ELSE 0 END)
             FROM entries WHERE folder_id = ?1
             GROUP BY kind, deleted",
        )?;
        let rows = stmt.query_map(params![folder_id], |r| {
            Ok((
                r.get::<_, i64>(0)? as u8,
                r.get::<_, i64>(1)? != 0,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, f64>(3)?.max(0.0) as u64,
            ))
        })?;
        for r in rows {
            let (kind, deleted, count, bytes) = r?;
            if deleted {
                stats.deleted += count;
            } else {
                match EntryKind::from_u8(kind) {
                    EntryKind::File => {
                        stats.files += count;
                        stats.bytes += bytes;
                    }
                    EntryKind::Dir => stats.dirs += count,
                    EntryKind::Symlink => stats.symlinks += count,
                }
            }
        }
        Ok(stats)
    }

    pub fn begin(&self) -> Result<(), DbError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(())
    }

    pub fn commit(&self) -> Result<(), DbError> {
        self.conn.execute_batch("COMMIT;")?;
        Ok(())
    }

    pub fn rollback(&self) {
        let _ = self.conn.execute_batch("ROLLBACK;");
    }

    pub fn checkpoint_truncate(&self) {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;");
    }

    pub fn shrink_memory(&self) {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE); PRAGMA shrink_memory;");
    }
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileEntry> {
    let hash_blob: Vec<u8> = row.get(5)?;
    let mut hash = [0u8; 32];
    if hash_blob.len() == 32 {
        hash.copy_from_slice(&hash_blob);
    }
    let blocks_blob: Vec<u8> = row.get(7)?;
    let clock_blob: Vec<u8> = row.get(10)?;
    Ok(FileEntry {
        path: row.get(0)?,
        kind: EntryKind::from_u8(row.get::<_, i64>(1)? as u8),
        size: row.get::<_, i64>(2)? as u64,
        mtime_ns: row.get(3)?,
        mode: row.get::<_, i64>(4)? as u32,
        hash,
        block_size: row.get::<_, i64>(6)? as u32,
        blocks: decode_blocks(&blocks_blob),
        symlink_target: row.get(8)?,
        deleted: row.get::<_, i64>(9)? != 0,
        clock: VersionVector::from_bytes(&clock_blob),
        modified_by: row.get::<_, i64>(11)? as u64,
        local_seq: row.get::<_, i64>(12)? as u64,
    })
}

fn now_unix_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn db_crud_seq_and_tombstone_gc() {
        let dir = tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("state.db"), 512).unwrap();
        db.ensure_folder("personal").unwrap();

        let (seq, vc) = db.next_seq_and_version("personal").unwrap();
        let mut clock = VersionVector::new();
        clock.update(10, vc);
        let e = FileEntry {
            path: "notes/a.md".into(),
            kind: EntryKind::File,
            size: 42,
            mtime_ns: 123456,
            mode: 0o644,
            hash: [7u8; 32],
            block_size: 131072,
            blocks: vec![],
            symlink_target: None,
            deleted: false,
            clock,
            modified_by: 10,
            local_seq: seq,
        };
        db.upsert_entry("personal", &e).unwrap();
        assert_eq!(db.get_entry("personal", "notes/a.md").unwrap().unwrap(), e);
        assert_eq!(
            db.find_live_by_hash("personal", &[7u8; 32]).unwrap().as_deref(),
            Some("notes/a.md")
        );

        // Mark deleted and test GC after peer ack
        let mut del = e.clone();
        let (seq2, vc2) = db.next_seq_and_version("personal").unwrap();
        del.deleted = true;
        del.size = 0;
        del.local_seq = seq2;
        del.clock.update(10, vc2);
        db.upsert_entry("personal", &del).unwrap();

        // Not acked yet -> 0 GC'd
        assert_eq!(db.gc_tombstones("personal", &[20], 0).unwrap(), 0);
        db.set_peer_sent_ack("personal", 20, seq2).unwrap();
        assert_eq!(db.gc_tombstones("personal", &[20], 0).unwrap(), 1);
        assert!(db.get_entry("personal", "notes/a.md").unwrap().is_none());
    }
}

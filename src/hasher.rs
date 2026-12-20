use std::fs::{File, OpenOptions};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const MIN_BLOCK_SIZE: u32 = 128 * 1024; // 128 KiB
pub const MAX_BLOCK_SIZE: u32 = 1024 * 1024; // 1 MiB

/// Open a regular file safely without following leaf symlinks or blocking on FIFOs.
pub fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Choose a deterministic power-of-2 block size based on file size, keeping per-file blocklists
/// compact even for multi-GB media while preserving fine 128 KiB deltas for ordinary files.
#[inline]
pub fn choose_block_size(file_size: u64) -> u32 {
    if file_size <= 16 * 1024 * 1024 {
        128 * 1024
    } else if file_size <= 64 * 1024 * 1024 {
        256 * 1024
    } else if file_size <= 256 * 1024 * 1024 {
        512 * 1024
    } else {
        1024 * 1024
    }
}

#[derive(Debug, Clone)]
pub struct FileHashResult {
    pub file_hash: [u8; 32],
    pub block_size: u32,
    /// Per-block BLAKE3 hashes ONLY when the file has more than 1 block.
    /// Empty for single-block files (`size <= block_size`), where `file_hash` IS the block hash.
    pub blocks: Vec<[u8; 32]>,
    pub bytes_read: u64,
}

/// Stream-hash a file in one pass using a caller-owned reusable scratch buffer.
/// Uses `O_NOFOLLOW | O_NONBLOCK` + `fstat` check so concurrent symlink/FIFO swaps can never escape.
pub fn hash_file(path: &Path, expected_size: u64, scratch: &mut Vec<u8>) -> io::Result<FileHashResult> {
    let block_size = choose_block_size(expected_size);
    let bs = block_size as usize;
    if scratch.len() < bs {
        scratch.resize(bs, 0);
    }

    let mut file = open_regular_file_nofollow(path)?;
    let mut file_hasher = blake3::Hasher::new();
    let mut blocks: Vec<[u8; 32]> = Vec::new();
    let mut total_read = 0u64;

    loop {
        let n = read_full_block(&mut file, &mut scratch[..bs])?;
        if n == 0 {
            break;
        }
        let chunk = &scratch[..n];
        file_hasher.update(chunk);
        total_read += n as u64;
        // Only compute per-block hashes if this isn't a single-block file.
        if total_read > bs as u64 || n == bs {
            let bh = *blake3::hash(chunk).as_bytes();
            blocks.push(bh);
        }
    }

    let file_hash = *file_hasher.finalize().as_bytes();
    // If the file fit in 0 or 1 block, clear `blocks` so we don't store redundant hashes.
    if blocks.len() <= 1 {
        blocks.clear();
    }

    Ok(FileHashResult {
        file_hash,
        block_size,
        blocks,
        bytes_read: total_read,
    })
}

fn read_full_block(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

pub fn encode_blocks(blocks: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(blocks.len() * 32);
    for b in blocks {
        out.extend_from_slice(b);
    }
    out
}

pub fn decode_blocks(bytes: &[u8]) -> Vec<[u8; 32]> {
    bytes
        .chunks_exact(32)
        .map(|c| {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(c);
            arr
        })
        .collect()
}

/// Returns true if a file extension is already compressed and should skip LZ4 on the wire.
pub fn is_likely_incompressible(path: &str) -> bool {
    let Some(ext) = Path::new(path).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg" | "jpeg" | "png" | "webp" | "avif" | "heic" | "gif"
            | "mp4" | "mov" | "mkv" | "webm" | "mp3" | "m4a" | "aac" | "opus" | "flac"
            | "zip" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "dmg"
            | "pdf" | "woff" | "woff2"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn small_and_multiblock_hashing() {
        let mut scratch = Vec::new();
        let mut small = NamedTempFile::new().unwrap();
        small.write_all(b"hello syncthing-rs").unwrap();
        let r1 = hash_file(small.path(), 18, &mut scratch).unwrap();
        assert!(r1.blocks.is_empty());
        assert_eq!(r1.file_hash, *blake3::hash(b"hello syncthing-rs").as_bytes());

        let mut large = NamedTempFile::new().unwrap();
        let data = vec![0xABu8; 300_000];
        large.write_all(&data).unwrap();
        let r2 = hash_file(large.path(), data.len() as u64, &mut scratch).unwrap();
        assert_eq!(r2.block_size, MIN_BLOCK_SIZE);
        assert_eq!(r2.blocks.len(), 3); // 128K + 128K + ~44K
        assert_eq!(r2.file_hash, *blake3::hash(&data).as_bytes());
        assert_eq!(decode_blocks(&encode_blocks(&r2.blocks)), r2.blocks);
    }
}

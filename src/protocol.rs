use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::db::FileEntry;

pub const PROTOCOL_VERSION: u16 = 1;
/// 4 MiB max frame length (max block is 1 MiB, max index batch is ~2 MiB).
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
pub const MAX_HELLO_FOLDERS: usize = 256;
pub const MAX_BATCH_ENTRIES: usize = 1000;

const FLAG_COMPRESSED: u8 = 0x01;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("LZ4 decompress error: {0}")]
    Decompress(String),
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderHello {
    pub folder_id: String,
    pub epoch: u64,
    pub local_seq: u64,
    /// Highest seq we previously received and applied from THIS peer.
    pub peer_recv_seq: u64,
    /// Remote epoch we last saw from THIS peer.
    pub peer_remote_epoch: u64,
}

fn de_bounded_folders<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<FolderHello>, D::Error> {
    de_bounded_vec(d, MAX_HELLO_FOLDERS)
}

fn de_bounded_entries<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<FileEntry>, D::Error> {
    de_bounded_vec(d, MAX_BATCH_ENTRIES)
}

fn de_bounded_vec<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
    max_len: usize,
) -> Result<Vec<T>, D::Error> {
    struct BoundedSeq<T>(usize, std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for BoundedSeq<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a sequence of at most {} elements", self.0)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if let Some(hint) = seq.size_hint()
                && hint > self.0
            {
                return Err(serde::de::Error::custom(format!(
                    "sequence length {hint} exceeds limit {}",
                    self.0
                )));
            }
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.0).min(256));
            while let Some(elem) = seq.next_element()? {
                if out.len() >= self.0 {
                    return Err(serde::de::Error::custom(format!(
                        "sequence exceeds limit {}",
                        self.0
                    )));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedSeq(max_len, std::marker::PhantomData))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireMsg {
    Hello {
        protocol_version: u16,
        device_name: String,
        short_id: String,
        #[serde(deserialize_with = "de_bounded_folders")]
        folders: Vec<FolderHello>,
    },
    IndexBatch {
        folder_id: String,
        epoch: u64,
        #[serde(deserialize_with = "de_bounded_entries")]
        entries: Vec<FileEntry>,
        max_seq: u64,
        is_full: bool,
    },
    IndexAck {
        folder_id: String,
        ack_seq: u64,
    },
    RequestFullIndex {
        folder_id: String,
    },
    BlockRequest {
        req_id: u64,
        folder_id: String,
        path: String,
        offset: u64,
        length: u32,
        expected_hash: [u8; 32],
    },
    BlockResponse {
        req_id: u64,
        data: Vec<u8>,
        error: Option<String>,
    },
    Ping(u64),
    Pong(u64),
}

/// Write a length-prefixed frame: `[u8 flags][u32 be payload_len][payload]`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &WireMsg,
    compress: bool,
) -> Result<usize, ProtoError> {
    let raw = postcard::to_allocvec(msg)?;
    if raw.len() > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge(raw.len()));
    }
    let (flags, payload): (u8, Vec<u8>) = if compress && raw.len() >= 256 {
        let compressed = lz4_flex::compress_prepend_size(&raw);
        if compressed.len() + 16 < raw.len() {
            (FLAG_COMPRESSED, compressed)
        } else {
            (0, raw)
        }
    } else {
        (0, raw)
    };

    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge(payload.len()));
    }

    let mut header = [0u8; 5];
    header[0] = flags;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(5 + payload.len())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(WireMsg, usize), ProtoError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let flags = header[0];
    let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge(len));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;

    let raw = if (flags & FLAG_COMPRESSED) != 0 {
        if buf.len() < 4 {
            return Err(ProtoError::Decompress("truncated LZ4 header".into()));
        }
        let uncompressed_len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        if uncompressed_len > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge(uncompressed_len));
        }
        lz4_flex::decompress_size_prepended(&buf)
            .map_err(|e| ProtoError::Decompress(e.to_string()))?
    } else {
        buf
    };
    let msg: WireMsg = postcard::from_bytes(&raw)?;
    Ok((msg, 5 + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_compressed_and_uncompressed() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let payload = vec![b'A'; 4096];
        let msg = WireMsg::BlockResponse {
            req_id: 7,
            data: payload.clone(),
            error: None,
        };
        let written = write_frame(&mut a, &msg, true).await.unwrap();
        assert!(written < 100, "expected LZ4 compression, got {written} bytes");

        let (decoded, _) = read_frame(&mut b).await.unwrap();
        match decoded {
            WireMsg::BlockResponse { req_id, data, error } => {
                assert_eq!(req_id, 7);
                assert_eq!(data, payload);
                assert!(error.is_none());
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};

use crate::sync_engine::{DaemonStatus, SyncEngine};

const MAX_CONTROL_LINE_BYTES: u64 = 8 * 1024;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlRequest {
    Status,
    Scan { folder: Option<String> },
    Conflicts { folder: Option<String> },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum ControlResponse {
    Status { status: DaemonStatus },
    ScanStarted { folders: Vec<String> },
    Conflicts { conflicts: Vec<(String, String)> },
    Error { message: String },
}

pub async fn serve_control_socket(
    sock_path: PathBuf,
    engine: Arc<SyncEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    // Tighten parent state_dir to 0o700 BEFORE binding so no other local user can race connect().
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let client_sem = Arc::new(Semaphore::new(8));
    let scan_sem = Arc::new(Semaphore::new(2));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = listener.accept() => {
                let Ok((stream, _)) = res else { continue };
                let Ok(permit) = client_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let eng = engine.clone();
                let ssem = scan_sem.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_client(stream, eng, ssem).await;
                });
            }
        }
    }
    let _ = fs::remove_file(&sock_path);
    Ok(())
}

async fn handle_client(
    stream: UnixStream,
    engine: Arc<SyncEngine>,
    scan_sem: Arc<Semaphore>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take(MAX_CONTROL_LINE_BYTES));
    let mut line = String::new();
    let read_res = tokio::time::timeout(CONTROL_IO_TIMEOUT, reader.read_line(&mut line)).await;
    let Ok(Ok(n)) = read_res else {
        return Ok(());
    };
    if n == 0 {
        return Ok(());
    }
    let resp = match serde_json::from_str::<ControlRequest>(line.trim()) {
        Ok(ControlRequest::Status) => ControlResponse::Status {
            status: engine.status(),
        },
        Ok(ControlRequest::Scan { folder }) => {
            let targets: Vec<String> = match folder {
                Some(f) if engine.config.folders.iter().any(|c| c.id == f) => vec![f],
                Some(f) => {
                    let mut payload = serde_json::to_string(&ControlResponse::Error {
                        message: format!("unknown folder: {f}"),
                    })
                    .unwrap_or_else(|_| "{}".to_string());
                    payload.push('\n');
                    let _ = write_half.write_all(payload.as_bytes()).await;
                    return Ok(());
                }
                None => engine.config.folders.iter().map(|f| f.id.clone()).collect(),
            };
            if let Ok(scan_permit) = scan_sem.try_acquire_owned() {
                let targets_clone = targets.clone();
                tokio::spawn(async move {
                    let _permit = scan_permit;
                    for fid in targets_clone {
                        engine.clone().scan_full_folder(&fid).await;
                    }
                });
            }
            ControlResponse::ScanStarted { folders: targets }
        }
        Ok(ControlRequest::Conflicts { folder }) => ControlResponse::Conflicts {
            conflicts: engine.list_conflicts(folder.as_deref()),
        },
        Err(e) => ControlResponse::Error {
            message: format!("invalid request: {e}"),
        },
    };
    let mut payload = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
    payload.push('\n');
    let _ = tokio::time::timeout(CONTROL_IO_TIMEOUT, async {
        write_half.write_all(payload.as_bytes()).await?;
        write_half.flush().await
    })
    .await;
    Ok(())
}

pub async fn send_control_request(
    sock_path: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse, Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(sock_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: ControlResponse = serde_json::from_str(line.trim())?;
    Ok(resp)
}

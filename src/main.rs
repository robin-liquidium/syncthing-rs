use std::path::PathBuf;
use std::process::ExitCode;

use syncthing_rs::config::{
    default_config_path, default_state_dir, import_syncthing_xml, Config, DeviceConfig,
    OptionsConfig,
};
use syncthing_rs::control::{send_control_request, ControlRequest, ControlResponse};
use syncthing_rs::db::StateDb;
use syncthing_rs::identity::Identity;
use syncthing_rs::scanner::{accept_folder_path, check_root, ScanError};
use syncthing_rs::sync_engine::SyncEngine;

fn main() -> ExitCode {
    syncthing_rs::log::init_from_env();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("syncthing-rs {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "init" => cmd_init(&args[1..]),
        "device-id" => cmd_device_id(&args[1..]),
        "import-syncthing" => cmd_import(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "conflicts" => cmd_conflicts(&args[1..]),
        "accept-path" => cmd_accept_path(&args[1..]),
        other => {
            eprintln!("unknown subcommand: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    eprintln!(
        "syncthing-rs {} — ultra-lean background file sync daemon\n\n\
USAGE:\n  \
  syncthing-rs serve [--config PATH]\n  \
  syncthing-rs status [--config PATH] [--json]\n  \
  syncthing-rs scan [FOLDER_ID] [--config PATH]\n  \
  syncthing-rs conflicts [FOLDER_ID] [--config PATH]\n  \
  syncthing-rs accept-path FOLDER_ID [--config PATH]\n  \
  syncthing-rs init [--config PATH] [--name NAME]\n  \
  syncthing-rs device-id [--config PATH]\n  \
  syncthing-rs import-syncthing --xml PATH [--out PATH] [--name NAME]",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(val) = args[i].strip_prefix(&format!("{flag}=")) {
            return Some(val.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn positional_arg(args: &[String]) -> Option<String> {
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--config" || a == "--xml" || a == "--out" || a == "--name" {
            skip_next = true;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        return Some(a.clone());
    }
    None
}

fn resolve_config_path(args: &[String]) -> PathBuf {
    parse_flag(args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path)
}

fn cmd_init(args: &[String]) -> ExitCode {
    let cfg_path = resolve_config_path(args);
    let state_dir = cfg_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    let id = match Identity::load_or_generate(&state_dir) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("failed to initialize identity: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !cfg_path.exists() {
        let name = parse_flag(args, "--name").unwrap_or_else(|| {
            std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("HOST"))
                .unwrap_or_else(|_| "syncthing-rs-node".to_string())
        });
        let cfg = Config {
            device: DeviceConfig {
                name,
                short_id: None,
                listen: "0.0.0.0:22000".to_string(),
                state_dir: Some(state_dir.clone()),
            },
            peers: vec![],
            folders: vec![],
            options: OptionsConfig::default(),
        };
        if let Err(e) = cfg.save(&cfg_path) {
            eprintln!("failed to write config: {e}");
            return ExitCode::FAILURE;
        }
        println!("wrote starter config to {}", cfg_path.display());
    }
    println!("device_id: {}", id.device_id);
    println!("short_id:  {}", id.device_id.short_str());
    ExitCode::SUCCESS
}

fn cmd_device_id(args: &[String]) -> ExitCode {
    let cfg_path = resolve_config_path(args);
    let state_dir = if cfg_path.exists() {
        match Config::load(&cfg_path) {
            Ok(c) => c.resolved_state_dir(Some(&cfg_path)),
            Err(_) => default_state_dir(),
        }
    } else {
        cfg_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(default_state_dir)
    };
    match Identity::load_or_generate(&state_dir) {
        Ok(id) => {
            println!("{}", id.device_id);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_import(args: &[String]) -> ExitCode {
    let Some(xml) = parse_flag(args, "--xml") else {
        eprintln!("--xml PATH is required");
        return ExitCode::FAILURE;
    };
    let out = parse_flag(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);
    let name = parse_flag(args, "--name");

    match import_syncthing_xml(&PathBuf::from(&xml), name) {
        Ok(mut cfg) => {
            let state_dir = out
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(default_state_dir);
            cfg.device.state_dir = Some(state_dir.clone());
            let id = match Identity::load_or_generate(&state_dir) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("identity error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = cfg.save(&out) {
                eprintln!("save error: {e}");
                return ExitCode::FAILURE;
            }
            println!("imported {} folders, {} peers -> {}", cfg.folders.len(), cfg.peers.len(), out.display());
            println!("local syncthing-rs device_id: {}", id.device_id);
            println!("NOTE: update peer device_id in {} to the peer's syncthing-rs device_id", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("import failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_serve(args: &[String]) -> ExitCode {
    let cfg_path = resolve_config_path(args);
    let cfg = match Config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load config {}: {e}", cfg_path.display());
            return ExitCode::FAILURE;
        }
    };
    let state_dir = cfg.resolved_state_dir(Some(&cfg_path));
    let worker_threads = cfg.options.worker_threads.clamp(1, 8);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(4)
        .thread_name("syncthing-rs")
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("failed to build runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let engine = match SyncEngine::new(cfg, state_dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("failed to initialize sync engine: {e}");
                return ExitCode::FAILURE;
            }
        };
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        if let Err(e) = engine.run(sd_rx).await {
            eprintln!("daemon failed: {e}");
            return ExitCode::FAILURE;
        }

        wait_for_shutdown_signal().await;
        let _ = sd_tx.send(true);
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        ExitCode::SUCCESS
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn control_sock_from_args(args: &[String]) -> PathBuf {
    let cfg_path = resolve_config_path(args);
    if cfg_path.exists()
        && let Ok(c) = Config::load(&cfg_path)
    {
        return c.resolved_state_dir(Some(&cfg_path)).join("control.sock");
    }
    default_state_dir().join("control.sock")
}

fn run_control(args: &[String], req: ControlRequest) -> Result<ControlResponse, String> {
    let sock = control_sock_from_args(args);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(send_control_request(&sock, &req))
        .map_err(|e| format!("failed to contact daemon at {}: {e}", sock.display()))
}

fn cmd_status(args: &[String]) -> ExitCode {
    let json_mode = has_flag(args, "--json");
    match run_control(args, ControlRequest::Status) {
        Ok(ControlResponse::Status { status }) => {
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&status).unwrap());
            } else {
                println!(
                    "device:  {} ({})  uptime={}s  rss={:.1} MiB  db={:.2} MiB",
                    status.device_name,
                    status.short_id,
                    status.uptime_s,
                    status.rss_kib as f64 / 1024.0,
                    status.db_bytes as f64 / (1024.0 * 1024.0),
                );
                println!("peers:");
                for p in &status.peers {
                    let st = if p.connected { "connected" } else { "offline" };
                    println!(
                        "  - {} ({}) [{}] addr={} tx={:.1} KiB rx={:.1} KiB",
                        p.name,
                        &p.device_id[..7.min(p.device_id.len())],
                        st,
                        p.address.as_deref().unwrap_or("-"),
                        p.bytes_sent as f64 / 1024.0,
                        p.bytes_recv as f64 / 1024.0,
                    );
                }
                println!("folders:");
                for f in &status.folders {
                    let err = f
                        .last_error
                        .as_deref()
                        .map(|e| format!(" ERROR: {}", sanitize_terminal(e)))
                        .unwrap_or_default();
                    println!(
                        "  - {} [{}] files={} dirs={} symlinks={} tombstones={} size={:.1} MiB seq={}{}",
                        sanitize_terminal(&f.id),
                        f.state,
                        f.files,
                        f.dirs,
                        f.symlinks,
                        f.deleted,
                        f.bytes as f64 / (1024.0 * 1024.0),
                        f.local_seq,
                        err
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Ok(other) => {
            eprintln!("unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let folder = positional_arg(args);
    match run_control(args, ControlRequest::Scan { folder }) {
        Ok(ControlResponse::ScanStarted { folders }) => {
            println!("scan triggered for: {}", folders.join(", "));
            ExitCode::SUCCESS
        }
        Ok(other) => {
            eprintln!("unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_conflicts(args: &[String]) -> ExitCode {
    let folder = positional_arg(args);
    match run_control(args, ControlRequest::Conflicts { folder }) {
        Ok(ControlResponse::Conflicts { conflicts }) => {
            if conflicts.is_empty() {
                println!("no sync conflicts found");
            } else {
                for (fid, path) in conflicts {
                    println!("{}: {}", sanitize_terminal(&fid), sanitize_terminal(&path));
                }
            }
            ExitCode::SUCCESS
        }
        Ok(other) => {
            eprintln!("unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Confirm that a folder's `path` was changed on purpose. Needs the daemon stopped, because it
/// replaces the folder's index.
fn cmd_accept_path(args: &[String]) -> ExitCode {
    let Some(id) = positional_arg(args) else {
        eprintln!("FOLDER_ID is required");
        return ExitCode::FAILURE;
    };
    let cfg_path = resolve_config_path(args);
    let cfg = match Config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load config {}: {e}", cfg_path.display());
            return ExitCode::FAILURE;
        }
    };
    let Some(folder) = cfg.folders.iter().find(|f| f.id == id) else {
        eprintln!("unknown folder: {}", sanitize_terminal(&id));
        return ExitCode::FAILURE;
    };
    let state_dir = cfg.resolved_state_dir(Some(&cfg_path));
    if std::os::unix::net::UnixStream::connect(state_dir.join("control.sock")).is_ok() {
        eprintln!("the daemon is running, stop it first");
        return ExitCode::FAILURE;
    }
    let res = StateDb::open(&state_dir.join("state.db"), cfg.options.db_cache_kib)
        .map_err(ScanError::from)
        .and_then(|db| match check_root(&db, folder) {
            Err(ScanError::PathChanged { .. }) => {
                accept_folder_path(&db, folder, cfg.options.keep_temporaries_h).map(Some)
            }
            other => other.map(|()| None),
        });
    match res {
        Ok(Some(r)) => {
            println!("accepted {} ({} items indexed), start the daemon to sync", folder.path.display(), r.scanned);
            ExitCode::SUCCESS
        }
        Ok(None) => {
            println!("path has not changed, nothing to do");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

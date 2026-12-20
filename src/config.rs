use std::fs;
use std::path::{Path, PathBuf};

use quick_xml::escape::{resolve_predefined_entity, unescape};
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesRef, Event};
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::versioning::StaggeredConfig;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("XML parse error: {0}")]
    Xml(String),
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub device: DeviceConfig,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub folders: Vec<FolderConfig>,
    #[serde(default)]
    pub options: OptionsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub name: String,
    /// Optional 7-char display short ID for conflict filenames (defaults to DeviceId short_str).
    #[serde(default)]
    pub short_id: Option<String>,
    /// Listen address, e.g. "0.0.0.0:22000" or "192.0.2.10:22000".
    #[serde(default = "default_listen_addr")]
    pub listen: String,
    /// State directory for cert.pem, key.pem, state.db, control.sock.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
}

fn default_listen_addr() -> String {
    "0.0.0.0:22000".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfig {
    pub name: String,
    pub device_id: String,
    /// Optional direct address to dial, e.g. "198.51.100.10:22000".
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderConfig {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub path: PathBuf,
    #[serde(default)]
    pub ignore_perms: bool,
    #[serde(default = "default_true")]
    pub auto_normalize: bool,
    #[serde(default = "default_rescan_interval")]
    pub rescan_interval_s: u64,
    #[serde(default = "default_true")]
    pub fs_watcher_enabled: bool,
    #[serde(default = "default_watcher_delay")]
    pub fs_watcher_delay_s: u64,
    #[serde(default = "default_max_conflicts")]
    pub max_conflicts: i32,
    #[serde(default = "default_marker")]
    pub marker_name: String,
    #[serde(default)]
    pub min_disk_free_pct: f64,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub disable_fsync: bool,
    #[serde(default)]
    pub versioning: VersioningConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersioningConfig {
    /// "none" or "staggered"
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub fs_path: Option<PathBuf>,
    #[serde(default = "default_max_age")]
    pub max_age_s: u64,
    #[serde(default = "default_cleanup_interval")]
    pub cleanup_interval_s: u64,
}

impl VersioningConfig {
    pub fn to_staggered(&self) -> StaggeredConfig {
        StaggeredConfig {
            enabled: self.kind.eq_ignore_ascii_case("staggered"),
            fs_path: self.fs_path.clone(),
            max_age_s: self.max_age_s,
            cleanup_interval_s: self.cleanup_interval_s,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionsConfig {
    #[serde(default = "default_reconnect_s")]
    pub reconnect_interval_s: u64,
    #[serde(default = "default_keep_temps_h")]
    pub keep_temporaries_h: u64,
    /// SQLite page cache limit in KiB (default 1024 KiB = 1 MiB for ultra-low RAM).
    #[serde(default = "default_db_cache_kib")]
    pub db_cache_kib: u32,
    /// Max concurrent block requests in flight per peer.
    #[serde(default = "default_max_inflight_blocks")]
    pub max_inflight_blocks: usize,
    /// Number of Tokio worker threads (default 2 to keep RSS tiny).
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
    /// Compress wire index & compressible data blocks with LZ4.
    #[serde(default = "default_true")]
    pub compression: bool,
    /// Tombstone retention window in seconds after peer ack (default 3600s).
    #[serde(default = "default_tombstone_gc_s")]
    pub tombstone_gc_after_s: u64,
}

impl Default for OptionsConfig {
    fn default() -> Self {
        Self {
            reconnect_interval_s: default_reconnect_s(),
            keep_temporaries_h: default_keep_temps_h(),
            db_cache_kib: default_db_cache_kib(),
            max_inflight_blocks: default_max_inflight_blocks(),
            worker_threads: default_worker_threads(),
            compression: true,
            tombstone_gc_after_s: default_tombstone_gc_s(),
        }
    }
}

fn default_true() -> bool { true }
fn default_rescan_interval() -> u64 { 21_600 }
fn default_watcher_delay() -> u64 { 2 }
fn default_max_conflicts() -> i32 { 10 }
fn default_marker() -> String { ".stfolder".to_string() }
fn default_max_age() -> u64 { 31_536_000 }
fn default_cleanup_interval() -> u64 { 3600 }
fn default_reconnect_s() -> u64 { 10 }
fn default_keep_temps_h() -> u64 { 24 }
fn default_db_cache_kib() -> u32 { 1024 }
fn default_max_inflight_blocks() -> usize { 16 }
fn default_worker_threads() -> usize { 2 }
fn default_tombstone_gc_s() -> u64 { 3600 }

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&text)?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        fs::write(path, text)?;
        Ok(())
    }

    pub fn resolved_state_dir(&self, config_path: Option<&Path>) -> PathBuf {
        if let Some(d) = &self.device.state_dir {
            return expand_tilde(d);
        }
        if let Some(cp) = config_path
            && let Some(parent) = cp.parent()
            && !parent.as_os_str().is_empty()
        {
            return parent.to_path_buf();
        }
        default_state_dir()
    }
}

pub fn default_state_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(home).join("Library/Application Support/syncthing-rs")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from(home).join(".local/state/syncthing-rs")
    }
}

pub fn default_config_path() -> PathBuf {
    default_state_dir().join("config.toml")
}

pub fn expand_tilde(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    p.to_path_buf()
}

fn xml_err(e: impl std::fmt::Display) -> ConfigError {
    ConfigError::Xml(e.to_string())
}

/// Decode references but keep literal tabs, like Syncthing's own parser does.
fn attr_value(attr: &Attribute<'_>) -> Result<String, ConfigError> {
    unescape(&attr.value).map(|v| v.into_owned()).map_err(xml_err)
}

/// Append the character behind a reference such as `&amp;` or `&#39;`.
fn push_reference(text: &mut String, r: &BytesRef<'_>) -> Result<(), ConfigError> {
    if let Some(c) = r.resolve_char_ref().map_err(xml_err)? {
        text.push(c);
    } else if let Some(s) = resolve_predefined_entity(r) {
        text.push_str(s);
    } else {
        return Err(ConfigError::Xml(format!("unknown entity &{};", &**r)));
    }
    Ok(())
}

/// Import folders, versioning, ignores settings, and peer addresses from an existing
/// Syncthing `config.xml`. Note: peer `device_id`s must be updated to the peer's
/// `syncthing-rs` device ID once both nodes have initialized their Ed25519 keys.
pub fn import_syncthing_xml(xml_path: &Path, local_name: Option<String>) -> Result<Config, ConfigError> {
    let content = fs::read_to_string(xml_path)?;
    let mut reader = Reader::from_str(&content);

    let mut folders = Vec::new();
    let mut peers = Vec::new();
    let mut in_defaults = false;
    let mut cur_folder: Option<FolderConfig> = None;
    let mut cur_peer: Option<PeerConfig> = None;
    let mut in_versioning = false;
    let mut cur_tag = String::new();
    // quick-xml reports `A &amp; B` as several events, so text is collected until the end tag.
    let mut cur_text = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = e.name().as_ref().to_string();
                cur_tag = tag.clone();
                cur_text.clear();
                if tag == "defaults" {
                    in_defaults = true;
                } else if !in_defaults && tag == "folder" {
                    let mut f = FolderConfig {
                        id: String::new(),
                        label: String::new(),
                        path: PathBuf::new(),
                        ignore_perms: false,
                        auto_normalize: true,
                        rescan_interval_s: 21_600,
                        fs_watcher_enabled: true,
                        fs_watcher_delay_s: 2,
                        max_conflicts: 10,
                        marker_name: ".stfolder".into(),
                        min_disk_free_pct: 0.0,
                        paused: false,
                        disable_fsync: false,
                        versioning: VersioningConfig::default(),
                    };
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        let v = attr_value(&attr)?;
                        match k {
                            "id" => f.id = v,
                            "label" => f.label = v,
                            "path" => f.path = PathBuf::from(v),
                            "ignorePerms" => f.ignore_perms = v == "true",
                            "autoNormalize" => f.auto_normalize = v == "true",
                            "rescanIntervalS" => f.rescan_interval_s = v.parse().unwrap_or(21_600),
                            "fsWatcherEnabled" => f.fs_watcher_enabled = v == "true",
                            "fsWatcherDelayS" => f.fs_watcher_delay_s = v.parse().unwrap_or(10),
                            _ => {}
                        }
                    }
                    cur_folder = Some(f);
                } else if !in_defaults && tag == "versioning" && cur_folder.is_some() {
                    in_versioning = true;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "type"
                            && let Some(f) = &mut cur_folder
                        {
                            f.versioning.kind = attr_value(&attr)?;
                        }
                    }
                } else if in_versioning && tag == "param" {
                    let (mut key, mut val) = (String::new(), String::new());
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        let v = attr_value(&attr)?;
                        if k == "key" {
                            key = v;
                        } else if k == "val" {
                            val = v;
                        }
                    }
                    if key == "maxAge"
                        && let Some(f) = &mut cur_folder
                    {
                        f.versioning.max_age_s = val.parse().unwrap_or(31_536_000);
                    }
                } else if !in_defaults && tag == "minDiskFree" && cur_folder.is_some() {
                    // Track unit via cur_tag marker
                    let mut unit = String::new();
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "unit" {
                            unit = attr_value(&attr)?;
                        }
                    }
                    if unit == "%" {
                        cur_tag = "minDiskFreePct".to_string();
                    }
                } else if !in_defaults && tag == "device" && cur_folder.is_none() {
                    let mut p = PeerConfig {
                        name: String::new(),
                        device_id: String::new(),
                        address: None,
                        paused: false,
                    };
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        let v = attr_value(&attr)?;
                        match k {
                            "id" => p.device_id = v,
                            "name" => p.name = v,
                            _ => {}
                        }
                    }
                    cur_peer = Some(p);
                }
            }
            Ok(Event::Empty(e)) => {
                let tag = e.name().as_ref().to_string();
                if in_versioning && tag == "param" {
                    let (mut key, mut val) = (String::new(), String::new());
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        let v = attr_value(&attr)?;
                        if k == "key" {
                            key = v;
                        } else if k == "val" {
                            val = v;
                        }
                    }
                    if key == "maxAge"
                        && let Some(f) = &mut cur_folder
                    {
                        f.versioning.max_age_s = val.parse().unwrap_or(31_536_000);
                    }
                }
            }
            Ok(Event::Text(t)) => cur_text.push_str(&t.xml10_content()),
            Ok(Event::CData(t)) => cur_text.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(r)) => push_reference(&mut cur_text, &r)?,
            Ok(Event::End(e)) => {
                let val = cur_text.trim().to_string();
                if val.is_empty() {
                    // Whitespace between elements, or an empty field: keep the default.
                } else if let Some(f) = &mut cur_folder {
                    if in_versioning {
                        match cur_tag.as_str() {
                            "cleanupIntervalS" => {
                                f.versioning.cleanup_interval_s = val.parse().unwrap_or(3600);
                            }
                            "fsPath" => {
                                f.versioning.fs_path = Some(PathBuf::from(val));
                            }
                            _ => {}
                        }
                    } else {
                        match cur_tag.as_str() {
                            "maxConflicts" => f.max_conflicts = val.parse().unwrap_or(10),
                            "markerName" => f.marker_name = val,
                            "paused" => f.paused = val == "true",
                            "disableFsync" => f.disable_fsync = val == "true",
                            "minDiskFreePct" => f.min_disk_free_pct = val.parse().unwrap_or(0.0),
                            _ => {}
                        }
                    }
                } else if let Some(p) = &mut cur_peer {
                    match cur_tag.as_str() {
                        "address" if val != "dynamic" => {
                            let stripped = val.strip_prefix("tcp://").unwrap_or(&val).to_string();
                            p.address = Some(stripped);
                        }
                        "paused" => p.paused = val == "true",
                        _ => {}
                    }
                }
                let tag = e.name().as_ref().to_string();
                if tag == "defaults" {
                    in_defaults = false;
                } else if tag == "versioning" {
                    in_versioning = false;
                } else if tag == "folder"
                    && let Some(f) = cur_folder.take()
                {
                    if !f.id.is_empty() {
                        folders.push(f);
                    }
                } else if tag == "device"
                    && cur_folder.is_none()
                    && let Some(p) = cur_peer.take()
                {
                    if !p.device_id.is_empty() {
                        peers.push(p);
                    }
                }
                cur_tag.clear();
                cur_text.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(ConfigError::Xml(e.to_string())),
            _ => {}
        }
        buf.clear();
    }

    let hostname = local_name.unwrap_or_else(|| {
        std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("HOST"))
            .unwrap_or_else(|_| "syncthing-rs-node".to_string())
    });

    Ok(Config {
        device: DeviceConfig {
            name: hostname,
            short_id: None,
            listen: default_listen_addr(),
            state_dir: None,
        },
        peers,
        folders,
        options: OptionsConfig::default(),
    })
}

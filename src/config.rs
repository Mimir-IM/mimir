//! Application configuration with defaults and JSON persistence.

use crate::MimirError;
use std::path::Path;

/// Application configuration.
///
/// Serialized as JSON to `<data_dir>/config.json`.
/// All fields have sensible defaults; the caller only needs to override what changed.
pub struct AppConfig {
    /// Yggdrasil bootstrap peer URIs.
    pub ygg_peers: Vec<String>,
    /// Tracker addresses (`"<hex32_pubkey>:<port>"`).
    pub trackers: Vec<String>,
    /// Mediator pubkeys to connect to unconditionally on start, in addition to
    /// any mediators already referenced by existing group chats. Ensures the
    /// app is reachable via a known mediator even when the user has no chats
    /// yet (first launch, or after leaving all groups).
    pub default_mediators: Vec<Vec<u8>>,
    /// Port for P2P connections.
    pub peer_port: u16,
    /// Port for mediator server connections.
    pub mediator_port: u16,
    /// Port for file server connections.
    pub files_port: u16,
    /// Max file size (bytes) to auto-download from contacts. 0 = disabled.
    pub auto_download_contacts: i64,
    /// Max file size (bytes) to auto-download from non-contacts. 0 = disabled.
    pub auto_download_others: i64,
    /// Max file size (bytes) to auto-download in groups. 0 = disabled.
    pub auto_download_groups: i64,
    /// Enable multicast local peer discovery.
    pub multicast_enabled: bool,
    /// This device's announce priority among our own clients (siblings).
    /// Higher = preferred: a contact resolving our identity connects to the
    /// highest-priority reachable device first. Announced to the trackers.
    pub priority: u8,
    /// Absolute path to the directory holding on-disk message attachments
    /// (images, files, voice). Both outgoing attachment storage and the
    /// `InfoProvider.get_files_dir()` callback used for incoming P2P
    /// transfers resolve to this path. Empty string = fall back to
    /// `<data_dir>/files/`.
    pub attachments_dir: String,
}

/// Default Yggdrasil peers (same as Android PeerProvider.kt DEFAULT_PEERS).
pub fn default_ygg_peers() -> Vec<String> {
    vec![
        "tls://109.176.250.101:65534".into(),
        "tcp://yggpeer.tilde.green:53299".into(),
        "tcp://62.210.85.80:39565".into(),
        "tcp://51.15.204.214:12345".into(),
        "tcp://45.95.202.21:12403".into(),
        "tcp://de1.mimir.im:7743?key=1bb8affffffff5ef2b5157b691dc1dd13875c1ec90e789e73bce03af983c4420".into(),
        "tcp://de2.mimir.im:7743?key=0dedeefeffe7e36dd503d83ac8314859ef2601e0841b6d95fb6168501413c58e".into(),
        "tcp://sk1.mimir.im:7743?key=0000000003782d918d36b649e77d70a80322b22be41d4b25455bd81f6e58580f".into(),
        "tcp://sk2.mimir.im:7743?key=00ffed7fdfffa148ab3b01a9c53c20a7bcc8683f621598943f364fcdba034bef".into(),
        "tcp://us1.mimir.im:7743?key=00ff9bffdbffdd6bd9a2151915d9474545c50d324f7b282bff33ef7c402ebe94".into(),
    ]
}

/// Create a default config with sensible values.
pub fn default_config() -> AppConfig {
    AppConfig {
        ygg_peers: default_ygg_peers(),
        trackers: vec![],
        default_mediators: vec![],
        peer_port: 42,
        mediator_port: 42,
        files_port: 80,
        auto_download_contacts: 5 * 1024 * 1024, // 5 MB
        auto_download_others: 0,
        auto_download_groups: 5 * 1024 * 1024, // 5 MB
        multicast_enabled: false,
        priority: 1,
        attachments_dir: String::new(),
    }
}

/// Load config from `<data_dir>/config.json`, or return defaults if not found.
pub fn load_config(data_dir: String) -> AppConfig {
    let path = Path::new(&data_dir).join("config.json");
    match std::fs::read_to_string(&path) {
        Ok(json) => match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(v) => parse_config(&v),
            Err(_) => default_config(),
        },
        Err(_) => default_config(),
    }
}

/// Save config to `<data_dir>/config.json`.
pub fn save_config(data_dir: String, config: AppConfig) -> Result<(), MimirError> {
    let path = Path::new(&data_dir).join("config.json");
    let default_mediators_hex: Vec<String> = config.default_mediators
        .iter().map(hex::encode).collect();
    let json = serde_json::json!({
        "ygg_peers": config.ygg_peers,
        "trackers": config.trackers,
        "default_mediators": default_mediators_hex,
        "peer_port": config.peer_port,
        "mediator_port": config.mediator_port,
        "files_port": config.files_port,
        "auto_download_contacts": config.auto_download_contacts,
        "auto_download_others": config.auto_download_others,
        "auto_download_groups": config.auto_download_groups,
        "multicast_enabled": config.multicast_enabled,
        "priority": config.priority,
        "attachments_dir": config.attachments_dir,
    });
    let s = serde_json::to_string_pretty(&json)
        .map_err(|e| MimirError::Io(format!("serialize config: {e}")))?;
    std::fs::write(&path, s)
        .map_err(|e| MimirError::Io(format!("write config: {e}")))?;
    Ok(())
}

fn parse_config(v: &serde_json::Value) -> AppConfig {
    let def = default_config();
    AppConfig {
        ygg_peers: v["ygg_peers"].as_array()
            .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
            .unwrap_or(def.ygg_peers),
        trackers: v["trackers"].as_array()
            .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
            .unwrap_or(def.trackers),
        default_mediators: v["default_mediators"].as_array()
            .map(|a| a.iter()
                .filter_map(|s| s.as_str())
                .filter_map(|s| hex::decode(s).ok())
                .collect())
            .unwrap_or(def.default_mediators),
        peer_port: v["peer_port"].as_u64().unwrap_or(def.peer_port as u64) as u16,
        mediator_port: v["mediator_port"].as_u64().unwrap_or(def.mediator_port as u64) as u16,
        files_port: v["files_port"].as_u64().unwrap_or(def.files_port as u64) as u16,
        auto_download_contacts: v["auto_download_contacts"].as_i64().unwrap_or(def.auto_download_contacts),
        auto_download_others: v["auto_download_others"].as_i64().unwrap_or(def.auto_download_others),
        auto_download_groups: v["auto_download_groups"].as_i64().unwrap_or(def.auto_download_groups),
        multicast_enabled: v["multicast_enabled"].as_bool().unwrap_or(def.multicast_enabled),
        priority: v["priority"].as_u64().unwrap_or(def.priority as u64) as u8,
        attachments_dir: v["attachments_dir"].as_str().unwrap_or(&def.attachments_dir).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_peers() {
        let c = default_config();
        assert_eq!(c.ygg_peers.len(), 10);
        assert!(c.ygg_peers[0].starts_with("tls://"));
    }

    #[test]
    fn config_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_string_lossy().into_owned();
        let mut config = default_config();
        config.peer_port = 9999;
        config.multicast_enabled = true;
        config.trackers = vec!["abc:1234".into()];

        save_config(data_dir.clone(), config).unwrap();
        let loaded = load_config(data_dir);
        assert_eq!(loaded.peer_port, 9999);
        assert!(loaded.multicast_enabled);
        assert_eq!(loaded.trackers, vec!["abc:1234"]);
        assert_eq!(loaded.ygg_peers.len(), 10); // preserved
    }

    #[test]
    fn load_missing_file_returns_defaults() {
        let c = load_config("/nonexistent/path".into());
        assert_eq!(c.peer_port, 5050);
        assert_eq!(c.auto_download_contacts, 5 * 1024 * 1024);
    }

    #[test]
    fn load_partial_json_fills_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, r#"{"peer_port": 7777}"#).unwrap();

        let c = load_config(dir.path().to_string_lossy().into_owned());
        assert_eq!(c.peer_port, 7777);
        assert_eq!(c.ygg_peers.len(), 10); // defaults filled in
    }
}
